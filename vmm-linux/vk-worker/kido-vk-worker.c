/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "kmtl_proto.h"
#include "kmtl_shm.h"
#include "kmtl_surface.h"
#include "air2_bridge.h"
#include "vk_bc_decode.h"
#include "vk_display.h"
#include "vk_gfx_align.h"
#include "vk_gfx_util.h"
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
  VkImageAspectFlags aspect_mask;
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint32_t mip_levels;
  uint32_t array_layers;
  uint32_t sample_count;
  VkImageLayout mip_layouts[16];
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
  size_t n_saved_tex_layouts;
  size_t cap_saved_tex_layouts;

  VkBuffer present_buf;
  VkDeviceMemory present_mem;
  uint8_t *present_ptr;
  uint64_t present_cap;
  bool has_present;
  uint64_t present_surface_handle;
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
  uint32_t subgroup_ops;
  bool has_subgroup_extended_types;
  bool small_gpu;
  uint32_t max_chunk_dispatches;
  uint64_t max_chunk_workgroups;
  uint64_t buf_extra_pad;
  uint64_t host_ptr_align;
  bool has_dmabuf_ext;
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
  kmtl_surface_table_t surfaces;
  bool surfaces_init;
} worker_t;

static uint64_t monotonic_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t align_up(uint64_t v, uint64_t align) {
  if (align <= 1) return v;
  uint64_t r = v % align;
  if (r == 0) return v;
  if (v > UINT64_MAX - (align - r)) return 0;
  return v + (align - r);
}

static bool read_full(int fd, void *buf, size_t n) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    ssize_t r = read(fd, p + done, n - done);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    done += (size_t)r;
  }
  return true;
}

static uint64_t monotonic_ns(void);

static bool read_full_incremental(int fd, size_t total_len, uint64_t timeout_ms, uint8_t **out_buf) {
  *out_buf = NULL;
  if (total_len == 0u) return true;
  bool has_deadline = (timeout_ms > 0ULL);
  uint64_t deadline = 0ULL;
  if (has_deadline) {
    uint64_t now = monotonic_ns();
    uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (timeout_ms * 1000000ULL);
    deadline = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
  }
  size_t cap = (total_len < KMTL_RPC_INIT_READ_CAP) ? total_len : (size_t)KMTL_RPC_INIT_READ_CAP;
  uint8_t *buf = (uint8_t *)malloc(cap);
  if (!buf) return false;
  size_t done = 0u;
  while (done < total_len) {
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (now >= deadline) {
        free(buf);
        return false;
      }
      uint64_t rem_ms = (deadline - now) / 1000000ULL;
      int wait_ms = (rem_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)rem_ms;
      if (wait_ms < 1) wait_ms = 1;
      struct pollfd pfd = {.fd = fd, .events = POLLIN};
      int pr = poll(&pfd, 1, wait_ms);
      if (pr < 0) {
        if (errno == EINTR) continue;
        free(buf);
        return false;
      }
      if (pr == 0) {
        if (monotonic_ns() >= deadline) {
          free(buf);
          return false;
        }
        continue;
      }
    }
    if (done == cap) {
      size_t ncap = (cap > SIZE_MAX / 2u) ? total_len : (cap * 2u);
      if (ncap > total_len) ncap = total_len;
      uint8_t *nb = (uint8_t *)realloc(buf, ncap);
      if (!nb) {
        free(buf);
        return false;
      }
      buf = nb;
      cap = ncap;
    }
    ssize_t r = read(fd, buf + done, cap - done);
    if (r < 0) {
      if (errno == EINTR) continue;
      free(buf);
      return false;
    }
    if (r == 0) {
      free(buf);
      return false;
    }
    done += (size_t)r;
  }
  *out_buf = buf;
  return true;
}

static bool pread_full(int fd, void *buf, size_t n, uint64_t off) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0u;
  while (done < n) {
    if (done > (uint64_t)INT64_MAX || off > (uint64_t)INT64_MAX - done) return false;
    ssize_t r = pread(fd, p + done, n - done, (off_t)(off + done));
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    done += (size_t)r;
  }
  return true;
}

static void *safe_grow_array(void *ptr, size_t cur_cap, size_t init_cap, size_t elem_sz,
                             size_t *out_ncap, bool zero_tail) {
  if (elem_sz == 0u || !out_ncap) return NULL;
  if (cur_cap > SIZE_MAX / 2u) return NULL;
  size_t ncap = cur_cap ? (cur_cap * 2u) : init_cap;
  if (ncap <= cur_cap || ncap > SIZE_MAX / elem_sz) return NULL;
  void *np = realloc(ptr, ncap * elem_sz);
  if (!np) return NULL;
  if (zero_tail) {
    memset((uint8_t *)np + cur_cap * elem_sz, 0, (ncap - cur_cap) * elem_sz);
  }
  *out_ncap = ncap;
  return np;
}

static bool vram_budget_allows(const worker_t *w, uint64_t add_bytes) {
  if (!w || w->max_vram_bytes == 0ULL) return true;
  if (w->used_bytes > UINT64_MAX - w->tex_vram_bytes) return false;
  uint64_t cur = w->used_bytes + w->tex_vram_bytes;
  if (cur > UINT64_MAX - w->staging_vram_bytes) return false;
  cur += w->staging_vram_bytes;
  return cur <= w->max_vram_bytes && add_bytes <= w->max_vram_bytes - cur;
}

static bool handle_in_use(const worker_t *w, uint64_t h) {
  if (h == 0u) return true;
  for (size_t i = 0; i < w->buffers_cap; i++)
    if (w->buffers[i].active && w->buffers[i].handle == h) return true;
  for (size_t i = 0; i < w->libraries_cap; i++)
    if (w->libraries[i].active && w->libraries[i].handle == h) return true;
  for (size_t i = 0; i < w->functions_cap; i++)
    if (w->functions[i].active && w->functions[i].handle == h) return true;
  for (size_t i = 0; i < w->pipelines_cap; i++)
    if (w->pipelines[i].active && w->pipelines[i].handle == h) return true;
  for (size_t i = 0; i < w->queues_cap; i++)
    if (w->queues[i].active && w->queues[i].handle == h) return true;
  for (size_t i = 0; i < w->textures_cap; i++)
    if (w->textures[i].active && w->textures[i].handle == h) return true;
  for (size_t i = 0; i < w->samplers_cap; i++)
    if (w->samplers[i].active && w->samplers[i].handle == h) return true;
  for (size_t i = 0; i < w->depth_stencils_cap; i++)
    if (w->depth_stencils[i].active && w->depth_stencils[i].handle == h) return true;
  for (size_t i = 0; i < w->render_pipelines_cap; i++)
    if (w->render_pipelines[i].active && w->render_pipelines[i].handle == h) return true;
  for (size_t i = 0; i < w->accel_structs_cap; i++)
    if (w->accel_structs[i].active && w->accel_structs[i].handle == h) return true;
  if (w->surfaces_init && kmtl_surface_find((kmtl_surface_table_t *)&w->surfaces, h, 0u) != NULL) {
    return true;
  }
  return false;
}

static bool alloc_handle(worker_t *w, bool require_buf_tag_safe, uint64_t *out_handle) {
  if (!w || !out_handle) return false;
  const uint64_t buf_limit = (uint64_t)(KMTL_PTR_TAG_BYTES - 1u);
  const uint64_t gen_limit = UINT64_MAX - 2ULL;
  if (w->next_handle == 0ULL) w->next_handle = 1ULL;
  if (w->next_buf_handle == 0ULL) w->next_buf_handle = 1ULL;

  if (!require_buf_tag_safe) {
    if (!w->handles_wrapped && w->next_handle <= gen_limit) {
      uint64_t cand = w->next_handle;
      w->next_handle = (cand >= gen_limit) ? 1ULL : (cand + 1ULL);
      if (w->next_handle == 1ULL) w->handles_wrapped = true;
      *out_handle = cand;
      return true;
    }
    for (uint32_t probe = 0; probe < 4096u; probe++) {
      uint64_t cand = w->next_handle;
      if (cand == 0ULL || cand > gen_limit) {
        cand = 1ULL;
        w->handles_wrapped = true;
      }
      w->next_handle = (cand >= gen_limit) ? 1ULL : (cand + 1ULL);
      if (w->next_handle == 1ULL) w->handles_wrapped = true;
      if (!handle_in_use(w, cand)) {
        *out_handle = cand;
        return true;
      }
    }
    return false;
  }

  /* Buffer handles must stay strictly below KMTL_PTR_TAG_BYTES (0x80000000). */
  if (!w->handles_wrapped && w->next_handle <= buf_limit) {
    uint64_t cand = w->next_handle;
    w->next_handle = cand + 1ULL;
    w->next_buf_handle = (cand < buf_limit) ? (cand + 1ULL) : 1ULL;
    *out_handle = cand;
    return true;
  }
  for (uint32_t probe = 0; probe < 4096u; probe++) {
    uint64_t cand = w->next_buf_handle;
    if (cand == 0ULL || cand > buf_limit) cand = 1ULL;
    w->next_buf_handle = (cand >= buf_limit) ? 1ULL : (cand + 1ULL);
    if (!handle_in_use(w, cand)) {
      if (w->next_handle <= cand && cand < gen_limit) w->next_handle = cand + 1ULL;
      *out_handle = cand;
      return true;
    }
  }
  return false;
}

static bool write_full(int fd, const void *buf, size_t n) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    ssize_t w = write(fd, p + done, n - done);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    done += (size_t)w;
  }
  return true;
}

static bool pwrite_full(int fd, const void *buf, size_t n, uint64_t off) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    if (done > (uint64_t)INT64_MAX || off > (uint64_t)INT64_MAX - done) return false;
    ssize_t w = pwrite(fd, p + done, n - done, (off_t)(off + done));
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (w == 0) return false;
    done += (size_t)w;
  }
  return true;
}

static bool ftruncate_retry(int fd, off_t len) {
  int r;
  do {
    r = ftruncate(fd, len);
  } while (r < 0 && errno == EINTR);
  return r == 0;
}

static bool recv_frame_header(int fd, void *buf, size_t len, int *out_fd) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
  int got_fd = -1;
  bool cmsg_trunc = false;
  while (done < len) {
    struct iovec iov = {.iov_base = p + done, .iov_len = len - done};
    union {
      struct cmsghdr align;
      uint8_t raw[CMSG_SPACE(sizeof(int) * 8u)];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.raw;
    msg.msg_controllen = sizeof(cbuf.raw);
    ssize_t r = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    if (r < 0) {
      if (errno == EINTR) continue;
      if (got_fd >= 0) close(got_fd);
      return false;
    }
    if ((msg.msg_flags & MSG_CTRUNC) != 0) cmsg_trunc = true;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
      if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
        size_t payload = (cmsg->cmsg_len >= CMSG_LEN(0)) ? (size_t)(cmsg->cmsg_len - CMSG_LEN(0)) : 0u;
        size_t nfds = payload / sizeof(int);
        const uint8_t *fd_bytes = (const uint8_t *)CMSG_DATA(cmsg);
        for (size_t i = 0; i < nfds; i++) {
          int f = -1;
          memcpy(&f, fd_bytes + i * sizeof(int), sizeof(int));
          if (f < 0) continue;
          if (got_fd < 0 && !cmsg_trunc) {
            got_fd = f;
          } else {
            close(f);
          }
        }
      }
    }
    if (cmsg_trunc && got_fd >= 0) {
      close(got_fd);
      got_fd = -1;
    }
    if (r == 0) {
      if (got_fd >= 0) close(got_fd);
      return false;
    }
    done += (size_t)r;
  }
  if (out_fd) {
    *out_fd = got_fd;
  } else if (got_fd >= 0) {
    close(got_fd);
  }
  return true;
}

static bool send_resp(int fd, struct kmtl_resp_hdr resp, const void *extra, uint32_t extra_len, uint32_t out_cap) {
  if (extra_len > out_cap) extra_len = out_cap;
  if (extra_len > KMTL_MAX_OUT_PAYLOAD) extra_len = KMTL_MAX_OUT_PAYLOAD;
  resp.extra_len = extra ? extra_len : 0;
  if (!write_full(fd, &resp, sizeof(resp))) return false;
  if (resp.extra_len > 0 && !write_full(fd, extra, resp.extra_len)) return false;
  return true;
}

static bool send_vmm_blob_resp(int fd, struct kmtl_resp_hdr resp, const void *extra, uint32_t extra_len,
                               uint32_t out_cap) {
  uint32_t max_len = (out_cap > 0 && out_cap < KMTL_MAX_IN_PAYLOAD) ? out_cap : KMTL_MAX_IN_PAYLOAD;
  if (extra_len > max_len) {
    struct kmtl_resp_hdr err = {0};
    err.status = KMTL_ERR_NOMEM;
    return write_full(fd, &err, sizeof(err));
  }
  resp.extra_len = extra ? extra_len : 0;
  if (!write_full(fd, &resp, sizeof(resp))) return false;
  if (resp.extra_len > 0 && !write_full(fd, extra, resp.extra_len)) return false;
  return true;
}

static vk_lib_blob_t *lib_blob_create(worker_t *w, uint32_t kind, const uint8_t *payload, size_t payload_len) {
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

static vk_lib_blob_t *lib_blob_retain(vk_lib_blob_t *b) {
  if (!b) return NULL;
  if (b->ref_count == UINT32_MAX) return NULL;
  b->ref_count++;
  return b;
}

static void lib_blob_release(worker_t *w, vk_lib_blob_t *b) {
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

static bool fn_spec_charge_bytes(worker_t *w, size_t extra) {
  if (!w || extra == 0u) return true;
  if (extra > KMTL_MAX_TOTAL_FN_SPIRV_BYTES ||
      w->total_fn_spirv_bytes > KMTL_MAX_TOTAL_FN_SPIRV_BYTES - extra) {
    return false;
  }
  w->total_fn_spirv_bytes += extra;
  return true;
}

static void fn_spec_uncharge_bytes(worker_t *w, size_t amt) {
  if (!w || amt == 0u) return;
  if (w->total_fn_spirv_bytes >= amt) w->total_fn_spirv_bytes -= amt;
  else w->total_fn_spirv_bytes = 0u;
}

static vk_fn_spec_t *fn_spec_create(worker_t *w,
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

static vk_fn_spec_t *fn_spec_retain(vk_fn_spec_t *s) {
  if (!s) return NULL;
  if (s->ref_count == UINT32_MAX) return NULL;
  s->ref_count++;
  return s;
}

static void fn_spec_release(worker_t *w, vk_fn_spec_t *s) {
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

static bool send_err(int fd, int32_t status, const char *msg, uint32_t out_cap) {
  struct kmtl_resp_hdr resp;
  memset(&resp, 0, sizeof(resp));
  resp.status = status;
  uint32_t len = msg ? (uint32_t)strlen(msg) : 0;
  return send_resp(fd, resp, msg, len, out_cap);
}

static int find_memory_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t type_bits, VkMemoryPropertyFlags req) {
  for (uint32_t i = 0; i < mp->memoryTypeCount; i++) {
    if ((type_bits & (1u << i)) && (mp->memoryTypes[i].propertyFlags & req) == req) {
      return (int)i;
    }
  }
  return -1;
}

static int select_host_ptr_memory_type(const VkPhysicalDeviceMemoryProperties *mp,
                                       uint32_t valid_bits,
                                       bool allow_host_cached_fallback) {
  int mtype = find_memory_type(mp, valid_bits,
                               VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
  if (mtype < 0) {
    mtype = find_memory_type(mp, valid_bits, VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
  }
  if (mtype < 0 && allow_host_cached_fallback) {
    mtype = find_memory_type(mp, valid_bits,
                             VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                 VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
    if (mtype < 0) {
      mtype = find_memory_type(mp, valid_bits,
                               VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
    }
  }
  return mtype;
}

static uint64_t vk_device_local_bytes(const VkPhysicalDeviceMemoryProperties *mp) {
  uint64_t total = 0;
  for (uint32_t i = 0; i < mp->memoryHeapCount && i < VK_MAX_MEMORY_HEAPS; i++) {
    if (mp->memoryHeaps[i].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) {
      if (mp->memoryHeaps[i].size > UINT64_MAX - total) return UINT64_MAX;
      total += mp->memoryHeaps[i].size;
    }
  }
  return total;
}

static bool vk_is_small_gpu(const VkPhysicalDeviceProperties *p,
                            const VkPhysicalDeviceMemoryProperties *mp) {
  if (p->vendorID == PCI_VID_BROADCOM) return true;
  if (p->limits.maxComputeWorkGroupInvocations > 256u) return false;
  if (p->deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) return false;
  if (p->vendorID == PCI_VID_APPLE) return false;
  if (p->deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU &&
      vk_device_local_bytes(mp) >= KMTL_DESKTOP_VRAM_BYTES) {
    return false;
  }
  return true;
}

typedef enum {
  FW_DMA_COH_UNKNOWN = 0,
  FW_DMA_COH_NO = 1,
  FW_DMA_COH_YES = 2,
} fw_dma_coh_t;

static bool vk_should_probe_dma_coherency(fw_dma_coh_t fw_coh,
                                          VkMemoryPropertyFlags import_flags,
                                          const char *env_override,
                                          bool is_arm64) {
  if (env_override && strcmp(env_override, "0") == 0) return false;
  if (env_override && strcmp(env_override, "1") == 0) return true;
  if (!is_arm64) return true;
  if (fw_coh == FW_DMA_COH_NO) return false;
  if (fw_coh == FW_DMA_COH_YES) return true;
  /* DT omitted both dma-coherent and dma-noncoherent (e.g. Apple Silicon UMA):
     allow empirical L1-hot hardware coherency verification when Vulkan reports
     cache-coherent UMA memory (HOST_COHERENT | HOST_CACHED). Non-coherent GPUs
     like Broadcom V3D (0x7, no HOST_CACHED) stay safely on PoC cache sync. */
  const VkMemoryPropertyFlags uma_coh_bits =
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  return (import_flags & uma_coh_bits) == uma_coh_bits;
}

static bool try_alloc_dmabuf_vk_buffer(worker_t *w,
                                       uint64_t shm_offset,
                                       uint64_t buf_len,
                                       uint64_t shm_len,
                                       VkBuffer *out_buf,
                                       VkDeviceMemory *out_mem,
                                       int *out_dmabuf_fd,
                                       uint64_t *out_need_shm_len);
static bool try_alloc_host_ptr_vk_buffer(worker_t *w,
                                         uint64_t shm_offset,
                                         uint64_t buf_len,
                                         uint64_t shm_len,
                                         VkBuffer *out_buf,
                                         VkDeviceMemory *out_mem);
static bool drain_all_inflight_timeout(worker_t *w, uint64_t timeout_ms, bool *out_timed_out);
static bool drain_all_inflight(worker_t *w);
static bool drain_client_inflight(worker_t *w, uint32_t cid);
static bool poll_retire_completed(worker_t *w);
static bool retire_up_to_queue_seq(worker_t *w, vk_queue_t *q, uint64_t target_seq);
static bool probe_gpu_dma_coherency(worker_t *w);
#if defined(__aarch64__)
static void arm64_clean_inv_dcache_poc(const void *ptr, size_t len);
#endif

static uint64_t worker_fence_timeout_ns(const worker_t *w) {
  if (!w || w->fence_timeout_ms == 0) return UINT64_MAX;
  if (w->fence_timeout_ms > UINT64_MAX / 1000000ULL) return UINT64_MAX;
  return w->fence_timeout_ms * 1000000ULL;
}

static bool alloc_staging_vk_buffer(worker_t *w,
                                    uint64_t bytes,
                                    VkBuffer *out_buf,
                                    VkDeviceMemory *out_mem,
                                    uint8_t **out_ptr) {
  *out_buf = VK_NULL_HANDLE;
  *out_mem = VK_NULL_HANDLE;
  *out_ptr = NULL;
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .size = bytes,
      .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
               VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_VERTEX_BUFFER_BIT |
               VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) return false;
  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                               VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
  if (mtype < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  void *mapped = NULL;
  if (vkBindBufferMemory(w->device, buf, mem, 0) != VK_SUCCESS ||
      vkMapMemory(w->device, mem, 0, bytes, 0, &mapped) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  memset(mapped, 0, (size_t)bytes);
  *out_buf = buf;
  *out_mem = mem;
  *out_ptr = (uint8_t *)mapped;
  return true;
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

static bool slot_ensure_staging(worker_t *w, vk_cmd_slot_t *s) {
  if (s->staging_ptr) return true;
  if (!vram_budget_allows(w, w->slot_staging_bytes)) return false;
  if (!alloc_staging_vk_buffer(w, w->slot_staging_bytes, &s->staging_buf, &s->staging_mem, &s->staging_ptr)) {
    return false;
  }
  s->staging_hwm = 0ULL;
  w->staging_vram_bytes += w->slot_staging_bytes;
  return true;
}

static bool create_vk_desc_pool(worker_t *w, VkDescriptorPool *out_pool) {
  VkDescriptorPoolSize pool_szs[8] = {
      {.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = VK_POOL_SSBO_CAP},
      {.type = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, .descriptorCount = VK_POOL_UBO_CAP},
      {.type = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE, .descriptorCount = VK_POOL_TEX_CAP},
      {.type = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE, .descriptorCount = VK_POOL_IMG_CAP},
      {.type = VK_DESCRIPTOR_TYPE_SAMPLER, .descriptorCount = VK_POOL_SAMP_CAP},
      {.type = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, .descriptorCount = VK_POOL_COMB_CAP},
      {.type = VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT, .descriptorCount = 1024u},
      {.type = VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR, .descriptorCount = 512u},
  };
  VkDescriptorPoolCreateInfo dpci = {
      .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
      .maxSets = VK_POOL_MAX_SETS,
      .poolSizeCount = w->has_raytracing ? 8u : 7u,
      .pPoolSizes = pool_szs,
  };
  return vkCreateDescriptorPool(w->device, &dpci, NULL, out_pool) == VK_SUCCESS;
}

static bool slot_append_desc_pool(worker_t *w, vk_cmd_slot_t *s) {
  if (s->n_desc_pools == s->cap_desc_pools) {
    if (s->cap_desc_pools > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_desc_pools ? s->cap_desc_pools * 2u : 4u;
    if (ncap > SIZE_MAX / sizeof(*s->desc_pools)) return false;
    vk_desc_pool_chunk_t *np = realloc(s->desc_pools, ncap * sizeof(*np));
    if (!np) return false;
    s->desc_pools = np;
    s->cap_desc_pools = ncap;
  }
  VkDescriptorPool pool = VK_NULL_HANDLE;
  if (!create_vk_desc_pool(w, &pool)) return false;
  s->desc_pools[s->n_desc_pools++] = (vk_desc_pool_chunk_t){.pool = pool, .sets_used = 0u};
  return true;
}

static void slot_reset_desc_pools(worker_t *w, vk_cmd_slot_t *s) {
  for (size_t i = 0; i < s->n_desc_pools; i++) {
    if (s->desc_pools[i].pool) vkResetDescriptorPool(w->device, s->desc_pools[i].pool, 0);
    s->desc_pools[i].sets_used = 0u;
  }
  s->cur_desc_pool = 0;
}

static void slot_trim_desc_pools(worker_t *w, vk_cmd_slot_t *s) {
  if (s->n_desc_pools > 1u) {
    for (size_t i = 1u; i < s->n_desc_pools; i++) {
      if (s->desc_pools[i].pool) vkDestroyDescriptorPool(w->device, s->desc_pools[i].pool, NULL);
    }
    s->n_desc_pools = 1u;
  }
  if (s->n_desc_pools > 0 && s->desc_pools[0].pool) {
    vkResetDescriptorPool(w->device, s->desc_pools[0].pool, 0);
    s->desc_pools[0].sets_used = 0u;
  }
  s->cur_desc_pool = 0;
}

static bool slot_alloc_desc_set(worker_t *w,
                                vk_cmd_slot_t *s,
                                VkDescriptorSetLayout ds_layout,
                                VkDescriptorSet *out_set) {
  if (s->n_desc_pools == 0) {
    if (!slot_append_desc_pool(w, s)) return false;
    s->cur_desc_pool = 0;
  }
  bool created_fresh = false;
  for (;;) {
    vk_desc_pool_chunk_t *cur = &s->desc_pools[s->cur_desc_pool];
    if (cur->sets_used < VK_POOL_MAX_SETS) {
      VkDescriptorSetAllocateInfo dsai = {
          .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
          .descriptorPool = cur->pool,
          .descriptorSetCount = 1,
          .pSetLayouts = &ds_layout,
      };
      VkResult vr = vkAllocateDescriptorSets(w->device, &dsai, out_set);
      if (vr == VK_SUCCESS) {
        cur->sets_used++;
        return true;
      }
      if (vr != VK_ERROR_OUT_OF_POOL_MEMORY && vr != VK_ERROR_FRAGMENTED_POOL) {
        return false;
      }
    }
    if (s->cur_desc_pool + 1u < s->n_desc_pools) {
      s->cur_desc_pool++;
      continue;
    }
    if (created_fresh) return false;
    if (!slot_append_desc_pool(w, s)) return false;
    s->cur_desc_pool = s->n_desc_pools - 1u;
    created_fresh = true;
  }
}

static bool slot_push_touched_buf(vk_cmd_slot_t *s, size_t bidx, bool written, size_t *out_pos) {
  if (s->n_touched == s->cap_touched) {
    if (s->cap_touched > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_touched ? s->cap_touched * 2u : 32u;
    if (ncap > SIZE_MAX / sizeof(*s->touched_idx)) return false;
    size_t *nidx = realloc(s->touched_idx, ncap * sizeof(*nidx));
    if (!nidx) return false;
    s->touched_idx = nidx;
    bool *nwr = realloc(s->touched_written, ncap * sizeof(*nwr));
    if (!nwr) return false;
    s->touched_written = nwr;
    s->cap_touched = ncap;
  }
  size_t pos = s->n_touched++;
  s->touched_idx[pos] = bidx;
  s->touched_written[pos] = written;
  if (out_pos) *out_pos = pos;
  return true;
}

static bool slot_push_size(size_t **arr, size_t *len, size_t *cap, size_t val) {
  if (*len == *cap) {
    if (*cap > SIZE_MAX / 2u) return false;
    size_t ncap = *cap ? *cap * 2u : 32u;
    if (ncap > SIZE_MAX / sizeof(**arr)) return false;
    size_t *na = realloc(*arr, ncap * sizeof(*na));
    if (!na) return false;
    *arr = na;
    *cap = ncap;
  }
  (*arr)[(*len)++] = val;
  return true;
}

static bool slot_push_deferred_pipe(vk_cmd_slot_t *s, VkPipeline pipe) {
  if (s->n_deferred_pipes == s->cap_deferred_pipes) {
    if (s->cap_deferred_pipes > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_pipes ? s->cap_deferred_pipes * 2u : 16u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_pipes)) return false;
    VkPipeline *np = realloc(s->deferred_pipes, ncap * sizeof(*np));
    if (!np) return false;
    s->deferred_pipes = np;
    s->cap_deferred_pipes = ncap;
  }
  s->deferred_pipes[s->n_deferred_pipes++] = pipe;
  return true;
}

static bool slot_push_deferred_view(vk_cmd_slot_t *s, VkImageView view) {
  if (s->n_deferred_views == s->cap_deferred_views) {
    if (s->cap_deferred_views > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_views ? s->cap_deferred_views * 2u : 16u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_views)) return false;
    VkImageView *nv = realloc(s->deferred_views, ncap * sizeof(*nv));
    if (!nv) return false;
    s->deferred_views = nv;
    s->cap_deferred_views = ncap;
  }
  s->deferred_views[s->n_deferred_views++] = view;
  return true;
}

static bool slot_push_deferred_rp(vk_cmd_slot_t *s, VkRenderPass rp) {
  if (s->n_deferred_rps == s->cap_deferred_rps) {
    if (s->cap_deferred_rps > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_rps ? s->cap_deferred_rps * 2u : 8u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_rps)) return false;
    VkRenderPass *nr = realloc(s->deferred_rps, ncap * sizeof(*nr));
    if (!nr) return false;
    s->deferred_rps = nr;
    s->cap_deferred_rps = ncap;
  }
  s->deferred_rps[s->n_deferred_rps++] = rp;
  return true;
}

static bool slot_push_deferred_fb(vk_cmd_slot_t *s, VkFramebuffer fb) {
  if (s->n_deferred_fbs == s->cap_deferred_fbs) {
    if (s->cap_deferred_fbs > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_fbs ? s->cap_deferred_fbs * 2u : 8u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_fbs)) return false;
    VkFramebuffer *nf = realloc(s->deferred_fbs, ncap * sizeof(*nf));
    if (!nf) return false;
    s->deferred_fbs = nf;
    s->cap_deferred_fbs = ncap;
  }
  s->deferred_fbs[s->n_deferred_fbs++] = fb;
  return true;
}

static void slot_clear_tracking(vk_cmd_slot_t *s) {
  s->n_touched = 0;
  s->n_used_psos = 0;
  s->n_used_texs = 0;
  s->n_used_samps = 0;
  s->n_used_rpsos = 0;
  s->n_used_as = 0;
  s->n_saved_tex_layouts = 0;
}

static bool slot_snapshot_tex_layouts(const worker_t *w, vk_cmd_slot_t *s) {
  s->n_saved_tex_layouts = 0u;
  if (s->n_used_texs == 0u) return true;
  if (s->n_used_texs > s->cap_saved_tex_layouts) {
    if (s->n_used_texs > SIZE_MAX / sizeof(*s->saved_tex_layouts)) return false;
    VkImageLayout (*nl)[16] = realloc(s->saved_tex_layouts, s->n_used_texs * sizeof(*nl));
    if (!nl) return false;
    s->saved_tex_layouts = nl;
    s->cap_saved_tex_layouts = s->n_used_texs;
  }
  for (size_t i = 0; i < s->n_used_texs; i++) {
    size_t tidx = s->used_tex_idx[i];
    if (tidx < w->textures_cap && w->textures[tidx].active && w->textures[tidx].backing) {
      memcpy(s->saved_tex_layouts[i], w->textures[tidx].backing->mip_layouts, sizeof(s->saved_tex_layouts[i]));
    } else {
      for (uint32_t m = 0; m < 16u; m++) s->saved_tex_layouts[i][m] = VK_IMAGE_LAYOUT_UNDEFINED;
    }
  }
  s->n_saved_tex_layouts = s->n_used_texs;
  return true;
}

static void slot_restore_tex_layouts(worker_t *w, const vk_cmd_slot_t *s) {
  for (size_t i = 0; i < s->n_saved_tex_layouts && i < s->n_used_texs; i++) {
    size_t tidx = s->used_tex_idx[i];
    if (tidx < w->textures_cap && w->textures[tidx].active && w->textures[tidx].backing) {
      memcpy(w->textures[tidx].backing->mip_layouts, s->saved_tex_layouts[i], sizeof(s->saved_tex_layouts[i]));
    }
  }
}

static void slot_destroy_deferred(worker_t *w, vk_cmd_slot_t *s) {
  for (size_t i = 0; i < s->n_deferred_pipes; i++) {
    vkDestroyPipeline(w->device, s->deferred_pipes[i], NULL);
  }
  s->n_deferred_pipes = 0;
  for (size_t i = 0; i < s->n_deferred_fbs; i++) {
    vkDestroyFramebuffer(w->device, s->deferred_fbs[i], NULL);
  }
  s->n_deferred_fbs = 0;
  for (size_t i = 0; i < s->n_deferred_rps; i++) {
    vkDestroyRenderPass(w->device, s->deferred_rps[i], NULL);
  }
  s->n_deferred_rps = 0;
  for (size_t i = 0; i < s->n_deferred_views; i++) {
    vkDestroyImageView(w->device, s->deferred_views[i], NULL);
  }
  s->n_deferred_views = 0;
}

static void cmd_slot_destroy(worker_t *w, vk_cmd_slot_t *s) {
  if (!s) return;
  if (w->device) {
    slot_destroy_deferred(w, s);
    if (s->staging_ptr && s->staging_mem) {
      slot_scrub_staging(w, s);
      vkUnmapMemory(w->device, s->staging_mem);
      s->staging_ptr = NULL;
    }
    if (s->staging_buf) vkDestroyBuffer(w->device, s->staging_buf, NULL);
    if (s->staging_mem) {
      vkFreeMemory(w->device, s->staging_mem, NULL);
      if (w->staging_vram_bytes >= w->slot_staging_bytes) w->staging_vram_bytes -= w->slot_staging_bytes;
      else w->staging_vram_bytes = 0ULL;
    }
    if (s->present_ptr && s->present_mem) {
      vkUnmapMemory(w->device, s->present_mem);
      s->present_ptr = NULL;
    }
    if (s->present_buf) vkDestroyBuffer(w->device, s->present_buf, NULL);
    if (s->present_mem) vkFreeMemory(w->device, s->present_mem, NULL);
    s->present_buf = VK_NULL_HANDLE;
    s->present_mem = VK_NULL_HANDLE;
    s->present_cap = 0ULL;
    if (s->query_pool) vkDestroyQueryPool(w->device, s->query_pool, NULL);
    if (s->occ_query_pool) vkDestroyQueryPool(w->device, s->occ_query_pool, NULL);
    for (size_t i = 0; i < s->n_desc_pools; i++) {
      if (s->desc_pools[i].pool) vkDestroyDescriptorPool(w->device, s->desc_pools[i].pool, NULL);
    }
    if (s->fence) vkDestroyFence(w->device, s->fence, NULL);
    if (s->cmd_buf && w->cmd_pool) vkFreeCommandBuffers(w->device, w->cmd_pool, 1, &s->cmd_buf);
  }
  free(s->desc_pools);
  free(s->touched_idx);
  free(s->touched_written);
  free(s->used_pso_idx);
  free(s->used_tex_idx);
  free(s->used_samp_idx);
  free(s->saved_tex_layouts);
  free(s->used_rpso_idx);
  free(s->used_as_idx);
  free(s->deferred_pipes);
  free(s->deferred_views);
  free(s->deferred_rps);
  free(s->deferred_fbs);
  free(s);
}

static bool inflight_reserve(worker_t *w, size_t need) {
  if (need <= w->inflight_cap) return true;
  size_t ncap = w->inflight_cap ? w->inflight_cap : KMTL_INIT_CMD_SLOTS;
  while (ncap < need) {
    if (ncap > SIZE_MAX / 2u) return false;
    ncap *= 2u;
  }
  if (ncap > SIZE_MAX / sizeof(*w->inflight)) return false;
  vk_cmd_slot_t **nr = malloc(ncap * sizeof(*nr));
  if (!nr) return false;
  for (size_t k = 0; k < w->slots_in_flight; k++) {
    nr[k] = w->inflight[(w->slot_head + k) % w->inflight_cap];
  }
  free(w->inflight);
  w->inflight = nr;
  w->inflight_cap = ncap;
  w->slot_head = 0;
  w->slot_tail = w->slots_in_flight;
  return true;
}

static vk_cmd_slot_t *cmd_slot_create(worker_t *w, bool disable_ts_on_fail) {
  if (w->all_slots_len == w->all_slots_cap) {
    if (w->all_slots_cap > SIZE_MAX / 2u) return NULL;
    size_t ncap = w->all_slots_cap ? w->all_slots_cap * 2u : KMTL_INIT_CMD_SLOTS;
    if (ncap > SIZE_MAX / sizeof(*w->all_slots)) return NULL;
    vk_cmd_slot_t **na = realloc(w->all_slots, ncap * sizeof(*na));
    if (!na) return NULL;
    w->all_slots = na;
    w->all_slots_cap = ncap;
  }
  if (w->free_slots_cap < w->all_slots_len + 1u) {
    size_t ncap = w->free_slots_cap ? w->free_slots_cap : KMTL_INIT_CMD_SLOTS;
    while (ncap < w->all_slots_len + 1u) {
      if (ncap > SIZE_MAX / 2u) return NULL;
      ncap *= 2u;
    }
    if (ncap > SIZE_MAX / sizeof(*w->free_slots)) return NULL;
    vk_cmd_slot_t **nf = realloc(w->free_slots, ncap * sizeof(*nf));
    if (!nf) return NULL;
    w->free_slots = nf;
    w->free_slots_cap = ncap;
  }

  vk_cmd_slot_t *s = calloc(1, sizeof(*s));
  if (!s) return NULL;
  VkCommandBufferAllocateInfo cbai = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
      .commandPool = w->cmd_pool,
      .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
      .commandBufferCount = 1,
  };
  if (vkAllocateCommandBuffers(w->device, &cbai, &s->cmd_buf) != VK_SUCCESS) {
    cmd_slot_destroy(w, s);
    return NULL;
  }
  VkFenceCreateInfo fci = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
  if (vkCreateFence(w->device, &fci, NULL, &s->fence) != VK_SUCCESS) {
    cmd_slot_destroy(w, s);
    return NULL;
  }
  if (!slot_append_desc_pool(w, s)) {
    cmd_slot_destroy(w, s);
    return NULL;
  }
  if (w->has_timestamps) {
    VkQueryPoolCreateInfo qpci = {
        .sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
        .queryType = VK_QUERY_TYPE_TIMESTAMP,
        .queryCount = 2,
    };
    if (vkCreateQueryPool(w->device, &qpci, NULL, &s->query_pool) != VK_SUCCESS) {
      s->query_pool = VK_NULL_HANDLE;
      if (disable_ts_on_fail) {
        w->has_timestamps = false;
        for (size_t j = 0; j < w->all_slots_len; j++) {
          if (w->all_slots[j]->query_pool) {
            vkDestroyQueryPool(w->device, w->all_slots[j]->query_pool, NULL);
            w->all_slots[j]->query_pool = VK_NULL_HANDLE;
          }
        }
      }
    }
  }
  if (w->has_graphics) {
    VkQueryPoolCreateInfo oqpci = {
        .sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
        .queryType = VK_QUERY_TYPE_OCCLUSION,
        .queryCount = KMTL_OCC_QUERY_CAP,
    };
    if (vkCreateQueryPool(w->device, &oqpci, NULL, &s->occ_query_pool) != VK_SUCCESS) {
      s->occ_query_pool = VK_NULL_HANDLE;
    }
  }
  w->all_slots[w->all_slots_len++] = s;
  return s;
}

static void cmd_slot_release_idle(worker_t *w, vk_cmd_slot_t *s) {
  if (!s) return;
  slot_scrub_staging(w, s);
  slot_clear_tracking(s);
  s->in_flight = false;
  s->has_gpu_cmd = false;
  s->had_timestamps = false;
  w->free_slots[w->free_slots_len++] = s;
}

static vk_cmd_slot_t *cmd_slot_acquire(worker_t *w) {
  if (!inflight_reserve(w, w->slots_in_flight + 1u)) return NULL;
  if (w->free_slots_len > 0) {
    return w->free_slots[--w->free_slots_len];
  }
  return cmd_slot_create(w, false);
}

static void inflight_push(worker_t *w, vk_cmd_slot_t *s) {
  w->inflight[w->slot_tail] = s;
  w->slot_tail = (w->slot_tail + 1u) % w->inflight_cap;
  w->slots_in_flight++;
}

static vk_cmd_slot_t *inflight_pop(worker_t *w) {
  vk_cmd_slot_t *s = w->inflight[w->slot_head];
  w->inflight[w->slot_head] = NULL;
  w->slot_head = (w->slot_head + 1u) % w->inflight_cap;
  w->slots_in_flight--;
  return s;
}

static void cmd_slot_trim_idle(worker_t *w, size_t keep_max) {
  if (w->slots_in_flight != 0) return;
  size_t keep = (w->all_slots_len < keep_max) ? w->all_slots_len : keep_max;
  for (size_t i = keep; i < w->all_slots_len; i++) {
    cmd_slot_destroy(w, w->all_slots[i]);
    w->all_slots[i] = NULL;
  }
  w->all_slots_len = keep;
  w->free_slots_len = 0;
  for (size_t i = 0; i < keep; i++) {
    vk_cmd_slot_t *s = w->all_slots[i];
    slot_destroy_deferred(w, s);
    slot_clear_tracking(s);
    slot_trim_desc_pools(w, s);
    s->in_flight = false;
    s->has_gpu_cmd = false;
    s->had_timestamps = false;
    w->free_slots[w->free_slots_len++] = s;
  }
  if (w->inflight && w->inflight_cap > 0) {
    memset(w->inflight, 0, w->inflight_cap * sizeof(*w->inflight));
  }
  w->slot_head = 0;
  w->slot_tail = 0;
}

static bool pso_push_spec_lru(vk_pipeline_t *p,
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

static bool pso_push_spec(vk_pipeline_t *p, uint32_t tx, uint32_t ty, uint32_t tz, VkPipeline pipe) {
  return pso_push_spec_lru(p, tx, ty, tz, pipe, KMTL_DEF_MAX_PSO_SPECS, NULL);
}

static bool rpso_push_variant(vk_render_pipeline_t *rp,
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

static vk_client_t *alloc_client_slot(worker_t *w, uint32_t cid, bool *out_quota_hit) {
  if (out_quota_hit) *out_quota_hit = false;
  if (w->max_clients > 0 && w->active_clients >= w->max_clients) {
    if (out_quota_hit) *out_quota_hit = true;
    return NULL;
  }
  size_t idx = w->clients_cap;
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (!w->clients[i].active) {
      idx = i;
      break;
    }
  }
  if (idx == w->clients_cap) {
    if (w->clients_cap > SIZE_MAX / 2u) return NULL;
    size_t ncap = w->clients_cap ? w->clients_cap * 2u : 32u;
    if (ncap > SIZE_MAX / sizeof(*w->clients)) return NULL;
    vk_client_t *nc = realloc(w->clients, ncap * sizeof(*nc));
    if (!nc) return NULL;
    memset(nc + w->clients_cap, 0, (ncap - w->clients_cap) * sizeof(*nc));
    w->clients = nc;
    w->clients_cap = ncap;
  }
  vk_client_t *c = &w->clients[idx];
  memset(c, 0, sizeof(*c));
  c->active = true;
  c->client_id = cid;
  w->active_clients++;
  return c;
}

static bool linux_udmabuf_thp_bug_active(char *release_out, size_t release_cap,
                                         const char **mode_out) {
  /* Linux 6.11..7.1 udmabuf 2 MiB shmem THP folio scatterlist bug (commit 5bf888673e0d).
     If shmem THP is globally forced ([always]/[force]) on an affected kernel, disable udmabuf
     and fall back cleanly to host-ptr/staging unless explicitly overridden. */
  if (getenv("KIDO_VK_ALLOW_UNSAFE_THP_UDMABUF") != NULL) return false;
  struct utsname uts;
  if (uname(&uts) != 0) return false;
  int kmaj = 0, kmin = 0;
  if (sscanf(uts.release, "%d.%d", &kmaj, &kmin) != 2) return false;
  if (!((kmaj == 6 && kmin >= 11) || (kmaj == 7 && kmin <= 1))) return false;
  FILE *tf = fopen("/sys/kernel/mm/transparent_hugepage/shmem_enabled", "r");
  if (!tf) return false;
  char tbuf[128] = {0};
  bool forced = false;
  if (fgets(tbuf, sizeof(tbuf), tf) != NULL) {
    if (strstr(tbuf, "[always]") != NULL) {
      forced = true;
      if (mode_out) *mode_out = "[always]";
    } else if (strstr(tbuf, "[force]") != NULL) {
      forced = true;
      if (mode_out) *mode_out = "[force]";
    }
  }
  fclose(tf);
  if (forced && release_out && release_cap > 0u) {
    snprintf(release_out, release_cap, "%s", uts.release);
  }
  return forced;
}

static bool vk_init(worker_t *w) {
  VkApplicationInfo app = {
      .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
      .pApplicationName = "kido-vk-worker",
      .applicationVersion = VK_MAKE_VERSION(0, 1, 0),
      .pEngineName = "kido",
      .engineVersion = VK_MAKE_VERSION(0, 1, 0),
      .apiVersion = VK_API_VERSION_1_3,
  };
  VkInstanceCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
      .pApplicationInfo = &app,
  };
  VkResult vr = vkCreateInstance(&ici, NULL, &w->instance);
  if (vr != VK_SUCCESS) {
    fprintf(stderr, "kido-vk-worker: vkCreateInstance failed (%d)\n", vr);
    return false;
  }

  uint32_t dev_count = 0;
  vkEnumeratePhysicalDevices(w->instance, &dev_count, NULL);
  if (dev_count == 0) {
    fprintf(stderr, "kido-vk-worker: no Vulkan physical devices found\n");
    return false;
  }
  VkPhysicalDevice *devs = calloc(dev_count, sizeof(*devs));
  if (!devs) return false;
  vkEnumeratePhysicalDevices(w->instance, &dev_count, devs);

  int best_idx = -1;
  int best_score = -1;
  uint32_t best_qf = 0;
  uint32_t best_ts_bits = 0;
  bool best_has_gfx = false;
  for (uint32_t i = 0; i < dev_count; i++) {
    VkPhysicalDeviceProperties p;
    vkGetPhysicalDeviceProperties(devs[i], &p);
    uint32_t qcount = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qcount, NULL);
    VkQueueFamilyProperties *qprops = calloc(qcount ? qcount : 1, sizeof(*qprops));
    if (!qprops) continue;
    vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qcount, qprops);
    int qf = -1;
    uint32_t qf_ts_bits = 0;
    bool qf_has_gfx = false;
    /* Prefer a queue family with both GRAPHICS and COMPUTE; fall back to COMPUTE-only. */
    for (uint32_t q = 0; q < qcount; q++) {
      VkQueueFlags req = VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT;
      if ((qprops[q].queueFlags & req) == req) {
        qf = (int)q;
        qf_ts_bits = qprops[q].timestampValidBits;
        qf_has_gfx = true;
        break;
      }
    }
    if (qf < 0) {
      for (uint32_t q = 0; q < qcount; q++) {
        if (qprops[q].queueFlags & VK_QUEUE_COMPUTE_BIT) {
          qf = (int)q;
          qf_ts_bits = qprops[q].timestampValidBits;
          break;
        }
      }
    }
    free(qprops);
    if (qf < 0) continue;

    int score = 2;
    if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) score = 200;
    else if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) score = 160;
    else if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU) score = 80;
    else if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU) score = 10;
    if (qf_has_gfx) score += 1;
    if (score > best_score) {
      best_score = score;
      best_idx = (int)i;
      best_qf = (uint32_t)qf;
      best_ts_bits = qf_ts_bits;
      best_has_gfx = qf_has_gfx;
    }
  }
  if (best_idx < 0) {
    free(devs);
    fprintf(stderr, "kido-vk-worker: no Vulkan compute-capable GPU found\n");
    return false;
  }
  w->phys_dev = devs[best_idx];
  w->queue_family = best_qf;
  w->queue_has_graphics = best_has_gfx;
  free(devs);

  vkGetPhysicalDeviceProperties(w->phys_dev, &w->props);
  vkGetPhysicalDeviceMemoryProperties(w->phys_dev, &w->mem_props);

  if (best_ts_bits > 0 && best_ts_bits <= 64 &&
      w->props.limits.timestampPeriod > 0.0f && w->props.limits.timestampPeriod < 1e9f) {
    w->has_timestamps = true;
    w->timestamp_period_ns = (double)w->props.limits.timestampPeriod;
    w->timestamp_mask = (best_ts_bits == 64) ? ~0ULL : ((1ULL << best_ts_bits) - 1ULL);
  }

  bool dev_is_vk13 = (w->props.apiVersion >= VK_API_VERSION_1_3);
  uint32_t ext_count = 0;
  vkEnumerateDeviceExtensionProperties(w->phys_dev, NULL, &ext_count, NULL);
  VkExtensionProperties *exts = calloc(ext_count ? ext_count : 1, sizeof(*exts));
  bool has_ext_mem_fd = false;
  bool has_ext_dmabuf = false;
  bool has_ext_host_ptr = false;
  bool has_ext_pci = false;
  bool has_ext_drm = false;
  bool has_ext_bf16 = false;
  bool has_ext_coop_mat = false;
  bool has_ext_dyn_render = false;
  bool has_ext_sync2 = false;
  bool has_ext_eds = false;
  bool has_ext_eds2 = false;
  bool has_ext_robust2 = false;
  bool has_ext_img_robust = false;
  bool has_ext_accel_struct = false;
  bool has_ext_ray_query = false;
  bool has_ext_deferred_host = false;
  bool has_ext_buf_dev_addr = false;
  bool has_ext_local_read = false;
  bool has_ext_stencil_export = false;
  if (exts && ext_count > 0) {
    vkEnumerateDeviceExtensionProperties(w->phys_dev, NULL, &ext_count, exts);
    for (uint32_t i = 0; i < ext_count; i++) {
      if (strcmp(exts[i].extensionName, VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME) == 0) has_ext_mem_fd = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME) == 0) has_ext_dmabuf = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTERNAL_MEMORY_HOST_EXTENSION_NAME) == 0) has_ext_host_ptr = true;
      if (strcmp(exts[i].extensionName, VK_EXT_PCI_BUS_INFO_EXTENSION_NAME) == 0) has_ext_pci = true;
      if (strcmp(exts[i].extensionName, VK_EXT_PHYSICAL_DEVICE_DRM_EXTENSION_NAME) == 0) has_ext_drm = true;
      if (strcmp(exts[i].extensionName, VK_KHR_DYNAMIC_RENDERING_EXTENSION_NAME) == 0) has_ext_dyn_render = true;
      if (strcmp(exts[i].extensionName, VK_KHR_SYNCHRONIZATION_2_EXTENSION_NAME) == 0) has_ext_sync2 = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTENDED_DYNAMIC_STATE_EXTENSION_NAME) == 0) has_ext_eds = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTENDED_DYNAMIC_STATE_2_EXTENSION_NAME) == 0) has_ext_eds2 = true;
#ifdef VK_EXT_ROBUSTNESS_2_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_EXT_ROBUSTNESS_2_EXTENSION_NAME) == 0) has_ext_robust2 = true;
#endif
#ifdef VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME) == 0) has_ext_img_robust = true;
#endif
#ifdef VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME) == 0) has_ext_bf16 = true;
#endif
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME) == 0) has_ext_coop_mat = true;
#endif
#ifdef VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME) == 0) has_ext_accel_struct = true;
#endif
#ifdef VK_KHR_RAY_QUERY_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_RAY_QUERY_EXTENSION_NAME) == 0) has_ext_ray_query = true;
#endif
#ifdef VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME) == 0) has_ext_deferred_host = true;
#endif
#ifdef VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME) == 0) has_ext_buf_dev_addr = true;
#endif
      if (strcmp(exts[i].extensionName, VK_KHR_DYNAMIC_RENDERING_LOCAL_READ_EXTENSION_NAME) == 0) {
        has_ext_local_read = true;
      }
      if (strcmp(exts[i].extensionName, VK_EXT_SHADER_STENCIL_EXPORT_EXTENSION_NAME) == 0) {
        has_ext_stencil_export = true;
      }
    }
  }
  free(exts);
  (void)has_ext_bf16;
  (void)has_ext_coop_mat;
  (void)has_ext_robust2;
  (void)has_ext_img_robust;
  (void)has_ext_accel_struct;
  (void)has_ext_ray_query;
  (void)has_ext_deferred_host;
  (void)has_ext_buf_dev_addr;
  (void)has_ext_local_read;
  (void)has_ext_stencil_export;

  VkPhysicalDeviceSubgroupProperties sg_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES,
  };
  VkPhysicalDeviceDepthStencilResolveProperties ds_resolve_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEPTH_STENCIL_RESOLVE_PROPERTIES,
      .pNext = &sg_props,
  };
  VkPhysicalDeviceExternalMemoryHostPropertiesEXT host_mem_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_MEMORY_HOST_PROPERTIES_EXT,
  };
  VkPhysicalDevicePCIBusInfoPropertiesEXT pci_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PCI_BUS_INFO_PROPERTIES_EXT,
  };
  VkPhysicalDeviceDrmPropertiesEXT drm_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRM_PROPERTIES_EXT,
  };
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  VkPhysicalDeviceCooperativeMatrixPropertiesKHR coop_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_COOPERATIVE_MATRIX_PROPERTIES_KHR,
  };
#endif
#ifdef VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME
  VkPhysicalDeviceAccelerationStructurePropertiesKHR as_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_PROPERTIES_KHR,
  };
#endif
  void *props_chain = &ds_resolve_props;
  if (has_ext_host_ptr) {
    host_mem_props.pNext = props_chain;
    props_chain = &host_mem_props;
  }
  if (has_ext_pci) {
    pci_props.pNext = props_chain;
    props_chain = &pci_props;
  }
  if (has_ext_drm) {
    drm_props.pNext = props_chain;
    props_chain = &drm_props;
  }
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  if (has_ext_coop_mat) {
    coop_props.pNext = props_chain;
    props_chain = &coop_props;
  }
#endif
#ifdef VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME
  if (has_ext_accel_struct) {
    as_props.pNext = props_chain;
    props_chain = &as_props;
  }
#endif
  VkPhysicalDeviceProperties2 props2 = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
      .pNext = props_chain,
  };
  vkGetPhysicalDeviceProperties2(w->phys_dev, &props2);
  w->subgroup_size = sg_props.subgroupSize ? sg_props.subgroupSize : 16;
  w->supported_depth_resolve_modes = ds_resolve_props.supportedDepthResolveModes;
  w->supported_stencil_resolve_modes = ds_resolve_props.supportedStencilResolveModes;
  w->independent_ds_resolve = ds_resolve_props.independentResolve != VK_FALSE;
  w->independent_ds_resolve_none = ds_resolve_props.independentResolveNone != VK_FALSE;
  w->subgroup_ops = 0;
  if (sg_props.supportedStages & VK_SHADER_STAGE_COMPUTE_BIT) {
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_BASIC_BIT) w->subgroup_ops |= (1u << 0);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_VOTE_BIT) w->subgroup_ops |= (1u << 1);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_ARITHMETIC_BIT) w->subgroup_ops |= (1u << 2);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_BALLOT_BIT) w->subgroup_ops |= (1u << 3);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_SHUFFLE_BIT) w->subgroup_ops |= (1u << 4);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_SHUFFLE_RELATIVE_BIT) w->subgroup_ops |= (1u << 5);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_CLUSTERED_BIT) w->subgroup_ops |= (1u << 6);
  }
  if (has_ext_host_ptr) {
    w->host_ptr_align = host_mem_props.minImportedHostPointerAlignment;
  }
  if (has_ext_pci) {
    w->has_pci_bus_info = true;
    w->pci_domain = pci_props.pciDomain;
    w->pci_bus = pci_props.pciBus;
    w->pci_device = pci_props.pciDevice;
    w->pci_function = pci_props.pciFunction;
  }
  w->drm_primary_major = -1;
  w->drm_primary_minor = -1;
  w->drm_render_major = -1;
  w->drm_render_minor = -1;
  if (has_ext_drm) {
    w->has_drm_props = true;
    if (drm_props.hasPrimary) {
      w->drm_primary_major = drm_props.primaryMajor;
      w->drm_primary_minor = drm_props.primaryMinor;
    }
    if (drm_props.hasRender) {
      w->drm_render_major = drm_props.renderMajor;
      w->drm_render_minor = drm_props.renderMinor;
    }
  }

  void *feat12_avail_next = NULL;
  VkPhysicalDeviceVulkan13Features feat13_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES,
  };
  VkPhysicalDeviceDynamicRenderingFeatures dyn_render_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES,
  };
  VkPhysicalDeviceSynchronization2Features sync2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES,
  };
  VkPhysicalDeviceExtendedDynamicStateFeaturesEXT eds_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_FEATURES_EXT,
  };
  VkPhysicalDeviceExtendedDynamicState2FeaturesEXT eds2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_2_FEATURES_EXT,
  };
  if (dev_is_vk13) {
    feat13_avail.pNext = feat12_avail_next;
    feat12_avail_next = &feat13_avail;
  } else {
    if (has_ext_dyn_render) {
      dyn_render_avail.pNext = feat12_avail_next;
      feat12_avail_next = &dyn_render_avail;
    }
    if (has_ext_sync2) {
      sync2_avail.pNext = feat12_avail_next;
      feat12_avail_next = &sync2_avail;
    }
    if (has_ext_eds) {
      eds_avail.pNext = feat12_avail_next;
      feat12_avail_next = &eds_avail;
    }
    if (has_ext_eds2) {
      eds2_avail.pNext = feat12_avail_next;
      feat12_avail_next = &eds2_avail;
    }
  }
#ifdef VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME
  VkPhysicalDeviceShaderBfloat16FeaturesKHR bf16_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_BFLOAT16_FEATURES_KHR,
  };
  if (has_ext_bf16) {
    bf16_avail.pNext = feat12_avail_next;
    feat12_avail_next = &bf16_avail;
  }
#endif
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  VkPhysicalDeviceCooperativeMatrixFeaturesKHR coop_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_COOPERATIVE_MATRIX_FEATURES_KHR,
  };
  if (has_ext_coop_mat) {
    coop_avail.pNext = feat12_avail_next;
    feat12_avail_next = &coop_avail;
  }
#endif
#if defined(VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME) && defined(VK_KHR_RAY_QUERY_EXTENSION_NAME)
  VkPhysicalDeviceAccelerationStructureFeaturesKHR as_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR,
  };
  VkPhysicalDeviceRayQueryFeaturesKHR rq_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR,
  };
  if (has_ext_accel_struct && has_ext_ray_query && has_ext_deferred_host) {
    as_avail.pNext = feat12_avail_next;
    feat12_avail_next = &as_avail;
    rq_avail.pNext = feat12_avail_next;
    feat12_avail_next = &rq_avail;
  }
#endif
#ifdef VK_EXT_ROBUSTNESS_2_EXTENSION_NAME
  VkPhysicalDeviceRobustness2FeaturesEXT robust2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_EXT,
  };
  if (has_ext_robust2) {
    robust2_avail.pNext = feat12_avail_next;
    feat12_avail_next = &robust2_avail;
  }
#endif
#ifdef VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME
  VkPhysicalDeviceImageRobustnessFeaturesEXT img_robust_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_ROBUSTNESS_FEATURES_EXT,
  };
  if (!dev_is_vk13 && has_ext_img_robust) {
    img_robust_avail.pNext = feat12_avail_next;
    feat12_avail_next = &img_robust_avail;
  }
#endif
  VkPhysicalDeviceDynamicRenderingLocalReadFeaturesKHR local_read_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_LOCAL_READ_FEATURES_KHR,
  };
  if (has_ext_local_read) {
    local_read_avail.pNext = feat12_avail_next;
    feat12_avail_next = &local_read_avail;
  }
  VkPhysicalDeviceVulkan12Features feat12_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
      .pNext = feat12_avail_next,
  };
  VkPhysicalDeviceVulkan11Features feat11_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES,
      .pNext = &feat12_avail,
  };
  VkPhysicalDeviceFeatures2 feat2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
      .pNext = &feat11_avail,
  };
  vkGetPhysicalDeviceFeatures2(w->phys_dev, &feat2_avail);

  w->has_fp16 = feat12_avail.shaderFloat16 && feat11_avail.storageBuffer16BitAccess;
  w->has_int16 = feat2_avail.features.shaderInt16 != VK_FALSE;
  w->has_int8 = feat12_avail.shaderInt8 != VK_FALSE;
  w->has_storage_16bit = feat11_avail.storageBuffer16BitAccess != VK_FALSE;
  w->has_storage_8bit = feat12_avail.storageBuffer8BitAccess != VK_FALSE;
  w->has_int64 = feat2_avail.features.shaderInt64 != VK_FALSE;
  w->has_subgroup_extended_types = feat12_avail.shaderSubgroupExtendedTypes != VK_FALSE;
  w->has_mirror_clamp = feat12_avail.samplerMirrorClampToEdge != VK_FALSE;
  w->has_anisotropy = feat2_avail.features.samplerAnisotropy != VK_FALSE;
  w->has_fill_mode_non_solid = feat2_avail.features.fillModeNonSolid != VK_FALSE;
  w->has_depth_clamp = feat2_avail.features.depthClamp != VK_FALSE;
  w->has_depth_bias_clamp = feat2_avail.features.depthBiasClamp != VK_FALSE;
  w->has_independent_blend = feat2_avail.features.independentBlend != VK_FALSE;
  w->has_multi_viewport = feat2_avail.features.multiViewport != VK_FALSE;
  w->has_dual_src_blend = feat2_avail.features.dualSrcBlend != VK_FALSE;
  w->has_image_cube_array = feat2_avail.features.imageCubeArray != VK_FALSE;
  w->has_shader_output_layer = feat12_avail.shaderOutputLayer != VK_FALSE;
  w->has_shader_clip_distance = feat2_avail.features.shaderClipDistance != VK_FALSE;
  w->has_sample_rate_shading = feat2_avail.features.sampleRateShading != VK_FALSE;
  w->has_occlusion_query_precise = feat2_avail.features.occlusionQueryPrecise != VK_FALSE;
  {
    const char *sw_bc_env = getenv("KIDO_VK_FORCE_SW_BC");
    w->force_sw_bc = (sw_bc_env && strcmp(sw_bc_env, "1") == 0);
    w->has_texture_compression_bc =
        (feat2_avail.features.textureCompressionBC != VK_FALSE) && !w->force_sw_bc;
  }

  VkFormatProperties d24_props;
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, VK_FORMAT_D24_UNORM_S8_UINT, &d24_props);
  w->fallback_d32s8 = (d24_props.optimalTilingFeatures & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) == 0;

#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  if (has_ext_coop_mat && coop_avail.cooperativeMatrix &&
      (coop_props.cooperativeMatrixSupportedStages & VK_SHADER_STAGE_COMPUTE_BIT) &&
      feat12_avail.vulkanMemoryModel && feat12_avail.vulkanMemoryModelDeviceScope) {
    PFN_vkGetPhysicalDeviceCooperativeMatrixPropertiesKHR pfn_coop =
        (PFN_vkGetPhysicalDeviceCooperativeMatrixPropertiesKHR)vkGetInstanceProcAddr(
            w->instance, "vkGetPhysicalDeviceCooperativeMatrixPropertiesKHR");
    if (pfn_coop) {
      uint32_t cm_count = 0;
      if (pfn_coop(w->phys_dev, &cm_count, NULL) == VK_SUCCESS && cm_count > 0) {
        VkCooperativeMatrixPropertiesKHR *cm_props = calloc(cm_count, sizeof(*cm_props));
        if (cm_props) {
          for (uint32_t i = 0; i < cm_count; i++) {
            cm_props[i].sType = VK_STRUCTURE_TYPE_COOPERATIVE_MATRIX_PROPERTIES_KHR;
          }
          VkResult cmr = pfn_coop(w->phys_dev, &cm_count, cm_props);
          if (cmr == VK_SUCCESS || cmr == VK_INCOMPLETE) {
            bool fp16_f16 = false;
            bool fp16_f32 = false;
            bool fp32_f32 = false;
            for (uint32_t i = 0; i < cm_count; i++) {
              const VkCooperativeMatrixPropertiesKHR *m = &cm_props[i];
              if (m->scope != VK_SCOPE_SUBGROUP_KHR || m->saturatingAccumulation) continue;
              if (m->MSize != 8u || m->NSize != 8u || m->KSize != 8u) continue;
              if (m->AType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                  m->BType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                  m->CType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                  m->ResultType == VK_COMPONENT_TYPE_FLOAT16_KHR) {
                fp16_f16 = true;
              } else if (m->AType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                         m->BType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                         m->CType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->ResultType == VK_COMPONENT_TYPE_FLOAT32_KHR) {
                fp16_f32 = true;
              } else if (m->AType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->BType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->CType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->ResultType == VK_COMPONENT_TYPE_FLOAT32_KHR) {
                fp32_f32 = true;
              }
            }
            w->has_coop_matrix_fp16_8x8 = w->has_fp16 && fp16_f16 && fp16_f32;
            w->has_coop_matrix_fp32_8x8 = fp32_f32;
          }
          free(cm_props);
        }
      }
    }
  }
#endif

  const char *enabled_exts[32];
  uint32_t enabled_ext_count = 0;
  if (has_ext_mem_fd && has_ext_dmabuf) {
    enabled_exts[enabled_ext_count++] = VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME;
    enabled_exts[enabled_ext_count++] = VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME;
    w->has_dmabuf_ext = true;
  }
  if (has_ext_host_ptr) {
    enabled_exts[enabled_ext_count++] = VK_EXT_EXTERNAL_MEMORY_HOST_EXTENSION_NAME;
    w->has_host_ptr_ext = true;
  }

  void *feat12_en_next = NULL;
  VkPhysicalDeviceVulkan13Features feat13_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES,
  };
  VkPhysicalDeviceDynamicRenderingFeatures dyn_render_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES,
  };
  VkPhysicalDeviceSynchronization2Features sync2_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES,
  };
  VkPhysicalDeviceExtendedDynamicStateFeaturesEXT eds_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_FEATURES_EXT,
  };
  VkPhysicalDeviceExtendedDynamicState2FeaturesEXT eds2_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_2_FEATURES_EXT,
  };
  if (dev_is_vk13) {
    if (feat13_avail.dynamicRendering) {
      feat13_en.dynamicRendering = VK_TRUE;
      w->has_dynamic_rendering = true;
    }
    if (feat13_avail.synchronization2) {
      feat13_en.synchronization2 = VK_TRUE;
      w->has_sync2 = true;
    }
    if (feat13_avail.maintenance4) {
      feat13_en.maintenance4 = VK_TRUE;
    }
    if (feat13_avail.robustImageAccess) {
      feat13_en.robustImageAccess = VK_TRUE;
      w->has_robust_image_access = true;
    }
    feat13_en.pNext = feat12_en_next;
    feat12_en_next = &feat13_en;
  } else {
    if (has_ext_dyn_render && dyn_render_avail.dynamicRendering) {
      enabled_exts[enabled_ext_count++] = VK_KHR_DYNAMIC_RENDERING_EXTENSION_NAME;
      dyn_render_en.dynamicRendering = VK_TRUE;
      dyn_render_en.pNext = feat12_en_next;
      feat12_en_next = &dyn_render_en;
      w->has_dynamic_rendering = true;
    }
    if (has_ext_sync2 && sync2_avail.synchronization2) {
      enabled_exts[enabled_ext_count++] = VK_KHR_SYNCHRONIZATION_2_EXTENSION_NAME;
      sync2_en.synchronization2 = VK_TRUE;
      sync2_en.pNext = feat12_en_next;
      feat12_en_next = &sync2_en;
      w->has_sync2 = true;
    }
    if (has_ext_eds && eds_avail.extendedDynamicState) {
      enabled_exts[enabled_ext_count++] = VK_EXT_EXTENDED_DYNAMIC_STATE_EXTENSION_NAME;
      eds_en.extendedDynamicState = VK_TRUE;
      eds_en.pNext = feat12_en_next;
      feat12_en_next = &eds_en;
    }
    if (has_ext_eds2 && eds2_avail.extendedDynamicState2) {
      enabled_exts[enabled_ext_count++] = VK_EXT_EXTENDED_DYNAMIC_STATE_2_EXTENSION_NAME;
      eds2_en.extendedDynamicState2 = VK_TRUE;
      eds2_en.pNext = feat12_en_next;
      feat12_en_next = &eds2_en;
    }
  }
#ifdef VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME
  VkPhysicalDeviceShaderBfloat16FeaturesKHR bf16_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_BFLOAT16_FEATURES_KHR,
  };
  if (has_ext_bf16 && bf16_avail.shaderBFloat16Type) {
    enabled_exts[enabled_ext_count++] = VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME;
    bf16_en.shaderBFloat16Type = VK_TRUE;
    bf16_en.pNext = feat12_en_next;
    feat12_en_next = &bf16_en;
    w->has_bf16 = true;
  }
#endif
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  VkPhysicalDeviceCooperativeMatrixFeaturesKHR coop_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_COOPERATIVE_MATRIX_FEATURES_KHR,
  };
  if (w->has_coop_matrix_fp16_8x8 || w->has_coop_matrix_fp32_8x8) {
    enabled_exts[enabled_ext_count++] = VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME;
    coop_en.cooperativeMatrix = VK_TRUE;
    coop_en.pNext = feat12_en_next;
    feat12_en_next = &coop_en;
  }
#endif
#if defined(VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME) && defined(VK_KHR_RAY_QUERY_EXTENSION_NAME) && \
    defined(VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME)
  VkPhysicalDeviceAccelerationStructureFeaturesKHR as_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR,
  };
  VkPhysicalDeviceRayQueryFeaturesKHR rq_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR,
  };
  bool rt_disabled_env = (getenv("KIDO_VK_NO_RAYTRACING") != NULL);
  if (!rt_disabled_env && has_ext_accel_struct && has_ext_ray_query && has_ext_deferred_host &&
      feat12_avail.bufferDeviceAddress && as_avail.accelerationStructure && rq_avail.rayQuery) {
    enabled_exts[enabled_ext_count++] = VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME;
    enabled_exts[enabled_ext_count++] = VK_KHR_RAY_QUERY_EXTENSION_NAME;
    enabled_exts[enabled_ext_count++] = VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME;
    if (has_ext_buf_dev_addr && !dev_is_vk13) {
      enabled_exts[enabled_ext_count++] = VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME;
    }
    as_en.accelerationStructure = VK_TRUE;
    as_en.pNext = feat12_en_next;
    feat12_en_next = &as_en;
    rq_en.rayQuery = VK_TRUE;
    rq_en.pNext = feat12_en_next;
    feat12_en_next = &rq_en;
    w->has_raytracing = true;
    w->rt_limits.min_scratch_align =
        as_props.minAccelerationStructureScratchOffsetAlignment
            ? as_props.minAccelerationStructureScratchOffsetAlignment
            : 64u;
    w->rt_limits.max_geometry_count = as_props.maxGeometryCount;
    w->rt_limits.max_instance_count = as_props.maxInstanceCount;
    w->rt_limits.max_primitive_count = as_props.maxPrimitiveCount;
  }
#endif

#ifdef VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME
  VkPhysicalDeviceImageRobustnessFeaturesEXT img_robust_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_ROBUSTNESS_FEATURES_EXT,
  };
  if (!dev_is_vk13 && has_ext_img_robust && img_robust_avail.robustImageAccess) {
    enabled_exts[enabled_ext_count++] = VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME;
    img_robust_en.robustImageAccess = VK_TRUE;
    img_robust_en.pNext = feat12_en_next;
    feat12_en_next = &img_robust_en;
    w->has_robust_image_access = true;
  }
#endif
#ifdef VK_EXT_ROBUSTNESS_2_EXTENSION_NAME
  VkPhysicalDeviceRobustness2FeaturesEXT robust2_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_EXT,
  };
  if (has_ext_robust2 && (robust2_avail.robustBufferAccess2 || robust2_avail.robustImageAccess2)) {
    enabled_exts[enabled_ext_count++] = VK_EXT_ROBUSTNESS_2_EXTENSION_NAME;
    robust2_en.robustBufferAccess2 = robust2_avail.robustBufferAccess2;
    robust2_en.robustImageAccess2 = robust2_avail.robustImageAccess2;
    robust2_en.nullDescriptor = VK_FALSE;
    robust2_en.pNext = feat12_en_next;
    feat12_en_next = &robust2_en;
    w->has_robust_buffer_access2 = robust2_avail.robustBufferAccess2 != VK_FALSE;
    w->has_robust_image_access2 = robust2_avail.robustImageAccess2 != VK_FALSE;
  }
#endif

  if (!feat2_avail.features.robustBufferAccess && !w->unsafe_allow_no_robust_buffer_access) {
    fprintf(stderr,
            "kido-vk-worker: GPU %s lacks required robustBufferAccess (pass --unsafe-no-robust-buffer-access only for local dev)\n",
            w->props.deviceName);
    return false;
  }
  w->has_robust_buffer_access = feat2_avail.features.robustBufferAccess != VK_FALSE;

  VkPhysicalDeviceDynamicRenderingLocalReadFeaturesKHR local_read_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_LOCAL_READ_FEATURES_KHR,
  };
  bool no_local_read_env = (getenv("KIDO_VK_NO_LOCAL_READ") != NULL);
  if (!no_local_read_env && w->has_dynamic_rendering && has_ext_local_read &&
      local_read_avail.dynamicRenderingLocalRead) {
    enabled_exts[enabled_ext_count++] = VK_KHR_DYNAMIC_RENDERING_LOCAL_READ_EXTENSION_NAME;
    local_read_en.dynamicRenderingLocalRead = VK_TRUE;
    local_read_en.pNext = feat12_en_next;
    feat12_en_next = &local_read_en;
    w->has_dynamic_rendering_local_read = true;
  }
  if (has_ext_stencil_export) {
    enabled_exts[enabled_ext_count++] = VK_EXT_SHADER_STENCIL_EXPORT_EXTENSION_NAME;
    w->has_stencil_export = true;
  }

  bool enable_vk_mem_model = w->has_coop_matrix_fp16_8x8 || w->has_coop_matrix_fp32_8x8;
  VkPhysicalDeviceVulkan12Features feat12_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
      .pNext = feat12_en_next,
      .shaderFloat16 = feat12_avail.shaderFloat16,
      .shaderInt8 = feat12_avail.shaderInt8,
      .storageBuffer8BitAccess = feat12_avail.storageBuffer8BitAccess,
      .shaderSubgroupExtendedTypes = feat12_avail.shaderSubgroupExtendedTypes,
      .samplerMirrorClampToEdge = feat12_avail.samplerMirrorClampToEdge,
      .shaderOutputLayer = feat12_avail.shaderOutputLayer,
      .bufferDeviceAddress = w->has_raytracing ? VK_TRUE : VK_FALSE,
      .vulkanMemoryModel = enable_vk_mem_model ? VK_TRUE : VK_FALSE,
      .vulkanMemoryModelDeviceScope = enable_vk_mem_model ? VK_TRUE : VK_FALSE,
  };
  VkPhysicalDeviceVulkan11Features feat11_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES,
      .pNext = &feat12_en,
      .storageBuffer16BitAccess = feat11_avail.storageBuffer16BitAccess,
      .uniformAndStorageBuffer16BitAccess = feat11_avail.uniformAndStorageBuffer16BitAccess,
  };
  VkPhysicalDeviceFeatures feat10_en = {
      .robustBufferAccess = w->has_robust_buffer_access ? VK_TRUE : VK_FALSE,
      .shaderInt16 = feat2_avail.features.shaderInt16,
      .shaderInt64 = feat2_avail.features.shaderInt64,
      .shaderClipDistance = feat2_avail.features.shaderClipDistance,
      .sampleRateShading = feat2_avail.features.sampleRateShading,
      .occlusionQueryPrecise = feat2_avail.features.occlusionQueryPrecise,
      .samplerAnisotropy = feat2_avail.features.samplerAnisotropy,
      .fillModeNonSolid = feat2_avail.features.fillModeNonSolid,
      .depthClamp = feat2_avail.features.depthClamp,
      .depthBiasClamp = feat2_avail.features.depthBiasClamp,
      .independentBlend = feat2_avail.features.independentBlend,
      .multiViewport = feat2_avail.features.multiViewport,
      .dualSrcBlend = feat2_avail.features.dualSrcBlend,
      .imageCubeArray = feat2_avail.features.imageCubeArray,
      .fragmentStoresAndAtomics = feat2_avail.features.fragmentStoresAndAtomics,
      .vertexPipelineStoresAndAtomics = feat2_avail.features.vertexPipelineStoresAndAtomics,
      .textureCompressionBC = w->has_texture_compression_bc ? VK_TRUE : VK_FALSE,
      .textureCompressionASTC_LDR = feat2_avail.features.textureCompressionASTC_LDR,
      .textureCompressionETC2 = feat2_avail.features.textureCompressionETC2,
  };

  float prio = 1.0f;
  VkDeviceQueueCreateInfo qci = {
      .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
      .queueFamilyIndex = w->queue_family,
      .queueCount = 1,
      .pQueuePriorities = &prio,
  };
  VkDeviceCreateInfo dci = {
      .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
      .pNext = &feat11_en,
      .queueCreateInfoCount = 1,
      .pQueueCreateInfos = &qci,
      .enabledExtensionCount = enabled_ext_count,
      .ppEnabledExtensionNames = enabled_exts,
      .pEnabledFeatures = &feat10_en,
  };
  vr = vkCreateDevice(w->phys_dev, &dci, NULL, &w->device);
  if (vr != VK_SUCCESS) {
    fprintf(stderr, "kido-vk-worker: vkCreateDevice(%s) failed (%d)\n", w->props.deviceName, vr);
    return false;
  }
  vkGetDeviceQueue(w->device, w->queue_family, 0, &w->queue);

  if (w->has_dmabuf_ext) {
    w->pfn_get_mem_fd_props = (PFN_vkGetMemoryFdPropertiesKHR)vkGetDeviceProcAddr(
        w->device, "vkGetMemoryFdPropertiesKHR");
    if (!w->pfn_get_mem_fd_props) w->has_dmabuf_ext = false;
  }
  if (w->has_host_ptr_ext) {
    w->pfn_get_mem_host_ptr_props = (PFN_vkGetMemoryHostPointerPropertiesEXT)vkGetDeviceProcAddr(
        w->device, "vkGetMemoryHostPointerPropertiesEXT");
    if (!w->pfn_get_mem_host_ptr_props) w->has_host_ptr_ext = false;
  }
  if (w->has_raytracing) {
    if (!vk_rt_load_funcs(w->device, &w->rt_fn)) {
      w->has_raytracing = false;
    }
  }

  /* Resolve Vulkan 1.3 core (or 1.2 KHR/EXT fallback) dynamic rendering & sync2 entry points. */
  if (w->has_dynamic_rendering) {
    w->pfn_cmd_begin_rendering = (PFN_vkCmdBeginRendering)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdBeginRendering" : "vkCmdBeginRenderingKHR");
    w->pfn_cmd_end_rendering = (PFN_vkCmdEndRendering)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdEndRendering" : "vkCmdEndRenderingKHR");
    if (!w->pfn_cmd_begin_rendering || !w->pfn_cmd_end_rendering) w->has_dynamic_rendering = false;
  }
  if (w->has_sync2) {
    w->pfn_cmd_pipeline_barrier2 = (PFN_vkCmdPipelineBarrier2)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdPipelineBarrier2" : "vkCmdPipelineBarrier2KHR");
    if (!w->pfn_cmd_pipeline_barrier2) w->has_sync2 = false;
  }
  if (dev_is_vk13 || (eds_en.extendedDynamicState && eds2_en.extendedDynamicState2)) {
    w->pfn_cmd_set_viewport_with_count = (PFN_vkCmdSetViewportWithCount)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetViewportWithCount" : "vkCmdSetViewportWithCountEXT");
    w->pfn_cmd_set_scissor_with_count = (PFN_vkCmdSetScissorWithCount)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetScissorWithCount" : "vkCmdSetScissorWithCountEXT");
    w->pfn_cmd_set_cull_mode = (PFN_vkCmdSetCullMode)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetCullMode" : "vkCmdSetCullModeEXT");
    w->pfn_cmd_set_front_face = (PFN_vkCmdSetFrontFace)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetFrontFace" : "vkCmdSetFrontFaceEXT");
    w->pfn_cmd_set_primitive_topology = (PFN_vkCmdSetPrimitiveTopology)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetPrimitiveTopology" : "vkCmdSetPrimitiveTopologyEXT");
    w->pfn_cmd_set_depth_test_enable = (PFN_vkCmdSetDepthTestEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthTestEnable" : "vkCmdSetDepthTestEnableEXT");
    w->pfn_cmd_set_depth_write_enable = (PFN_vkCmdSetDepthWriteEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthWriteEnable" : "vkCmdSetDepthWriteEnableEXT");
    w->pfn_cmd_set_depth_compare_op = (PFN_vkCmdSetDepthCompareOp)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthCompareOp" : "vkCmdSetDepthCompareOpEXT");
    w->pfn_cmd_set_stencil_test_enable = (PFN_vkCmdSetStencilTestEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetStencilTestEnable" : "vkCmdSetStencilTestEnableEXT");
    w->pfn_cmd_set_stencil_op = (PFN_vkCmdSetStencilOp)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetStencilOp" : "vkCmdSetStencilOpEXT");
    w->pfn_cmd_set_depth_bias_enable = (PFN_vkCmdSetDepthBiasEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthBiasEnable" : "vkCmdSetDepthBiasEnableEXT");
    w->pfn_cmd_set_primitive_restart_enable = (PFN_vkCmdSetPrimitiveRestartEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetPrimitiveRestartEnable" : "vkCmdSetPrimitiveRestartEnableEXT");
    w->pfn_cmd_bind_vertex_buffers2 = (PFN_vkCmdBindVertexBuffers2)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdBindVertexBuffers2" : "vkCmdBindVertexBuffers2EXT");
    w->has_ext_dyn_state =
        w->pfn_cmd_set_viewport_with_count && w->pfn_cmd_set_scissor_with_count &&
        w->pfn_cmd_set_cull_mode && w->pfn_cmd_set_front_face &&
        w->pfn_cmd_set_primitive_topology && w->pfn_cmd_set_depth_test_enable &&
        w->pfn_cmd_set_depth_write_enable && w->pfn_cmd_set_depth_compare_op &&
        w->pfn_cmd_set_stencil_test_enable && w->pfn_cmd_set_stencil_op &&
        w->pfn_cmd_set_depth_bias_enable && w->pfn_cmd_bind_vertex_buffers2;
  }
  w->has_graphics = w->queue_has_graphics && w->has_dynamic_rendering && w->has_sync2 &&
                    w->has_ext_dyn_state && (getenv("KIDO_VK_COMPUTE_ONLY") == NULL);

  {
    uint32_t req_imm = 0u;
    const char *imm_bytes_env = getenv("KIDO_VK_IMMEDIATE_BYTES");
    if (imm_bytes_env && imm_bytes_env[0] != '\0') {
      char *end = NULL;
      unsigned long v = strtoul(imm_bytes_env, &end, 10);
      if (end && *end == '\0' && v <= KIDO_AIR2_MAX_IMMEDIATE_BYTES) {
        req_imm = (uint32_t)v;
      }
    } else {
      const char *imm_env = getenv("KIDO_VK_IMMEDIATE");
      if (imm_env && strcmp(imm_env, "1") == 0) {
        req_imm = KIDO_AIR2_MAX_IMMEDIATE_BYTES;
      }
    }
    w->max_immediate_bytes =
        kido_air2_effective_immediate_bytes(w->props.limits.maxPushConstantsSize, req_imm);
  }

  VkCommandPoolCreateInfo cpci = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
      .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
      .queueFamilyIndex = w->queue_family,
  };
  if (vkCreateCommandPool(w->device, &cpci, NULL, &w->cmd_pool) != VK_SUCCESS) return false;

  VkCommandBufferAllocateInfo aux_cbai = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
      .commandPool = w->cmd_pool,
      .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
      .commandBufferCount = 1,
  };
  if (vkAllocateCommandBuffers(w->device, &aux_cbai, &w->aux_cmd_buf) != VK_SUCCESS) return false;
  VkFenceCreateInfo fci = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
  if (vkCreateFence(w->device, &fci, NULL, &w->aux_fence) != VK_SUCCESS) return false;

  w->staging_align = w->props.limits.minStorageBufferOffsetAlignment;
  if (w->staging_align < 16) w->staging_align = 16;

  uint64_t slot_staging = KMTL_STAGING_BYTES;
  for (int attempt = 0; attempt < 2; attempt++) {
    if (alloc_staging_vk_buffer(w, slot_staging, &w->xfer_staging_buf, &w->xfer_staging_mem,
                                &w->xfer_staging_ptr)) {
      w->slot_staging_bytes = slot_staging;
      break;
    }
    slot_staging = KMTL_STAGING_FALLBACK_BYTES;
  }
  if (!w->xfer_staging_ptr) return false;

  uint32_t init_slots = KMTL_INIT_CMD_SLOTS;
  if (w->max_inflight_cmds > 0 && w->max_inflight_cmds < init_slots) {
    init_slots = w->max_inflight_cmds;
  }
  if (!inflight_reserve(w, init_slots)) return false;
  for (uint32_t i = 0; i < init_slots; i++) {
    vk_cmd_slot_t *s = cmd_slot_create(w, true);
    if (!s) return false;
    cmd_slot_release_idle(w, s);
  }

  w->udmabuf_fd = open("/dev/udmabuf", O_RDWR | O_CLOEXEC);
  if (w->shm_base && w->shm_size > 0u) {
    (void)madvise(w->shm_base, (size_t)w->shm_size, MADV_NOHUGEPAGE);
  }
  if (w->udmabuf_fd >= 0) {
    char krel[128] = {0};
    const char *thp_mode = NULL;
    if (linux_udmabuf_thp_bug_active(krel, sizeof(krel), &thp_mode)) {
      fprintf(stderr,
              "kido-vk-worker: WARNING: Linux %s has shmem THP %s; disabling udmabuf to avoid "
              "THP folio scatterlist corruption (commit 5bf888673e0d)\n",
              krel, thp_mode ? thp_mode : "[forced]");
      close(w->udmabuf_fd);
      w->udmabuf_fd = -1;
    }
  }
  if (w->has_dmabuf_ext || w->has_host_ptr_ext) {
    VkExternalMemoryHandleTypeFlags probe_types[2];
    size_t n_probe_types = 0;
    if (w->has_dmabuf_ext) probe_types[n_probe_types++] = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;
    if (w->has_host_ptr_ext) probe_types[n_probe_types++] = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT;
    const uint64_t probe_sizes[3] = {w->host_page_size, 65536u, 1048576u};
    for (size_t pt = 0; pt < n_probe_types; pt++) {
      for (size_t ps = 0; ps < 3; ps++) {
        uint64_t psz = probe_sizes[ps];
        if (psz < w->host_page_size) psz = w->host_page_size;
        VkExternalMemoryBufferCreateInfo probe_ext = {
            .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO,
            .handleTypes = probe_types[pt],
        };
        VkBufferCreateInfo probe_bci = {
            .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
            .pNext = &probe_ext,
            .size = psz,
            .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                     VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT |
                     VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
                     VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT,
            .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
        };
        VkBuffer probe_buf = VK_NULL_HANDLE;
        if (vkCreateBuffer(w->device, &probe_bci, NULL, &probe_buf) == VK_SUCCESS) {
          VkMemoryRequirements mr;
          vkGetBufferMemoryRequirements(w->device, probe_buf, &mr);
          if (mr.size > psz) {
            uint64_t pad = mr.size - psz;
            if (pad > w->buf_extra_pad) w->buf_extra_pad = pad;
          }
          vkDestroyBuffer(w->device, probe_buf, NULL);
        }
      }
    }
  }

  if (!probe_gpu_dma_coherency(w)) {
    fprintf(stderr, "kido-vk-worker: GPU coherency probe timed out; aborting init\n");
    return false;
  }

  /* Create fallback zero buffer, default linear/clamp sampler, and 1x1 2D/3D zero
     textures so uber-shaders (e.g. CoreAnimation) with statically-unused unbound
     descriptor slots execute cleanly like Apple Metal. */
  {
    VkSamplerCreateInfo dsci = {
        .sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO,
        .magFilter = VK_FILTER_LINEAR,
        .minFilter = VK_FILTER_LINEAR,
        .mipmapMode = VK_SAMPLER_MIPMAP_MODE_LINEAR,
        .addressModeU = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE,
        .addressModeV = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE,
        .addressModeW = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE,
        .maxLod = 32.0f,
    };
    (void)vkCreateSampler(w->device, &dsci, NULL, &w->dummy_sampler);

    VkBufferCreateInfo dbci = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
        .size = 4096u,
        .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    if (vkCreateBuffer(w->device, &dbci, NULL, &w->dummy_buf) == VK_SUCCESS) {
      VkMemoryRequirements dmr;
      vkGetBufferMemoryRequirements(w->device, w->dummy_buf, &dmr);
      int mt = find_memory_type(&w->mem_props, dmr.memoryTypeBits,
                                VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                    VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
      if (mt < 0) mt = find_memory_type(&w->mem_props, dmr.memoryTypeBits,
                                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
      if (mt >= 0) {
        VkMemoryAllocateInfo dmai = {
            .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
            .allocationSize = dmr.size,
            .memoryTypeIndex = (uint32_t)mt,
        };
        if (vkAllocateMemory(w->device, &dmai, NULL, &w->dummy_buf_mem) == VK_SUCCESS &&
            vkBindBufferMemory(w->device, w->dummy_buf, w->dummy_buf_mem, 0) == VK_SUCCESS) {
          void *p = NULL;
          if (vkMapMemory(w->device, w->dummy_buf_mem, 0, 4096u, 0, &p) == VK_SUCCESS) {
            memset(p, 0, 4096u);
            vkUnmapMemory(w->device, w->dummy_buf_mem);
          }
        } else {
          vkDestroyBuffer(w->device, w->dummy_buf, NULL);
          w->dummy_buf = VK_NULL_HANDLE;
          if (w->dummy_buf_mem) {
            vkFreeMemory(w->device, w->dummy_buf_mem, NULL);
            w->dummy_buf_mem = VK_NULL_HANDLE;
          }
        }
      }
    }

    for (int is3d = 0; is3d < 2; is3d++) {
      VkImageCreateInfo dici = {
          .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
          .imageType = is3d ? VK_IMAGE_TYPE_3D : VK_IMAGE_TYPE_2D,
          .format = VK_FORMAT_R8G8B8A8_UNORM,
          .extent = {1, 1, 1},
          .mipLevels = 1,
          .arrayLayers = 1,
          .samples = VK_SAMPLE_COUNT_1_BIT,
          .tiling = VK_IMAGE_TILING_OPTIMAL,
          .usage = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT,
          .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
          .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
      };
      VkImage img = VK_NULL_HANDLE;
      VkDeviceMemory mem = VK_NULL_HANDLE;
      VkImageView view = VK_NULL_HANDLE;
      if (vkCreateImage(w->device, &dici, NULL, &img) == VK_SUCCESS) {
        VkMemoryRequirements imr;
        vkGetImageMemoryRequirements(w->device, img, &imr);
        int mt = find_memory_type(&w->mem_props, imr.memoryTypeBits,
                                  VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
        if (mt < 0) mt = find_memory_type(&w->mem_props, imr.memoryTypeBits, 0);
        if (mt >= 0) {
          VkMemoryAllocateInfo imai = {
              .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
              .allocationSize = imr.size,
              .memoryTypeIndex = (uint32_t)mt,
          };
          if (vkAllocateMemory(w->device, &imai, NULL, &mem) == VK_SUCCESS &&
              vkBindImageMemory(w->device, img, mem, 0) == VK_SUCCESS) {
            VkImageViewCreateInfo ivci = {
                .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
                .image = img,
                .viewType = is3d ? VK_IMAGE_VIEW_TYPE_3D : VK_IMAGE_VIEW_TYPE_2D,
                .format = VK_FORMAT_R8G8B8A8_UNORM,
                .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1},
            };
            if (vkCreateImageView(w->device, &ivci, NULL, &view) == VK_SUCCESS) {
              if (is3d) {
                w->dummy_img_3d = img;
                w->dummy_img_3d_mem = mem;
                w->dummy_view_3d = view;
              } else {
                w->dummy_img_2d = img;
                w->dummy_img_2d_mem = mem;
                w->dummy_view_2d = view;
              }
              img = VK_NULL_HANDLE;
              mem = VK_NULL_HANDLE;
              view = VK_NULL_HANDLE;
            }
          }
        }
      }
      if (view) vkDestroyImageView(w->device, view, NULL);
      if (img) vkDestroyImage(w->device, img, NULL);
      if (mem) vkFreeMemory(w->device, mem, NULL);
    }

    if ((w->dummy_img_2d || w->dummy_img_3d) && w->aux_cmd_buf && w->aux_fence) {
      vkResetFences(w->device, 1, &w->aux_fence);
      vkResetCommandBuffer(w->aux_cmd_buf, 0);
      VkCommandBufferBeginInfo bi = {
          .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
          .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
      };
      if (vkBeginCommandBuffer(w->aux_cmd_buf, &bi) == VK_SUCCESS) {
        VkImage imgs[2] = {w->dummy_img_2d, w->dummy_img_3d};
        VkClearColorValue zero_col = {{0.0f, 0.0f, 0.0f, 0.0f}};
        VkImageSubresourceRange srr = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        for (int k = 0; k < 2; k++) {
          if (!imgs[k]) continue;
          VkImageMemoryBarrier b1 = {
              .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
              .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
              .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
              .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
              .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .image = imgs[k],
              .subresourceRange = srr,
          };
          vkCmdPipelineBarrier(w->aux_cmd_buf, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
                               VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b1);
          vkCmdClearColorImage(w->aux_cmd_buf, imgs[k], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                               &zero_col, 1, &srr);
          VkImageMemoryBarrier b2 = {
              .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
              .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
              .dstAccessMask = VK_ACCESS_SHADER_READ_BIT,
              .oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
              .newLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
              .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .image = imgs[k],
              .subresourceRange = srr,
          };
          vkCmdPipelineBarrier(w->aux_cmd_buf, VK_PIPELINE_STAGE_TRANSFER_BIT,
                               VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 0, NULL, 0, NULL, 1, &b2);
        }
        if (vkEndCommandBuffer(w->aux_cmd_buf) == VK_SUCCESS) {
          VkSubmitInfo si = {
              .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
              .commandBufferCount = 1,
              .pCommandBuffers = &w->aux_cmd_buf,
          };
          if (vkQueueSubmit(w->queue, 1, &si, w->aux_fence) == VK_SUCCESS) {
            (void)vkWaitForFences(w->device, 1, &w->aux_fence, VK_TRUE, 5000000000ULL);
          }
        }
      }
    }
  }

  /* Split compute/gfx chunks only on probed non-preemptive small GPUs (e.g. Broadcom V3D)
     or when an explicit control-plane quota flag is configured; preemptive GPUs run uncapped. */
  w->small_gpu = vk_is_small_gpu(&w->props, &w->mem_props);
  w->max_chunk_dispatches =
      w->cfg_chunk_dispatches > 0 ? w->cfg_chunk_dispatches : (w->small_gpu ? KMTL_CHUNK_MAX_DISP_SM : 0u);
  w->max_chunk_workgroups =
      w->cfg_chunk_workgroups > 0 ? w->cfg_chunk_workgroups : (w->small_gpu ? KMTL_CHUNK_MAX_WG_SM : 0ULL);

  const char *tier_name = (w->buf_tier == KMTL_BUF_TIER_DMABUF)     ? "dmabuf"
                          : (w->buf_tier == KMTL_BUF_TIER_HOST_PTR) ? "host_ptr"
                                                                    : "staging";
  fprintf(stderr,
          "kido-vk-worker: GPU=%s (graphics=%d subgroup=%u fp16=%d bf16=%d coop16=%d coop32=%d bc=%s tier=%s dma_coherent=%d vmm_coherent=%d small_gpu=%d timestamps=%d init_slots=%u max_inflight=%u chunk_disp=%u chunk_wg=%llu pad=%llu)\n",
          w->props.deviceName, w->has_graphics ? 1 : 0, w->subgroup_size, w->has_fp16 ? 1 : 0,
          w->has_bf16 ? 1 : 0, w->has_coop_matrix_fp16_8x8 ? 1 : 0,
          w->has_coop_matrix_fp32_8x8 ? 1 : 0,
          w->has_texture_compression_bc ? "hw" : (w->force_sw_bc ? "sw-forced" : "sw"),
          tier_name, w->dma_coherent ? 1 : 0,
          w->vmm_dma_coherent ? 1 : 0, w->small_gpu ? 1 : 0, w->has_timestamps ? 1 : 0,
          init_slots, w->max_inflight_cmds, w->max_chunk_dispatches,
          (unsigned long long)w->max_chunk_workgroups, (unsigned long long)w->buf_extra_pad);
  return true;
}

static void vk_destroy_device_objects(worker_t *w) {
  if (w->device) {
    if (w->slots_in_flight > 0) drain_all_inflight(w);
    vkDeviceWaitIdle(w->device);
    if (w->dummy_view_3d) {
      vkDestroyImageView(w->device, w->dummy_view_3d, NULL);
      w->dummy_view_3d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_3d) {
      vkDestroyImage(w->device, w->dummy_img_3d, NULL);
      w->dummy_img_3d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_3d_mem) {
      vkFreeMemory(w->device, w->dummy_img_3d_mem, NULL);
      w->dummy_img_3d_mem = VK_NULL_HANDLE;
    }
    if (w->dummy_view_2d) {
      vkDestroyImageView(w->device, w->dummy_view_2d, NULL);
      w->dummy_view_2d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_2d) {
      vkDestroyImage(w->device, w->dummy_img_2d, NULL);
      w->dummy_img_2d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_2d_mem) {
      vkFreeMemory(w->device, w->dummy_img_2d_mem, NULL);
      w->dummy_img_2d_mem = VK_NULL_HANDLE;
    }
    if (w->dummy_buf) {
      vkDestroyBuffer(w->device, w->dummy_buf, NULL);
      w->dummy_buf = VK_NULL_HANDLE;
    }
    if (w->dummy_buf_mem) {
      vkFreeMemory(w->device, w->dummy_buf_mem, NULL);
      w->dummy_buf_mem = VK_NULL_HANDLE;
    }
    if (w->dummy_sampler) {
      vkDestroySampler(w->device, w->dummy_sampler, NULL);
      w->dummy_sampler = VK_NULL_HANDLE;
    }
    if (w->xfer_staging_ptr && w->xfer_staging_mem) {
      vkUnmapMemory(w->device, w->xfer_staging_mem);
      w->xfer_staging_ptr = NULL;
    }
    if (w->xfer_staging_buf) {
      vkDestroyBuffer(w->device, w->xfer_staging_buf, NULL);
      w->xfer_staging_buf = VK_NULL_HANDLE;
    }
    if (w->xfer_staging_mem) {
      vkFreeMemory(w->device, w->xfer_staging_mem, NULL);
      w->xfer_staging_mem = VK_NULL_HANDLE;
    }
    for (size_t i = 0; i < w->all_slots_len; i++) {
      cmd_slot_destroy(w, w->all_slots[i]);
    }
    free(w->all_slots);
    free(w->free_slots);
    free(w->inflight);
    w->all_slots = NULL;
    w->all_slots_len = 0;
    w->all_slots_cap = 0;
    w->free_slots = NULL;
    w->free_slots_len = 0;
    w->free_slots_cap = 0;
    w->inflight = NULL;
    w->inflight_cap = 0;
    w->slot_head = 0;
    w->slot_tail = 0;
    w->slots_in_flight = 0;
    if (w->aux_fence) {
      vkDestroyFence(w->device, w->aux_fence, NULL);
      w->aux_fence = VK_NULL_HANDLE;
    }
    if (w->aux_cmd_buf && w->cmd_pool) {
      vkFreeCommandBuffers(w->device, w->cmd_pool, 1, &w->aux_cmd_buf);
      w->aux_cmd_buf = VK_NULL_HANDLE;
    }
    if (w->cmd_pool) {
      vkDestroyCommandPool(w->device, w->cmd_pool, NULL);
      w->cmd_pool = VK_NULL_HANDLE;
    }
    vkDestroyDevice(w->device, NULL);
    w->device = VK_NULL_HANDLE;
  }
  if (w->instance) {
    vkDestroyInstance(w->instance, NULL);
    w->instance = VK_NULL_HANDLE;
  }
}

static vk_client_t *find_client(worker_t *w, uint32_t cid) {
  if (cid == 0) return NULL;
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (w->clients[i].active && w->clients[i].client_id == cid) return &w->clients[i];
  }
  return NULL;
}

static bool has_client(worker_t *w, uint32_t cid) {
  return find_client(w, cid) != NULL;
}

static struct kmtl_queue_completion *queue_comp_slot(worker_t *w, const vk_queue_t *q) {
  if (!w->shm_base || !q || q->comp_slot_idx == 0) return NULL;
  vk_client_t *c = find_client(w, q->client_id);
  if (!c || c->comp_len == 0 || q->comp_slot_idx > c->comp_slot_count) return NULL;
  return ((struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off)) + (q->comp_slot_idx - 1u);
}

static void release_queue_comp_slot(worker_t *w, vk_queue_t *q, int32_t err_status) {
  if (!q || q->comp_slot_idx == 0) return;
  vk_client_t *c = find_client(w, q->client_id);
  if (c && c->comp_len > 0 && w->shm_base && q->comp_slot_idx <= c->comp_slot_count) {
    uint32_t idx = q->comp_slot_idx - 1u;
    struct kmtl_queue_completion *cslot =
        ((struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off)) + idx;
    if (err_status != KMTL_OK) {
      __atomic_store_n(&cslot->last_error, err_status, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&cslot->generation, 0u, __ATOMIC_RELEASE);
    if (idx < KMTL_MAX_COMPLETION_SLOTS) {
      c->comp_used_mask &= ~(1ULL << idx);
    }
  }
  q->comp_slot_idx = 0;
  q->comp_gen = 0;
  q->published_seq = 0;
}

static void release_client_comp_page(worker_t *w, vk_client_t *c) {
  if (!c || c->comp_len == 0) return;
  if (w->shm_base && c->comp_shm_off <= w->shm_size && c->comp_len <= w->shm_size - c->comp_shm_off) {
    struct kmtl_queue_completion *slots = (struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off);
    for (uint32_t i = 0; i < c->comp_slot_count; i++) {
      __atomic_store_n(&slots[i].last_error, KMTL_ERR_IO, __ATOMIC_RELAXED);
      __atomic_store_n(&slots[i].generation, 0u, __ATOMIC_RELEASE);
    }
  }
  kmtl_shm_free(&w->shm_alloc, c->comp_shm_off, c->comp_len);
  if (w->used_bytes >= c->comp_len) w->used_bytes -= c->comp_len;
  else w->used_bytes = 0;
  c->comp_shm_off = 0;
  c->comp_len = 0;
  c->comp_slot_count = 0;
  c->comp_used_mask = 0;
  memset(c->comp_slot_gen, 0, sizeof(c->comp_slot_gen));
}

static void publish_queue_scheduled(worker_t *w, vk_queue_t *q, uint64_t seq) {
  struct kmtl_queue_completion *cslot = queue_comp_slot(w, q);
  if (!cslot || seq == 0) return;
  uint64_t prev = __atomic_load_n(&cslot->scheduled_seq, __ATOMIC_RELAXED);
  if (seq > prev) {
    __atomic_store_n(&cslot->scheduled_seq, seq, __ATOMIC_RELEASE);
  }
}

static void publish_queue_completed(worker_t *w, vk_queue_t *q) {
  struct kmtl_queue_completion *cslot = queue_comp_slot(w, q);
  if (!cslot || q->completed_seq <= q->published_seq) return;
  __atomic_store_n(&cslot->gpu_start_ns, q->last_start_ns, __ATOMIC_RELAXED);
  __atomic_store_n(&cslot->gpu_end_ns, q->last_end_ns, __ATOMIC_RELAXED);
  uint64_t prev_sched = __atomic_load_n(&cslot->scheduled_seq, __ATOMIC_RELAXED);
  if (q->completed_seq > prev_sched) {
    __atomic_store_n(&cslot->scheduled_seq, q->completed_seq, __ATOMIC_RELAXED);
  }
  __atomic_store_n(&cslot->completed_seq, q->completed_seq, __ATOMIC_RELEASE);
  q->published_seq = q->completed_seq;
}

static void publish_queue_error(worker_t *w, vk_queue_t *q, uint64_t seq, int32_t err_status) {
  struct kmtl_queue_completion *cslot = queue_comp_slot(w, q);
  if (!cslot) return;
  __atomic_store_n(&cslot->last_error, err_status, __ATOMIC_RELAXED);
  uint64_t prev_err_seq = __atomic_load_n(&cslot->error_seq, __ATOMIC_RELAXED);
  if (seq > 0 && (prev_err_seq == 0 || seq < prev_err_seq)) {
    __atomic_store_n(&cslot->error_seq, seq, __ATOMIC_RELAXED);
  }
  uint64_t prev_comp = __atomic_load_n(&cslot->completed_seq, __ATOMIC_RELAXED);
  if (seq > prev_comp) {
    __atomic_store_n(&cslot->completed_seq, seq, __ATOMIC_RELEASE);
  } else {
    __atomic_thread_fence(__ATOMIC_RELEASE);
  }
}

static void publish_all_pending_completions(worker_t *w) {
  if (w->deferred_flush_count > 0) return;
  for (size_t i = 0; i < w->queues_cap; i++) {
    vk_queue_t *q = &w->queues[i];
    if (q->active && q->comp_slot_idx > 0 && q->completed_seq > q->published_seq) {
      publish_queue_completed(w, q);
    }
  }
}

static void destroy_buffer_slot_now(worker_t *w, vk_buffer_t *b) {
  if (!b->active) return;
  if (b->flush_deferred) {
    b->flush_deferred = false;
    if (w->deferred_flush_count > 0) w->deferred_flush_count--;
  }
  if (b->gpu_dirty) {
    b->gpu_dirty = false;
    if (w->gpu_dirty_count > 0) w->gpu_dirty_count--;
  }
  if (b->mapped && b->memory) {
    vkUnmapMemory(w->device, b->memory);
    b->mapped = NULL;
  }
  if (b->buffer) vkDestroyBuffer(w->device, b->buffer, NULL);
  if (b->memory) vkFreeMemory(w->device, b->memory, NULL);
  if (b->dmabuf_fd >= 0) close(b->dmabuf_fd);
  uint64_t freelen = b->shm_len ? b->shm_len : b->aligned_len;
  if (w->used_bytes >= freelen) w->used_bytes -= freelen;
  else w->used_bytes = 0;
  kmtl_shm_free(&w->shm_alloc, b->shm_offset, freelen);
  memset(b, 0, sizeof(*b));
  b->dmabuf_fd = -1;
}

static void destroy_buffer_slot(worker_t *w, vk_buffer_t *b) {
  if (!b->active) return;
  if (b->inflight_refs > 0) {
    /* Keep slot pinned and client_id charged to quota until in-flight GPU work retires. */
    b->pending_destroy = true;
    b->handle = 0;
    return;
  }
  destroy_buffer_slot_now(w, b);
}

static void destroy_library_slot(worker_t *w, vk_library_t *l) {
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

static void destroy_function_slot(worker_t *w, vk_function_t *f) {
  if (!f->active) return;
  /* SPIR-V words are owned by refcounted f->spec; quota releases on final spec release. */
  if (!f->spec || f->spirv != f->spec->spirv) {
    free(f->spirv);
  }
  free(f->consts);
  fn_spec_release(w, f->spec);
  memset(f, 0, sizeof(*f));
}

static void destroy_pipeline_slot_now(worker_t *w, vk_pipeline_t *p) {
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

static void destroy_pipeline_slot(worker_t *w, vk_pipeline_t *p) {
  if (!p->active) return;
  if (p->inflight_refs > 0) {
    /* Keep client_id charged to quota until in-flight GPU work retires. */
    p->pending_destroy = true;
    p->handle = 0;
    return;
  }
  destroy_pipeline_slot_now(w, p);
}

static void backing_release(worker_t *w, vk_image_backing_t *bk) {
  if (!bk) return;
  if (bk->ref_count > 1u) {
    bk->ref_count--;
    return;
  }
  if (bk->plane1_backing) {
    backing_release(w, bk->plane1_backing);
    bk->plane1_backing = NULL;
  }
  if (w->tex_vram_bytes >= bk->allocated_bytes) w->tex_vram_bytes -= bk->allocated_bytes;
  else w->tex_vram_bytes = 0ULL;
  if (bk->image) vkDestroyImage(w->device, bk->image, NULL);
  if (bk->memory) vkFreeMemory(w->device, bk->memory, NULL);
  free(bk);
}

static void destroy_texture_slot_now(worker_t *w, vk_texture_t *t) {
  if (!t->active) return;
  if (t->attach_view && t->attach_view != t->sample_view) {
    vkDestroyImageView(w->device, t->attach_view, NULL);
  }
  if (t->sample_view) {
    vkDestroyImageView(w->device, t->sample_view, NULL);
  }
  backing_release(w, t->backing);
  memset(t, 0, sizeof(*t));
}

static void destroy_texture_slot(worker_t *w, vk_texture_t *t) {
  if (!t->active) return;
  if (t->inflight_refs > 0) {
    t->pending_destroy = true;
    t->handle = 0;
    return;
  }
  destroy_texture_slot_now(w, t);
}

static void destroy_sampler_slot_now(worker_t *w, vk_sampler_t *s) {
  if (!s->active) return;
  if (s->sampler) vkDestroySampler(w->device, s->sampler, NULL);
  memset(s, 0, sizeof(*s));
}

static void destroy_sampler_slot(worker_t *w, vk_sampler_t *s) {
  if (!s->active) return;
  if (s->inflight_refs > 0) {
    s->pending_destroy = true;
    s->handle = 0;
    return;
  }
  destroy_sampler_slot_now(w, s);
}

static void destroy_depth_stencil_slot(vk_depth_stencil_t *d) {
  if (!d->active) return;
  memset(d, 0, sizeof(*d));
}

static void destroy_render_pipeline_slot_now(worker_t *w, vk_render_pipeline_t *rp) {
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

static void destroy_render_pipeline_slot(worker_t *w, vk_render_pipeline_t *rp) {
  if (!rp->active) return;
  if (rp->inflight_refs > 0) {
    rp->pending_destroy = true;
    rp->handle = 0;
    return;
  }
  destroy_render_pipeline_slot_now(w, rp);
}

static void air_sandbox_kill(worker_t *w);

static void surface_drop_tex_cb(uint64_t tex_handle, void *ctx) {
  worker_t *w = (worker_t *)ctx;
  if (!w || tex_handle == 0u) return;
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active && !w->textures[i].pending_destroy &&
        w->textures[i].handle == tex_handle) {
      destroy_texture_slot(w, &w->textures[i]);
      return;
    }
  }
}

static bool close_client(worker_t *w, uint32_t cid, bool already_drained) {
  if (!already_drained) {
    if (!drain_client_inflight(w, cid)) return false;
  }
  if (w->surfaces_init) {
    kmtl_surface_close_client(&w->surfaces, cid, surface_drop_tex_cb, w);
  }
  if (w->air_sb_pid > 0 && (cid == 0u || w->air_sb_client_id == cid)) {
    air_sandbox_kill(w);
  }
  for (size_t i = 0; i < w->queues_cap; i++) {
    if (w->queues[i].active && w->queues[i].client_id == cid) {
      release_queue_comp_slot(w, &w->queues[i], KMTL_ERR_IO);
      memset(&w->queues[i], 0, sizeof(w->queues[i]));
    }
  }
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (w->clients[i].active && w->clients[i].client_id == cid) {
      release_client_comp_page(w, &w->clients[i]);
      memset(&w->clients[i], 0, sizeof(w->clients[i]));
      if (w->active_clients > 0) w->active_clients--;
    }
  }
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (w->render_pipelines[i].active && w->render_pipelines[i].client_id == cid) {
      destroy_render_pipeline_slot(w, &w->render_pipelines[i]);
    }
  }
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active && w->accel_structs[i].client_id == cid) {
      if (w->accel_structs[i].inflight_refs > 0) {
        w->accel_structs[i].pending_destroy = true;
      } else {
        vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &w->accel_structs[i]);
      }
    }
  }
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active && w->depth_stencils[i].client_id == cid) {
      destroy_depth_stencil_slot(&w->depth_stencils[i]);
    }
  }
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (w->samplers[i].active && w->samplers[i].client_id == cid) {
      destroy_sampler_slot(w, &w->samplers[i]);
    }
  }
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active && w->textures[i].client_id == cid) {
      destroy_texture_slot(w, &w->textures[i]);
    }
  }
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active && w->pipelines[i].client_id == cid) destroy_pipeline_slot(w, &w->pipelines[i]);
  }
  for (size_t i = 0; i < w->functions_cap; i++) {
    if (w->functions[i].active && w->functions[i].client_id == cid) destroy_function_slot(w, &w->functions[i]);
  }
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (w->libraries[i].active && w->libraries[i].client_id == cid) destroy_library_slot(w, &w->libraries[i]);
  }
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && w->buffers[i].client_id == cid) destroy_buffer_slot(w, &w->buffers[i]);
  }
  return true;
}

static bool reset_all(worker_t *w) {
  if (w->aux_gpu_fault) {
    if (!w->device || vkDeviceWaitIdle(w->device) != VK_SUCCESS) {
      return false;
    }
    w->aux_gpu_fault = false;
  }
  bool drained = drain_all_inflight(w);
  bool idle_ok = !w->device || (vkDeviceWaitIdle(w->device) == VK_SUCCESS);
  if (!drained && !idle_ok) {
    return false;
  }
  if (!drained && idle_ok) {
    /* GPU is confirmed idle after vkDeviceWaitIdle; safely reclaim orphaned slots. */
    w->slot_head = 0;
    w->slot_tail = 0;
    w->slots_in_flight = 0;
    w->deferred_flush_count = 0;
    w->gpu_dirty_count = 0;
  }
  if (idle_ok && w->device) {
    cmd_slot_trim_idle(w, KMTL_INIT_CMD_SLOTS);
  }
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (w->clients[i].active) close_client(w, w->clients[i].client_id, true);
  }
  if (w->surfaces_init) {
    kmtl_surface_table_clear(&w->surfaces);
  }
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (w->render_pipelines[i].active) {
      w->render_pipelines[i].inflight_refs = 0;
      destroy_render_pipeline_slot_now(w, &w->render_pipelines[i]);
    }
  }
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active) {
      w->accel_structs[i].inflight_refs = 0;
      vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &w->accel_structs[i]);
    }
  }
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active) destroy_depth_stencil_slot(&w->depth_stencils[i]);
  }
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (w->samplers[i].active) {
      w->samplers[i].inflight_refs = 0;
      destroy_sampler_slot_now(w, &w->samplers[i]);
    }
  }
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active) {
      w->textures[i].inflight_refs = 0;
      destroy_texture_slot_now(w, &w->textures[i]);
    }
  }
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active) {
      w->pipelines[i].inflight_refs = 0;
      destroy_pipeline_slot_now(w, &w->pipelines[i]);
    }
  }
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (w->buffers[i].active) {
      w->buffers[i].inflight_refs = 0;
      w->buffers[i].inflight_write_refs = 0;
      destroy_buffer_slot_now(w, &w->buffers[i]);
    }
  }
  for (size_t i = 0; i < w->all_slots_len; i++) {
    slot_scrub_staging(w, w->all_slots[i]);
  }
  w->tex_vram_bytes = 0ULL;
  w->used_bytes = 0ULL;
  w->next_buf_handle = 1ULL;
  w->handles_wrapped = false;
  return true;
}

static ptrdiff_t find_texture_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active && !w->textures[i].pending_destroy &&
        w->textures[i].handle == h && w->textures[i].client_id == cid) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

static vk_texture_t *find_texture(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_texture_idx(w, h, cid);
  return idx >= 0 ? &w->textures[idx] : NULL;
}

static ptrdiff_t find_sampler_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (w->samplers[i].active && !w->samplers[i].pending_destroy &&
        w->samplers[i].handle == h && w->samplers[i].client_id == cid) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

static vk_sampler_t *find_sampler(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_sampler_idx(w, h, cid);
  return idx >= 0 ? &w->samplers[idx] : NULL;
}

static vk_depth_stencil_t *find_depth_stencil(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return NULL;
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active && w->depth_stencils[i].handle == h &&
        w->depth_stencils[i].client_id == cid) {
      return &w->depth_stencils[i];
    }
  }
  return NULL;
}

static ptrdiff_t find_render_pipeline_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (w->render_pipelines[i].active && !w->render_pipelines[i].pending_destroy &&
        w->render_pipelines[i].handle == h && w->render_pipelines[i].client_id == cid) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

static vk_render_pipeline_t *find_render_pipeline(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_render_pipeline_idx(w, h, cid);
  return idx >= 0 ? &w->render_pipelines[idx] : NULL;
}

static ptrdiff_t find_buffer_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && !w->buffers[i].pending_destroy &&
        w->buffers[i].handle == h && w->buffers[i].client_id == cid) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

static vk_buffer_t *find_buffer(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_buffer_idx(w, h, cid);
  return idx >= 0 ? &w->buffers[idx] : NULL;
}

static vk_library_t *find_library(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return NULL;
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (w->libraries[i].active && w->libraries[i].handle == h && w->libraries[i].client_id == cid)
      return &w->libraries[i];
  }
  return NULL;
}

static vk_function_t *find_function(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return NULL;
  for (size_t i = 0; i < w->functions_cap; i++) {
    if (w->functions[i].active && w->functions[i].handle == h && w->functions[i].client_id == cid)
      return &w->functions[i];
  }
  return NULL;
}

static ptrdiff_t find_pipeline_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active && !w->pipelines[i].pending_destroy &&
        w->pipelines[i].handle == h && w->pipelines[i].client_id == cid) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

static vk_pipeline_t *find_pipeline(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_pipeline_idx(w, h, cid);
  return idx >= 0 ? &w->pipelines[idx] : NULL;
}

static vk_queue_t *find_queue(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return NULL;
  for (size_t i = 0; i < w->queues_cap; i++) {
    if (w->queues[i].active && w->queues[i].handle == h && w->queues[i].client_id == cid)
      return &w->queues[i];
  }
  return NULL;
}

#if !defined(__aarch64__)
static void dmabuf_sync(int fd, uint64_t flags) {
  if (fd < 0) return;
  struct dma_buf_sync s = {.flags = flags};
  while (ioctl(fd, DMA_BUF_IOCTL_SYNC, &s) < 0 && errno == EINTR) {}
}
#endif

static int create_udmabuf_with_guard(int udmabuf_fd,
                                     int shm_fd,
                                     uint64_t shm_offset,
                                     uint64_t shm_len,
                                     uint64_t guard_len) {
  if (guard_len == 0) {
    struct udmabuf_create uc = {
        .memfd = (uint32_t)shm_fd,
        .flags = UDMABUF_FLAGS_CLOEXEC,
        .offset = shm_offset,
        .size = shm_len,
    };
    return ioctl(udmabuf_fd, UDMABUF_CREATE, &uc);
  }

  /* Append an isolated zero guard page (never mapped into guest BAR4) so drivers
     with TMU tail padding (e.g. Broadcom v3dv +256B) stay 100% zero-copy even for
     exact page-multiple buffers without over-allocating guest SHM aperture. */
  int guard_fd = memfd_create("kido-vk-guard", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (guard_fd < 0) return -1;
  if (ftruncate(guard_fd, (off_t)guard_len) != 0) {
    close(guard_fd);
    return -1;
  }
  if (fcntl(guard_fd, F_ADD_SEALS, F_SEAL_SHRINK) != 0) {
    close(guard_fd);
    return -1;
  }

  struct {
    struct udmabuf_create_list hdr;
    struct udmabuf_create_item items[2];
  } req;
  memset(&req, 0, sizeof(req));
  req.hdr.flags = UDMABUF_FLAGS_CLOEXEC;
  req.hdr.count = 2;
  req.items[0].memfd = (uint32_t)shm_fd;
  req.items[0].offset = shm_offset;
  req.items[0].size = shm_len;
  req.items[1].memfd = (uint32_t)guard_fd;
  req.items[1].offset = 0;
  req.items[1].size = guard_len;

  int dfd = ioctl(udmabuf_fd, UDMABUF_CREATE_LIST, &req);
  close(guard_fd);
  return dfd;
}

static bool try_alloc_dmabuf_vk_buffer(worker_t *w,
                                       uint64_t shm_offset,
                                       uint64_t buf_len,
                                       uint64_t shm_len,
                                       VkBuffer *out_buf,
                                       VkDeviceMemory *out_mem,
                                       int *out_dmabuf_fd,
                                       uint64_t *out_need_shm_len) {
  if (out_need_shm_len) *out_need_shm_len = 0;
  if (getenv("KIDO_VK_NO_DMABUF") != NULL) return false;
  if (w->udmabuf_fd < 0 || !w->has_dmabuf_ext || w->shm_fd < 0) return false;
  if (shm_len < buf_len) return false;

  VkExternalMemoryBufferCreateInfo ext_bci = {
      .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO,
      .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
  };
  VkBufferUsageFlags buf_usage =
      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
      VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT |
      VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
      VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT;
  if (w->has_raytracing) {
    buf_usage |= VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT |
                 VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR;
  }
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .pNext = &ext_bci,
      .size = buf_len,
      .usage = buf_usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) {
    return false;
  }

  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  if (mr.size > buf_len) {
    uint64_t pad = mr.size - buf_len;
    if (pad > w->buf_extra_pad) w->buf_extra_pad = pad;
  }

  uint64_t need_len = align_up(mr.size > buf_len ? mr.size : buf_len, w->host_page_size);
  if (need_len == 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  uint64_t alloc_size = shm_len;
  uint64_t guard_len = 0;
  if (need_len > shm_len) {
    if (out_need_shm_len != NULL) {
      *out_need_shm_len = need_len;
      vkDestroyBuffer(w->device, buf, NULL);
      return false;
    }
    guard_len = need_len - shm_len;
    alloc_size = need_len;
  }

  int dfd = create_udmabuf_with_guard(w->udmabuf_fd, w->shm_fd, shm_offset, shm_len, guard_len);
  if (dfd < 0) {
    if (!w->logged_dmabuf_fallback) {
      w->logged_dmabuf_fallback = true;
      fprintf(stderr,
              "kido-vk-worker: WARNING: UDMABUF_CREATE failed for %llu MiB buffer (%s); "
              "falling back to staging copies (check /sys/module/udmabuf/parameters/size_limit_mb)\n",
              (unsigned long long)(alloc_size >> 20), strerror(errno));
    }
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  VkMemoryFdPropertiesKHR fd_props = {.sType = VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR};
  if (w->pfn_get_mem_fd_props(w->device, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT, dfd, &fd_props) !=
      VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    close(dfd);
    return false;
  }

  uint32_t valid_bits = mr.memoryTypeBits & fd_props.memoryTypeBits;
  int mtype = find_memory_type(&w->mem_props, valid_bits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mtype < 0) mtype = find_memory_type(&w->mem_props, valid_bits, 0);
  if (mtype < 0 || mr.size > alloc_size) {
    vkDestroyBuffer(w->device, buf, NULL);
    close(dfd);
    return false;
  }

  int import_fd = fcntl(dfd, F_DUPFD_CLOEXEC, 0);
  if (import_fd < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    close(dfd);
    return false;
  }

  VkMemoryAllocateFlagsInfo afi = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
      .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
  };
  VkMemoryDedicatedAllocateInfo ded = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
      .pNext = w->has_raytracing ? &afi : NULL,
      .buffer = buf,
  };
  VkImportMemoryFdInfoKHR imp = {
      .sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR,
      .pNext = &ded,
      .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
      .fd = import_fd,
  };
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .pNext = &imp,
      .allocationSize = alloc_size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    close(import_fd);
    vkDestroyBuffer(w->device, buf, NULL);
    close(dfd);
    return false;
  }
  if (vkBindBufferMemory(w->device, buf, mem, 0) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    close(dfd);
    return false;
  }
#if !defined(__aarch64__)
  dmabuf_sync(dfd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
#endif
  w->last_import_mem_flags = w->mem_props.memoryTypes[mtype].propertyFlags;
  *out_buf = buf;
  *out_mem = mem;
  *out_dmabuf_fd = dfd;
  return true;
}

static uint64_t host_ptr_eff_align(const worker_t *w) {
  uint64_t a = w->host_page_size;
  if (w->host_ptr_align > a) {
    /* Only accept valid power-of-two alignments up to 64 KiB. */
    if ((w->host_ptr_align & (w->host_ptr_align - 1u)) != 0 || w->host_ptr_align > 65536u) {
      return 0;
    }
    a = w->host_ptr_align;
  }
  return a;
}

static bool try_alloc_host_ptr_vk_buffer(worker_t *w,
                                         uint64_t shm_offset,
                                         uint64_t buf_len,
                                         uint64_t shm_len,
                                         VkBuffer *out_buf,
                                         VkDeviceMemory *out_mem) {
  if (getenv("KIDO_VK_NO_HOST_PTR") != NULL) return false;
  if (!w->has_host_ptr_ext || !w->pfn_get_mem_host_ptr_props || !w->shm_base) return false;
  if (shm_len < buf_len || shm_offset > w->shm_size || shm_len > w->shm_size - shm_offset) return false;

  uint64_t align = host_ptr_eff_align(w);
  if (align == 0 || (shm_offset % align) != 0 || (shm_len % align) != 0 ||
      (((uintptr_t)w->shm_base) % align) != 0) {
    return false;
  }

  VkExternalMemoryBufferCreateInfo ext_bci = {
      .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO,
      .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT,
  };
  VkBufferUsageFlags buf_usage =
      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
      VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT |
      VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
      VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT;
  if (w->has_raytracing) {
    buf_usage |= VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT |
                 VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR;
  }
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .pNext = &ext_bci,
      .size = buf_len,
      .usage = buf_usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) return false;

  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  if (mr.size > shm_len) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  void *host_ptr = w->shm_base + shm_offset;
  VkMemoryHostPointerPropertiesEXT hp_props = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_HOST_POINTER_PROPERTIES_EXT,
  };
  if (w->pfn_get_mem_host_ptr_props(w->device, VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT,
                                    host_ptr, &hp_props) != VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  uint32_t valid_bits = mr.memoryTypeBits & hp_props.memoryTypeBits;
#if defined(__aarch64__)
  /* On ARM64 UMA drivers (e.g. Mali-G720) that only expose HOST_VISIBLE | HOST_CACHED
     for VK_EXT_external_memory_host, allow fallback here because probe_gpu_dma_coherency()
     verifies hardware coherency or activates explicit ARM64 PoC cache sync. */
  const bool allow_host_cached = true;
#else
  /* Require HOST_COHERENT so GPU-side visibility is guaranteed across submit/fence boundaries. */
  const bool allow_host_cached = false;
#endif
  int mtype = select_host_ptr_memory_type(&w->mem_props, valid_bits, allow_host_cached);
  if (mtype < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  VkImportMemoryHostPointerInfoEXT imp = {
      .sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT,
      .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT,
      .pHostPointer = host_ptr,
  };
  VkMemoryAllocateFlagsInfo hp_afi = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
      .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
  };
  if (w->has_raytracing) imp.pNext = &hp_afi;
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .pNext = &imp,
      .allocationSize = shm_len,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  if (vkBindBufferMemory(w->device, buf, mem, 0) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  w->last_import_mem_flags = w->mem_props.memoryTypes[mtype].propertyFlags;
  *out_buf = buf;
  *out_mem = mem;
  return true;
}

#if defined(__aarch64__)
static bool path_exists(const char *p) {
  struct stat st;
  return stat(p, &st) == 0;
}

static fw_dma_coh_t check_of_node_dma_coherent(const char *dev_path, bool *out_found_of_node) {
  *out_found_of_node = false;
  char sys_cur[PATH_MAX];
  char of_link[PATH_MAX];
  char cur[PATH_MAX];
  if (!realpath(dev_path, sys_cur)) return FW_DMA_COH_UNKNOWN;

  /* Check device of_node directly, then walk up parent sysfs devices (e.g. PCIe host bridge). */
  bool resolved_of = false;
  for (int up = 0; up < 8; up++) {
    if (snprintf(of_link, sizeof(of_link), "%s/of_node", sys_cur) < (int)sizeof(of_link) &&
        realpath(of_link, cur) != NULL) {
      resolved_of = true;
      break;
    }
    if (strcmp(sys_cur, "/sys/devices") == 0 || strcmp(sys_cur, "/sys") == 0 || strcmp(sys_cur, "/") == 0) break;
    char *slash = strrchr(sys_cur, '/');
    if (!slash || slash == sys_cur) break;
    *slash = '\0';
  }
  if (!resolved_of) return FW_DMA_COH_UNKNOWN;

  *out_found_of_node = true;
  for (int depth = 0; depth < 16; depth++) {
    char prop[PATH_MAX];
    if (snprintf(prop, sizeof(prop), "%s/dma-noncoherent", cur) < (int)sizeof(prop) && path_exists(prop)) {
      return FW_DMA_COH_NO;
    }
    if (snprintf(prop, sizeof(prop), "%s/dma-coherent", cur) < (int)sizeof(prop) && path_exists(prop)) {
      return FW_DMA_COH_YES;
    }
    if (strcmp(cur, "/sys/firmware/devicetree/base") == 0 || strcmp(cur, "/") == 0) break;
    char *slash = strrchr(cur, '/');
    if (!slash || slash == cur) break;
    *slash = '\0';
  }
  return FW_DMA_COH_UNKNOWN;
}

static fw_dma_coh_t detect_fw_dma_coherent(const worker_t *w) {
  char dev_path[PATH_MAX];
  dev_path[0] = '\0';
  if (w->has_pci_bus_info) {
    snprintf(dev_path, sizeof(dev_path), "/sys/bus/pci/devices/%04x:%02x:%02x.%u",
             w->pci_domain, w->pci_bus, w->pci_device, w->pci_function);
  } else if (w->has_drm_props && w->drm_render_major >= 0) {
    snprintf(dev_path, sizeof(dev_path), "/sys/dev/char/%lld:%lld/device",
             (long long)w->drm_render_major, (long long)w->drm_render_minor);
  } else if (w->has_drm_props && w->drm_primary_major >= 0) {
    snprintf(dev_path, sizeof(dev_path), "/sys/dev/char/%lld:%lld/device",
             (long long)w->drm_primary_major, (long long)w->drm_primary_minor);
  }
  if (dev_path[0] != '\0') {
    bool found_of = false;
    fw_dma_coh_t dt_coh = check_of_node_dma_coherent(dev_path, &found_of);
    if (found_of) return dt_coh;
  }
  /* ARM64 ACPI server/workstation without DT (e.g. Grace Blackwell/Hopper, Graviton, Ampere):
     candidate for empirical L1-hot hardware coherency verification below. */
  if (!path_exists("/sys/firmware/devicetree/base") && path_exists("/sys/firmware/acpi")) {
    return FW_DMA_COH_YES;
  }
  return FW_DMA_COH_UNKNOWN;
}
#endif

static bool probe_gpu_dma_coherency(worker_t *w) {
  w->buf_tier = KMTL_BUF_TIER_STAGING;
  w->dma_coherent = false;
  w->vmm_dma_coherent = true;
  w->last_import_mem_flags = 0;
  if (!w->shm_base || w->shm_size < 65536u) return true;

  const uint64_t probe_bytes = 65536u;
  uint64_t probe_shm_dmabuf = align_up(probe_bytes + w->buf_extra_pad, w->host_page_size);
  if (probe_shm_dmabuf == 0 || probe_shm_dmabuf > w->shm_size) probe_shm_dmabuf = probe_bytes;

  uint64_t hp_align = host_ptr_eff_align(w);
  uint64_t probe_shm_hp = hp_align ? align_up(probe_bytes + w->buf_extra_pad, hp_align) : 0;
  if (probe_shm_hp > w->shm_size) probe_shm_hp = 0;

  uint64_t probe_shm = probe_shm_dmabuf;
  (void)probe_shm;
  VkBuffer buf = VK_NULL_HANDLE;
  VkDeviceMemory mem = VK_NULL_HANDLE;
  int dfd = -1;
  uint8_t *saved_shm = NULL;
  bool touched_shm = false;
  if (try_alloc_dmabuf_vk_buffer(w, 0, probe_bytes, probe_shm_dmabuf, &buf, &mem, &dfd, NULL)) {
    w->buf_tier = KMTL_BUF_TIER_DMABUF;
    probe_shm = probe_shm_dmabuf;
    w->vmm_dma_coherent = false;
  } else if (probe_shm_hp >= probe_bytes &&
             try_alloc_host_ptr_vk_buffer(w, 0, probe_bytes, probe_shm_hp, &buf, &mem)) {
    w->buf_tier = KMTL_BUF_TIER_HOST_PTR;
    probe_shm = probe_shm_hp;
    w->vmm_dma_coherent = false;
  } else {
    /* Staging fallback uses CPU memcpy between shm_base and Vulkan HOST_COHERENT memory,
       so guest-to-host CPU visibility is always hardware-coherent without VMM PoC flushes. */
    w->buf_tier = KMTL_BUF_TIER_STAGING;
    w->dma_coherent = false;
    w->vmm_dma_coherent = true;
    return true;
  }

  const char *env = getenv("KIDO_VK_DMA_COHERENT");
  fw_dma_coh_t fw_coh = FW_DMA_COH_YES;
  bool is_arm64 = false;
#if defined(__aarch64__)
  fw_coh = detect_fw_dma_coherent(w);
  is_arm64 = true;
#endif
  if (!vk_should_probe_dma_coherency(fw_coh, w->last_import_mem_flags, env, is_arm64)) {
    goto cleanup;
  }

  /* Save original SHM bytes before writing probe patterns so pre-populated restored BAR4
     SHM (e.g. live GPU checkpoint/fork) is preserved byte-for-byte. */
  saved_shm = malloc((size_t)probe_bytes);
  if (!saved_shm) {
    goto cleanup;
  }
  memcpy(saved_shm, w->shm_base, (size_t)probe_bytes);
  touched_shm = true;

  /* Live 4-round L1-hot GPU coherency self-test: ZERO dc civac, only Outer Shareable dmb osh.
     src (32 KiB) and dst (32 KiB) both stay dirty+hot in L1 D-cache; a non-coherent GPU
     reads stale DRAM for src and CPU reads stale sentinel from L1 for dst, failing immediately. */
  bool all_ok = true;
  bool gpu_wedged = false;
  volatile uint32_t *src = (volatile uint32_t *)(w->shm_base);
  volatile uint32_t *dst = (volatile uint32_t *)(w->shm_base + 32768u);
  const size_t nwords = 32768u / sizeof(uint32_t);
  VkCommandBuffer cb = w->aux_cmd_buf;
  VkFence fence = w->aux_fence;

  for (uint32_t r = 0; r < 4 && all_ok; r++) {
    uint32_t sentinel = 0xDEADBEE0u ^ (r * 0x11111111u);
    uint32_t seed = 0xA5A55A50u ^ (r * 0x01010101u);
    for (size_t i = 0; i < nwords; i++) {
      dst[i] = sentinel;
      src[i] = seed ^ ((uint32_t)i * 0x9E3779B1u);
    }
#if defined(__aarch64__)
    __asm__ volatile("dmb osh" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
    vkResetCommandBuffer(cb, 0);
    VkCommandBufferBeginInfo cbbi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    if (vkBeginCommandBuffer(cb, &cbbi) != VK_SUCCESS) { all_ok = false; break; }
    VkBufferCopy region = {.srcOffset = 0, .dstOffset = 32768u, .size = 32768u};
    vkCmdCopyBuffer(cb, buf, buf, 1, &region);
    if (vkEndCommandBuffer(cb) != VK_SUCCESS) { all_ok = false; break; }
    vkResetFences(w->device, 1, &fence);
    VkSubmitInfo si = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1,
        .pCommandBuffers = &cb,
    };
    if (vkQueueSubmit(w->queue, 1, &si, fence) != VK_SUCCESS) {
      all_ok = false;
      break;
    }
    if (vkWaitForFences(w->device, 1, &fence, VK_TRUE, 5000000000ULL) != VK_SUCCESS) {
      if (vkDeviceWaitIdle(w->device) != VK_SUCCESS) {
        /* GPU may still be referencing buf/mem and slots[0].cmd_buf; abort init safely. */
        gpu_wedged = true;
      }
      all_ok = false;
      break;
    }
#if defined(__aarch64__)
    __asm__ volatile("dmb osh" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
    for (size_t i = 0; i < nwords; i++) {
      uint32_t want = seed ^ ((uint32_t)i * 0x9E3779B1u);
      if (dst[i] != want) {
        all_ok = false;
        break;
      }
    }
  }

  if (gpu_wedged) {
    free(saved_shm);
    return false;
  }
  vkResetCommandBuffer(cb, 0);

  if (all_ok) {
    w->dma_coherent = true;
    w->vmm_dma_coherent = true;
  } else {
    fprintf(stderr, "kido-vk-worker: live hardware coherency probe failed; using explicit PoC cache sync\n");
    w->dma_coherent = false;
    w->vmm_dma_coherent = false;
  }

cleanup:
#if !defined(__aarch64__)
  /* On non-ARM64 hosts there is no explicit host_ptr PoC flush; fall back to staging if non-coherent. */
  if (w->buf_tier == KMTL_BUF_TIER_HOST_PTR && !w->dma_coherent) {
    w->buf_tier = KMTL_BUF_TIER_STAGING;
    w->vmm_dma_coherent = true;
  }
#endif
  vkDestroyBuffer(w->device, buf, NULL);
  vkFreeMemory(w->device, mem, NULL);
  if (dfd >= 0) close(dfd);
  if (touched_shm && saved_shm) {
    memcpy(w->shm_base, saved_shm, (size_t)probe_bytes);
#if defined(__aarch64__)
    if (!w->dma_coherent) arm64_clean_inv_dcache_poc(w->shm_base, (size_t)probe_shm);
#endif
  }
  free(saved_shm);
  return true;
}

static bool alloc_host_visible_vk_buffer(worker_t *w,
                                         uint64_t aligned_len,
                                         VkBuffer *out_buf,
                                         VkDeviceMemory *out_mem,
                                         void **out_mapped) {
  VkBufferUsageFlags hv_usage =
      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
      VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT |
      VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
      VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT;
  if (w->has_raytracing) {
    hv_usage |= VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT |
                VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR;
  }
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .size = aligned_len,
      .usage = hv_usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) return false;
  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                               VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
  if (mtype < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  VkMemoryAllocateFlagsInfo hv_afi = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
      .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
  };
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .pNext = w->has_raytracing ? &hv_afi : NULL,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  if (vkBindBufferMemory(w->device, buf, mem, 0) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  void *ptr = NULL;
  if (vkMapMemory(w->device, mem, 0, aligned_len, 0, &ptr) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  memset(ptr, 0, (size_t)aligned_len);
  *out_buf = buf;
  *out_mem = mem;
  *out_mapped = ptr;
  return true;
}

static void resolve_executable_in_path(const char *name, char *out, size_t out_cap) {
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

static void resolve_self_exe(char *out, size_t out_cap) {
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

static void air_sandbox_kill(worker_t *w) {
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

static bool inspect_metallib_names_sandboxed(worker_t *w,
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

static bool inspect_msl_names_sandboxed(worker_t *w,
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

static bool find_metallib_fn_type_sandboxed(worker_t *w,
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

static bool compile_msl_glsl_sandboxed(worker_t *w,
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

static bool compile_metallib_sandboxed(worker_t *w,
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

static int run_air_sandbox(int fd) {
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

static bool build_worker_air2_caps_for_stage(const worker_t *w,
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

static bool build_worker_air2_caps(const worker_t *w, air2_target_caps_t *out_caps) {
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

static bool compile_glsl_to_spirv(const char *glslang_path,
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

static VkPipeline get_or_create_vk_pipeline(worker_t *w,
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
  VkComputePipelineCreateInfo cpci = {
      .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
      .stage = {
          .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
          .stage = VK_SHADER_STAGE_COMPUTE_BIT,
          .module = p->shader,
          .pName = p->spv_info.entry_name[0] ? p->spv_info.entry_name : "main",
          .pSpecializationInfo = &sinfo,
      },
      .layout = p->pipe_layout,
  };
  VkPipeline pipe = VK_NULL_HANDLE;
  VkResult vr = vkCreateComputePipelines(w->device, VK_NULL_HANDLE, 1, &cpci, NULL, &pipe);
  free(entries);
  free(sdata);
  if (vr != VK_SUCCESS) return VK_NULL_HANDLE;

  if (!pso_push_spec_lru(p, tx, ty, tz, pipe, w->max_pso_specs, slot)) {
    vkDestroyPipeline(w->device, pipe, NULL);
    return VK_NULL_HANDLE;
  }
  return pipe;
}

static void emit_full_barrier(const worker_t *w, VkCommandBuffer cb) {
  if (w->queue_has_graphics) {
    VkMemoryBarrier mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT |
                         VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT |
                         VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT |
                         VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT |
                         VK_ACCESS_INDIRECT_COMMAND_READ_BIT | VK_ACCESS_INDEX_READ_BIT |
                         VK_ACCESS_VERTEX_ATTRIBUTE_READ_BIT | VK_ACCESS_UNIFORM_READ_BIT |
                         VK_ACCESS_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT |
                         VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT |
                         VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
    };
    vkCmdPipelineBarrier(cb,
                         VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT |
                             VK_PIPELINE_STAGE_VERTEX_SHADER_BIT | VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT |
                             VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT |
                             VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT,
                         VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT |
                             VK_PIPELINE_STAGE_DRAW_INDIRECT_BIT | VK_PIPELINE_STAGE_VERTEX_INPUT_BIT |
                             VK_PIPELINE_STAGE_VERTEX_SHADER_BIT | VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT |
                             VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT |
                             VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT |
                             VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
                         0, 1, &mb, 0, NULL, 0, NULL);
    return;
  }
  VkMemoryBarrier mb = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT |
                       VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT |
                       VK_ACCESS_INDIRECT_COMMAND_READ_BIT,
  };
  vkCmdPipelineBarrier(cb,
                       VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
                       VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT |
                           VK_PIPELINE_STAGE_DRAW_INDIRECT_BIT,
                       0, 1, &mb, 0, NULL, 0, NULL);
}

#if defined(__aarch64__)
static uint64_t arm64_dcache_line_size(void) {
  static uint64_t line = 0;
  if (line == 0) {
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dmin = (ctr >> 16) & 0xfu;
    line = 4ULL << dmin;
    if (line < 16 || line > 256) line = 64;
  }
  return line;
}

static void arm64_clean_dcache_poc(const void *ptr, size_t len) {
  if (len == 0) return;
  uint64_t line = arm64_dcache_line_size();
  uintptr_t cur = (uintptr_t)ptr & ~(uintptr_t)(line - 1);
  uintptr_t end = (uintptr_t)ptr + len;
  for (; cur < end; cur += line) {
    __asm__ volatile("dc cvac, %0" : : "r"(cur) : "memory");
  }
  __asm__ volatile("dsb sy" : : : "memory");
}

static void arm64_clean_inv_dcache_poc(const void *ptr, size_t len) {
  if (len == 0) return;
  uint64_t line = arm64_dcache_line_size();
  uintptr_t cur = (uintptr_t)ptr & ~(uintptr_t)(line - 1);
  uintptr_t end = (uintptr_t)ptr + len;
  for (; cur < end; cur += line) {
    __asm__ volatile("dc civac, %0" : : "r"(cur) : "memory");
  }
  __asm__ volatile("dsb sy" : : : "memory");
}

typedef struct {
  flush_pool_t *pool;
  uint32_t idx;
} flush_helper_arg_t;

static void arm64_flush_lines(uintptr_t start_addr, size_t first_line, size_t end_line, uint64_t line, bool inv) {
  uintptr_t cur = start_addr + first_line * (uintptr_t)line;
  uintptr_t end = start_addr + end_line * (uintptr_t)line;
  if (inv) {
    for (; cur < end; cur += line) {
      __asm__ volatile("dc civac, %0" : : "r"(cur) : "memory");
    }
  } else {
    for (; cur < end; cur += line) {
      __asm__ volatile("dc cvac, %0" : : "r"(cur) : "memory");
    }
  }
  __asm__ volatile("dsb sy" : : : "memory");
}

static void *flush_helper_main(void *opaque) {
  flush_helper_arg_t *arg = (flush_helper_arg_t *)opaque;
  flush_pool_t *p = arg->pool;
  uint32_t my_idx = arg->idx;
  free(arg);

  uint64_t seen_gen = 0;
  for (;;) {
    pthread_mutex_lock(&p->mu);
    while (!p->stop && p->gen == seen_gen) {
      pthread_cond_wait(&p->cv_start, &p->mu);
    }
    if (p->stop) {
      pthread_mutex_unlock(&p->mu);
      return NULL;
    }
    seen_gen = p->gen;
    uintptr_t start_addr = p->start_addr;
    size_t total_lines = p->total_lines;
    uint64_t line_size = p->line_size;
    bool inv = p->invalidate;
    uint32_t chunks = p->n_threads + 1u;
    pthread_mutex_unlock(&p->mu);

    size_t l0 = (total_lines * (size_t)(my_idx + 1u)) / (size_t)chunks;
    size_t l1 = (total_lines * (size_t)(my_idx + 2u)) / (size_t)chunks;
    if (l1 > l0) {
      arm64_flush_lines(start_addr, l0, l1, line_size, inv);
    }

    pthread_mutex_lock(&p->mu);
    p->done++;
    if (p->done == p->n_threads) {
      pthread_cond_signal(&p->cv_done);
    }
    pthread_mutex_unlock(&p->mu);
  }
}

static void flush_pool_ensure_init(worker_t *w) {
  flush_pool_t *p = &w->flush_pool;
  if (p->initialized || p->init_failed) return;
  if (pthread_mutex_init(&p->mu, NULL) != 0) {
    p->init_failed = true;
    return;
  }
  if (pthread_cond_init(&p->cv_start, NULL) != 0) {
    pthread_mutex_destroy(&p->mu);
    p->init_failed = true;
    return;
  }
  if (pthread_cond_init(&p->cv_done, NULL) != 0) {
    pthread_cond_destroy(&p->cv_start);
    pthread_mutex_destroy(&p->mu);
    p->init_failed = true;
    return;
  }
  p->initialized = true;
  long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
  uint32_t want = 0u;
  if (ncpu > 1) {
    want = (uint32_t)(ncpu - 1);
    if (want > KMTL_FLUSH_MAX_HELPERS) want = KMTL_FLUSH_MAX_HELPERS;
  }
  if (want > 0) {
    p->threads = calloc(want, sizeof(*p->threads));
    if (!p->threads) want = 0u;
  }
  for (uint32_t i = 0; i < want; i++) {
    flush_helper_arg_t *arg = malloc(sizeof(*arg));
    if (!arg) break;
    arg->pool = p;
    arg->idx = i;
    if (pthread_create(&p->threads[p->n_threads], NULL, flush_helper_main, arg) != 0) {
      free(arg);
      break;
    }
    p->n_threads++;
  }
}

static void flush_pool_destroy(worker_t *w) {
  flush_pool_t *p = &w->flush_pool;
  if (!p->initialized) return;
  if (p->n_threads > 0) {
    pthread_mutex_lock(&p->mu);
    p->stop = true;
    pthread_cond_broadcast(&p->cv_start);
    pthread_mutex_unlock(&p->mu);
    for (uint32_t i = 0; i < p->n_threads; i++) {
      pthread_join(p->threads[i], NULL);
    }
    p->n_threads = 0;
  }
  free(p->threads);
  p->threads = NULL;
  pthread_cond_destroy(&p->cv_done);
  pthread_cond_destroy(&p->cv_start);
  pthread_mutex_destroy(&p->mu);
  p->stop = false;
  p->initialized = false;
}

static void arm64_flush_poc_parallel(worker_t *w, const void *ptr, size_t len, bool invalidate) {
  if (len == 0) return;
  if (len < KMTL_FLUSH_PAR_MIN_BYTES) {
    if (invalidate) arm64_clean_inv_dcache_poc(ptr, len);
    else arm64_clean_dcache_poc(ptr, len);
    return;
  }
  flush_pool_ensure_init(w);
  flush_pool_t *p = &w->flush_pool;
  if (p->n_threads == 0) {
    if (invalidate) arm64_clean_inv_dcache_poc(ptr, len);
    else arm64_clean_dcache_poc(ptr, len);
    return;
  }
  uint64_t line = arm64_dcache_line_size();
  uintptr_t start = (uintptr_t)ptr & ~(uintptr_t)(line - 1);
  uintptr_t end = ((uintptr_t)ptr + len + (uintptr_t)(line - 1)) & ~(uintptr_t)(line - 1);
  if (end <= start) return;
  size_t total_lines = (size_t)((end - start) / line);
  uint32_t chunks = p->n_threads + 1u;

  pthread_mutex_lock(&p->mu);
  p->start_addr = start;
  p->total_lines = total_lines;
  p->line_size = line;
  p->invalidate = invalidate;
  p->done = 0;
  p->gen++;
  pthread_cond_broadcast(&p->cv_start);
  pthread_mutex_unlock(&p->mu);

  size_t l1 = total_lines / (size_t)chunks;
  if (l1 > 0) {
    arm64_flush_lines(start, 0, l1, line, invalidate);
  }

  pthread_mutex_lock(&p->mu);
  while (p->done < p->n_threads) {
    pthread_cond_wait(&p->cv_done, &p->mu);
  }
  pthread_mutex_unlock(&p->mu);
}
#endif

static size_t count_client_buffers(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->buffers_cap; i++)
    if (w->buffers[i].active && w->buffers[i].client_id == cid) n++;
  return n;
}

static size_t count_client_libraries(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->libraries_cap; i++)
    if (w->libraries[i].active && w->libraries[i].client_id == cid) n++;
  return n;
}

static size_t count_client_functions(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->functions_cap; i++)
    if (w->functions[i].active && w->functions[i].client_id == cid) n++;
  return n;
}

static size_t count_client_pipelines(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->pipelines_cap; i++)
    if (w->pipelines[i].active && w->pipelines[i].client_id == cid) n++;
  return n;
}

static size_t count_client_queues(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->queues_cap; i++)
    if (w->queues[i].active && w->queues[i].client_id == cid) n++;
  return n;
}

static size_t count_client_textures(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->textures_cap; i++)
    if (w->textures[i].active && w->textures[i].client_id == cid) n++;
  return n;
}

static size_t count_client_samplers(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->samplers_cap; i++)
    if (w->samplers[i].active && w->samplers[i].client_id == cid) n++;
  return n;
}

static size_t count_client_depth_stencils(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->depth_stencils_cap; i++)
    if (w->depth_stencils[i].active && w->depth_stencils[i].client_id == cid) n++;
  return n;
}

static size_t count_client_render_pipelines(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->render_pipelines_cap; i++)
    if (w->render_pipelines[i].active && w->render_pipelines[i].client_id == cid) n++;
  return n;
}

static void layout_stage_access(VkImageLayout layout,
                                VkPipelineStageFlags2 *out_stage,
                                VkAccessFlags2 *out_access) {
  switch ((uint32_t)layout) {
  case VK_IMAGE_LAYOUT_UNDEFINED:
    *out_stage = VK_PIPELINE_STAGE_2_TOP_OF_PIPE_BIT;
    *out_access = 0;
    break;
  case VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL:
    *out_stage = VK_PIPELINE_STAGE_2_TRANSFER_BIT;
    *out_access = VK_ACCESS_2_TRANSFER_READ_BIT;
    break;
  case VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL:
    *out_stage = VK_PIPELINE_STAGE_2_TRANSFER_BIT;
    *out_access = VK_ACCESS_2_TRANSFER_WRITE_BIT;
    break;
  case VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL:
    *out_stage = VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT | VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT |
                 VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT;
    *out_access = VK_ACCESS_2_SHADER_SAMPLED_READ_BIT;
    break;
  case VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL:
    *out_stage = VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT;
    *out_access = VK_ACCESS_2_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT;
    break;
  case VK_IMAGE_LAYOUT_RENDERING_LOCAL_READ_KHR:
    *out_stage = VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT | VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT;
    *out_access = VK_ACCESS_2_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT |
                  VK_ACCESS_2_INPUT_ATTACHMENT_READ_BIT;
    break;
  case VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL:
    *out_stage = VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT | VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT;
    *out_access = VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_READ_BIT | VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT;
    break;
  default:
    *out_stage = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT;
    *out_access = VK_ACCESS_2_MEMORY_READ_BIT | VK_ACCESS_2_MEMORY_WRITE_BIT;
    break;
  }
}

static void cmd_transition_image(worker_t *w,
                                 VkCommandBuffer cb,
                                 vk_image_backing_t *bk,
                                 uint32_t base_mip,
                                 uint32_t mip_count,
                                 VkImageLayout new_layout) {
  if (!w->pfn_cmd_pipeline_barrier2 || !bk || mip_count == 0) return;
  if (base_mip >= bk->mip_levels) return;
  if (mip_count > bk->mip_levels - base_mip) mip_count = bk->mip_levels - base_mip;

  VkImageMemoryBarrier2 barriers[16];
  uint32_t nb = 0;
  VkPipelineStageFlags2 dst_stage = 0;
  VkAccessFlags2 dst_access = 0;
  layout_stage_access(new_layout, &dst_stage, &dst_access);

  uint32_t m = base_mip;
  uint32_t end = base_mip + mip_count;
  while (m < end) {
    VkImageLayout old_l = bk->mip_layouts[m];
    uint32_t run = 1u;
    while (m + run < end && bk->mip_layouts[m + run] == old_l) run++;
    if (!(old_l == VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL &&
          new_layout == VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL) &&
        !(old_l == VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL &&
          new_layout == VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL)) {
      VkPipelineStageFlags2 src_stage = 0;
      VkAccessFlags2 src_access = 0;
      layout_stage_access(old_l, &src_stage, &src_access);
      barriers[nb++] = (VkImageMemoryBarrier2){
          .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
          .srcStageMask = src_stage,
          .srcAccessMask = src_access,
          .dstStageMask = dst_stage,
          .dstAccessMask = dst_access,
          .oldLayout = old_l,
          .newLayout = new_layout,
          .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .image = bk->image,
          .subresourceRange = {
              .aspectMask = bk->aspect_mask,
              .baseMipLevel = m,
              .levelCount = run,
              .baseArrayLayer = 0,
              .layerCount = bk->array_layers,
          },
      };
    }
    for (uint32_t k = 0; k < run; k++) bk->mip_layouts[m + k] = new_layout;
    m += run;
  }

  if (nb > 0) {
    VkDependencyInfo dep = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .imageMemoryBarrierCount = nb,
        .pImageMemoryBarriers = barriers,
    };
    w->pfn_cmd_pipeline_barrier2(cb, &dep);
  }
}

static VkImageView get_or_create_attachment_view(worker_t *w,
                                                 const vk_texture_t *tex,
                                                 uint32_t level,
                                                 uint32_t slice,
                                                 uint32_t depth_plane,
                                                 uint32_t layer_count,
                                                 VkImageAspectFlags aspect,
                                                 vk_cmd_slot_t *slot) {
  if (!tex || !tex->backing) return VK_NULL_HANDLE;
  if (layer_count == 0u) layer_count = 1u;
  uint32_t abs_mip = 0u;
  uint32_t abs_layer = 0u;
  if (!kido_vk_validate_attachment_coords(tex->mtl_texture_type, tex->mip_levels, tex->total_slices,
                                            tex->depth, tex->base_level, tex->base_slice,
                                            tex->backing->mip_levels, tex->backing->array_layers,
                                            tex->backing->depth, level, slice, depth_plane,
                                            &abs_mip, &abs_layer)) {
    return VK_NULL_HANDLE;
  }
  if (layer_count > 1u) {
    if (tex->mtl_texture_type == 7u) {
      uint32_t view_mip_d = (level < 32u) ? (tex->depth >> level) : 0u;
      if (view_mip_d == 0u) view_mip_d = 1u;
      uint32_t bk_mip_d = tex->backing->depth >> abs_mip;
      if (bk_mip_d == 0u) bk_mip_d = 1u;
      if (layer_count > view_mip_d - depth_plane || layer_count > bk_mip_d - abs_layer) {
        return VK_NULL_HANDLE;
      }
    } else {
      if (layer_count > tex->total_slices - slice ||
          layer_count > tex->backing->array_layers - abs_layer) {
        return VK_NULL_HANDLE;
      }
    }
  }

  if (layer_count == 1u && abs_mip == 0 && abs_layer == 0 && tex->backing->mip_levels == 1 &&
      tex->backing->array_layers == 1 && tex->backing->depth == 1 &&
      tex->view_type == VK_IMAGE_VIEW_TYPE_2D && aspect == tex->pixfmt.aspect_mask &&
      tex->attach_view != VK_NULL_HANDLE) {
    return tex->attach_view;
  }

  VkImageViewType att_vtype =
      (tex->mtl_texture_type == 0u || tex->mtl_texture_type == 1u)
          ? ((layer_count > 1u) ? VK_IMAGE_VIEW_TYPE_1D_ARRAY : VK_IMAGE_VIEW_TYPE_1D)
          : ((layer_count > 1u) ? VK_IMAGE_VIEW_TYPE_2D_ARRAY : VK_IMAGE_VIEW_TYPE_2D);
  /* Vulkan requires identity component swizzle on all render pass attachment views. */
  VkComponentMapping identity_swizzle = {
      .r = VK_COMPONENT_SWIZZLE_IDENTITY,
      .g = VK_COMPONENT_SWIZZLE_IDENTITY,
      .b = VK_COMPONENT_SWIZZLE_IDENTITY,
      .a = VK_COMPONENT_SWIZZLE_IDENTITY,
  };
  VkImageViewCreateInfo ivci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
      .image = tex->backing->image,
      .viewType = att_vtype,
      .format = tex->pixfmt.vk_format,
      .components = identity_swizzle,
      .subresourceRange = {
          .aspectMask = aspect,
          .baseMipLevel = abs_mip,
          .levelCount = 1,
          .baseArrayLayer = abs_layer,
          .layerCount = layer_count,
      },
  };
  VkImageView view = VK_NULL_HANDLE;
  if (vkCreateImageView(w->device, &ivci, NULL, &view) != VK_SUCCESS) return VK_NULL_HANDLE;
  if (!slot_push_deferred_view(slot, view)) {
    vkDestroyImageView(w->device, view, NULL);
    return VK_NULL_HANDLE;
  }
  return view;
}

static VkRenderPass create_fbfetch_render_pass(worker_t *w,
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
                                               uint32_t sample_count) {
  VkSampleCountFlagBits vk_samples = VK_SAMPLE_COUNT_1_BIT;
  (void)kido_vk_map_sample_count(sample_count ? sample_count : 1u, &vk_samples);

  VkAttachmentDescription atts[KMTL_MAX_COLOR_ATTACHMENTS + 1u];
  VkAttachmentReference color_refs[KMTL_MAX_COLOR_ATTACHMENTS];
  VkAttachmentReference input_refs[KMTL_MAX_COLOR_ATTACHMENTS];
  uint32_t n_att = 0u;
  for (uint32_t i = 0u; i < color_count; i++) {
    if (color_formats[i] == VK_FORMAT_UNDEFINED) {
      color_refs[i] = (VkAttachmentReference){.attachment = VK_ATTACHMENT_UNUSED, .layout = VK_IMAGE_LAYOUT_UNDEFINED};
      input_refs[i] = (VkAttachmentReference){.attachment = VK_ATTACHMENT_UNUSED, .layout = VK_IMAGE_LAYOUT_UNDEFINED};
      continue;
    }
    uint32_t aidx = n_att++;
    atts[aidx] = (VkAttachmentDescription){
        .format = color_formats[i],
        .samples = vk_samples,
        .loadOp = color_loads ? color_loads[i] : VK_ATTACHMENT_LOAD_OP_LOAD,
        .storeOp = color_stores ? color_stores[i] : VK_ATTACHMENT_STORE_OP_STORE,
        .stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE,
        .stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
        .initialLayout = VK_IMAGE_LAYOUT_GENERAL,
        .finalLayout = VK_IMAGE_LAYOUT_GENERAL,
    };
    color_refs[i] = (VkAttachmentReference){.attachment = aidx, .layout = VK_IMAGE_LAYOUT_GENERAL};
    input_refs[i] = (VkAttachmentReference){.attachment = aidx, .layout = VK_IMAGE_LAYOUT_GENERAL};
  }

  bool has_ds = (depth_format != VK_FORMAT_UNDEFINED || stencil_format != VK_FORMAT_UNDEFINED);
  VkAttachmentReference ds_ref = {.attachment = VK_ATTACHMENT_UNUSED, .layout = VK_IMAGE_LAYOUT_UNDEFINED};
  if (has_ds) {
    uint32_t ds_idx = n_att++;
    VkFormat ds_fmt = (depth_format != VK_FORMAT_UNDEFINED) ? depth_format : stencil_format;
    atts[ds_idx] = (VkAttachmentDescription){
        .format = ds_fmt,
        .samples = vk_samples,
        .loadOp = depth_load,
        .storeOp = depth_store,
        .stencilLoadOp = stencil_load,
        .stencilStoreOp = stencil_store,
        .initialLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
        .finalLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
    };
    ds_ref = (VkAttachmentReference){
        .attachment = ds_idx,
        .layout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
    };
  }

  VkSubpassDescription subpass = {
      .pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS,
      .inputAttachmentCount = color_count,
      .pInputAttachments = color_count ? input_refs : NULL,
      .colorAttachmentCount = color_count,
      .pColorAttachments = color_count ? color_refs : NULL,
      .pDepthStencilAttachment = has_ds ? &ds_ref : NULL,
  };
  VkSubpassDependency dep = {
      .srcSubpass = 0u,
      .dstSubpass = 0u,
      .srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
      .dstStageMask = VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT,
      .srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_INPUT_ATTACHMENT_READ_BIT,
      .dependencyFlags = VK_DEPENDENCY_BY_REGION_BIT,
  };
  VkRenderPassCreateInfo rpci = {
      .sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO,
      .attachmentCount = n_att,
      .pAttachments = n_att ? atts : NULL,
      .subpassCount = 1u,
      .pSubpasses = &subpass,
      .dependencyCount = 1u,
      .pDependencies = &dep,
  };
  VkRenderPass out = VK_NULL_HANDLE;
  return (vkCreateRenderPass(w->device, &rpci, NULL, &out) == VK_SUCCESS) ? out : VK_NULL_HANDLE;
}

static bool begin_fbfetch_legacy_render_pass(worker_t *w,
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
                                             const char **err_out) {
  VkRenderPass lrp = create_fbfetch_render_pass(
      w, color_count, color_fmts, color_loads, color_stores,
      depth_fmt, depth_load, depth_store, stencil_fmt, stencil_load, stencil_store, sample_count);
  if (lrp == VK_NULL_HANDLE || !slot_push_deferred_rp(slot, lrp)) {
    if (lrp != VK_NULL_HANDLE) vkDestroyRenderPass(w->device, lrp, NULL);
    *err_out = "failed creating framebuffer-fetch fallback VkRenderPass";
    return false;
  }
  VkFramebufferCreateInfo fbci = {
      .sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO,
      .renderPass = lrp,
      .attachmentCount = fb_att_count,
      .pAttachments = fb_att_count ? fb_views : NULL,
      .width = width,
      .height = height,
      .layers = layer_count,
  };
  VkFramebuffer lfb = VK_NULL_HANDLE;
  if (vkCreateFramebuffer(w->device, &fbci, NULL, &lfb) != VK_SUCCESS ||
      !slot_push_deferred_fb(slot, lfb)) {
    if (lfb != VK_NULL_HANDLE) vkDestroyFramebuffer(w->device, lfb, NULL);
    *err_out = "failed creating framebuffer-fetch fallback VkFramebuffer";
    return false;
  }
  VkRenderPassBeginInfo rpbi = {
      .sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO,
      .renderPass = lrp,
      .framebuffer = lfb,
      .renderArea = {{0, 0}, {width, height}},
      .clearValueCount = fb_att_count,
      .pClearValues = fb_att_count ? clears : NULL,
  };
  vkCmdBeginRenderPass(cmd_buf, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
  return true;
}

static bool build_fn_spec_info(const vk_func_const_t *consts,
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

static VkPipeline create_vk_render_pipeline_variant(worker_t *w,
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
  VkResult vr = vkCreateGraphicsPipelines(w->device, VK_NULL_HANDLE, 1, &gpci, NULL, &pipe);
  free(v_entries);
  free(v_data);
  free(f_entries);
  free(f_data);
  return (vr == VK_SUCCESS) ? pipe : VK_NULL_HANDLE;
}

static VkPipeline get_or_create_render_variant(worker_t *w,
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

static bool validate_tg_dims(const worker_t *w, const vk_pipeline_t *pso, uint64_t tx, uint64_t ty, uint64_t tz) {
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

static bool retire_oldest_slot_deadline(worker_t *w,
                                        bool *out_had_deferred_flush,
                                        bool has_deadline,
                                        uint64_t deadline_ns,
                                        bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  if (w->slots_in_flight == 0) return true;
  vk_cmd_slot_t *s = w->inflight[w->slot_head];

  if (s->has_gpu_cmd) {
    uint64_t wait_ns = worker_fence_timeout_ns(w);
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (now >= deadline_ns) {
        VkResult sr = vkGetFenceStatus(w->device, s->fence);
        if (sr == VK_NOT_READY) {
          if (out_timed_out) *out_timed_out = true;
          return false;
        }
        if (sr != VK_SUCCESS) {
          vk_queue_t *eq = find_queue(w, s->queue_handle, s->client_id);
          if (eq) publish_queue_error(w, eq, s->queue_seq, KMTL_ERR_GPU);
          return false;
        }
        wait_ns = 0;
      } else {
        uint64_t rem = deadline_ns - now;
        if (rem < wait_ns) wait_ns = rem;
      }
    }
    if (wait_ns > 0 || !has_deadline) {
      VkResult vr = vkWaitForFences(w->device, 1, &s->fence, VK_TRUE, wait_ns);
      if (vr == VK_TIMEOUT && has_deadline) {
        if (out_timed_out) *out_timed_out = true;
        return false;
      }
      if (vr != VK_SUCCESS) {
        /* Never reuse or destroy Vulkan objects while GPU execution may still be in flight. */
        vk_queue_t *eq = find_queue(w, s->queue_handle, s->client_id);
        if (eq) publish_queue_error(w, eq, s->queue_seq, KMTL_ERR_GPU);
        return false;
      }
    }
  }

  uint64_t now = monotonic_ns();
  uint64_t t0 = s->submit_ns;
  uint64_t t1 = now;
  if (s->has_gpu_cmd && s->had_timestamps && s->query_pool) {
    uint64_t ts[2] = {0, 0};
    VkResult qr = vkGetQueryPoolResults(w->device, s->query_pool, 0, 2, sizeof(ts), ts, sizeof(uint64_t),
                                        VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT);
    if (qr == VK_SUCCESS) {
      uint64_t ticks = (ts[1] - ts[0]) & w->timestamp_mask;
      double dur_d = (double)ticks * w->timestamp_period_ns;
      uint64_t wall_ns = (now >= s->submit_ns) ? (now - s->submit_ns) : 0;
      if (dur_d >= 1.0 && dur_d <= (double)wall_ns + 1e9) {
        uint64_t dur_ns = (uint64_t)dur_d;
        t1 = now;
        t0 = (now >= dur_ns) ? (now - dur_ns) : 0;
      }
    }
  }

  slot_destroy_deferred(w, s);
  slot_reset_desc_pools(w, s);

  for (size_t i = 0; i < s->n_used_psos; i++) {
    size_t pidx = s->used_pso_idx[i];
    if (pidx < w->pipelines_cap) {
      vk_pipeline_t *p = &w->pipelines[pidx];
      if (p->inflight_refs > 0) p->inflight_refs--;
      if (p->inflight_refs == 0 && p->pending_destroy) {
        destroy_pipeline_slot_now(w, p);
      }
    }
  }
  s->n_used_psos = 0;

  for (size_t i = 0; i < s->n_used_rpsos; i++) {
    size_t ridx = s->used_rpso_idx[i];
    if (ridx < w->render_pipelines_cap) {
      vk_render_pipeline_t *rp = &w->render_pipelines[ridx];
      if (rp->inflight_refs > 0) rp->inflight_refs--;
      if (rp->inflight_refs == 0 && rp->pending_destroy) {
        destroy_render_pipeline_slot_now(w, rp);
      }
    }
  }
  s->n_used_rpsos = 0;

  for (size_t i = 0; i < s->n_used_as; i++) {
    size_t aidx = s->used_as_idx[i];
    if (aidx < w->accel_structs_cap) {
      vk_accel_struct_t *as = &w->accel_structs[aidx];
      if (as->inflight_refs > 0) as->inflight_refs--;
      if (as->inflight_refs == 0 && as->pending_destroy) {
        vk_rt_destroy_accel_struct(w->device, &w->rt_fn, as);
      }
    }
  }
  s->n_used_as = 0;

  for (size_t i = 0; i < s->n_used_samps; i++) {
    size_t sidx = s->used_samp_idx[i];
    if (sidx < w->samplers_cap) {
      vk_sampler_t *sp = &w->samplers[sidx];
      if (sp->inflight_refs > 0) sp->inflight_refs--;
      if (sp->inflight_refs == 0 && sp->pending_destroy) {
        destroy_sampler_slot_now(w, sp);
      }
    }
  }
  s->n_used_samps = 0;

  for (size_t i = 0; i < s->n_used_texs; i++) {
    size_t tidx = s->used_tex_idx[i];
    if (tidx < w->textures_cap) {
      vk_texture_t *tx = &w->textures[tidx];
      if (tx->inflight_refs > 0) tx->inflight_refs--;
      if (tx->inflight_refs == 0 && tx->pending_destroy) {
        destroy_texture_slot_now(w, tx);
      }
    }
  }
  s->n_used_texs = 0;

  /* Post-submit GPU->CPU coherency sync and deferred buffer teardown. */
  vk_client_t *slot_client = find_client(w, s->client_id);
  bool client_has_comp = (slot_client != NULL && slot_client->comp_len > 0);
  (void)client_has_comp;
  for (size_t i = 0; i < s->n_touched; i++) {
    size_t bidx = s->touched_idx[i];
    if (bidx >= w->buffers_cap) continue;
    vk_buffer_t *b = &w->buffers[bidx];
    bool written = s->touched_written[i];
    if (b->inflight_refs > 0) b->inflight_refs--;
    if (written && b->inflight_write_refs > 0) b->inflight_write_refs--;

    if (written && !b->pending_destroy) {
      if (b->inflight_write_refs > 0) {
        /* A later already-submitted command buffer is also writing this buffer; defer sync. */
        if (!b->flush_deferred) {
          b->flush_deferred = true;
          w->deferred_flush_count++;
        }
        if (out_had_deferred_flush) *out_had_deferred_flush = true;
      } else {
        if (b->flush_deferred) {
          b->flush_deferred = false;
          if (w->deferred_flush_count > 0) w->deferred_flush_count--;
        }
        if (b->is_dmabuf || b->is_host_ptr) {
          if (!w->dma_coherent) {
#if defined(__aarch64__)
            if (client_has_comp && w->shm_base) {
              /* Guest may observe completion locklessly via BAR4 completion page without WAIT_QUEUE,
                 so PoC-invalidate GPU-written pages BEFORE advancing completed_seq. */
              arm64_flush_poc_parallel(w, w->shm_base + b->shm_offset, (size_t)b->aligned_len, true);
              if (b->gpu_dirty) {
                b->gpu_dirty = false;
                if (w->gpu_dirty_count > 0) w->gpu_dirty_count--;
              }
            } else {
              /* Defer GPU->CPU PoC invalidation until client sync point (WAIT_COMPLETED / WAIT_QUEUE). */
              if (!b->gpu_dirty) {
                b->gpu_dirty = true;
                w->gpu_dirty_count++;
              }
            }
#endif
          }
        } else if (b->mapped && w->shm_base) {
          memcpy(w->shm_base + b->shm_offset, b->mapped, (size_t)b->aligned_len);
        }
      }
    }
#if !defined(__aarch64__)
    /* Keep DMA_BUF_IOCTL_SYNC balanced for both read-only and read-write dmabufs. */
    if (!b->pending_destroy && b->is_dmabuf && !w->dma_coherent && b->inflight_refs == 0) {
      dmabuf_sync(b->dmabuf_fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
    }
#endif

    if (b->inflight_refs == 0 && b->pending_destroy) {
      destroy_buffer_slot_now(w, b);
    }
  }
  s->n_touched = 0;

  vk_queue_t *q = find_queue(w, s->queue_handle, s->client_id);
  if (q) {
    if (s->queue_seq > q->completed_seq) q->completed_seq = s->queue_seq;
    q->last_start_ns = t0;
    q->last_end_ns = t1;
    q->timings[s->queue_seq & 63u].seq = s->queue_seq;
    q->timings[s->queue_seq & 63u].gpu_start_ns = t0;
    q->timings[s->queue_seq & 63u].gpu_end_ns = t1;
  }

  if (s->has_present) {
    if (s->present_ptr && s->present_data_len > 0u) {
      (void)kido_vk_display_publish(&w->display,
                                    s->present_width,
                                    s->present_height,
                                    s->present_mtl_pf,
                                    s->present_bpr,
                                    s->present_ptr,
                                    (size_t)s->present_data_len,
                                    now / 1000ULL);
    }
    if (w->surfaces_init) {
      kmtl_surface_t *psurf = kmtl_surface_find(&w->surfaces, s->present_surface_handle, s->client_id);
      if (psurf) {
        (void)kmtl_surface_finish_present(psurf, s->present_slot_idx, s->present_slot_gen);
      }
    }
    s->has_present = false;
    s->present_data_len = 0u;
  }

  vk_cmd_slot_t *popped = inflight_pop(w);
  cmd_slot_release_idle(w, popped);
  if (w->slots_in_flight == 0) w->deferred_flush_count = 0;
  publish_all_pending_completions(w);
  return true;
}

static bool retire_oldest_slot(worker_t *w, bool *out_had_deferred_flush) {
  return retire_oldest_slot_deadline(w, out_had_deferred_flush, false, 0, NULL);
}

static bool poll_retire_completed(worker_t *w) {
  while (w->slots_in_flight > 0) {
    vk_cmd_slot_t *s = w->inflight[w->slot_head];
    if (!s->has_gpu_cmd || vkGetFenceStatus(w->device, s->fence) == VK_SUCCESS) {
      if (!retire_oldest_slot(w, NULL)) return false;
    } else {
      break;
    }
  }
  return true;
}

static bool drain_all_inflight_timeout(worker_t *w, uint64_t timeout_ms, bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  if (w->slots_in_flight == 0) return true;
  bool has_deadline = (timeout_ms > 0);
  uint64_t deadline_ns = 0;
  if (has_deadline) {
    uint64_t now = monotonic_ns();
    uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (timeout_ms * 1000000ULL);
    deadline_ns = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
  }
  while (w->slots_in_flight > 0) {
    if (!retire_oldest_slot_deadline(w, NULL, has_deadline, deadline_ns, out_timed_out)) {
      return false;
    }
  }
  return true;
}

static bool drain_all_inflight(worker_t *w) {
  return drain_all_inflight_timeout(w, 0, NULL);
}

static bool drain_client_inflight(worker_t *w, uint32_t cid) {
  /* Retire FIFO slots up to the last in-flight slot belonging to cid. */
  size_t last_rel = 0;
  bool found = false;
  for (size_t k = 0; k < w->slots_in_flight; k++) {
    size_t idx = (w->slot_head + k) % w->inflight_cap;
    if (w->inflight[idx]->client_id == cid) {
      last_rel = k + 1u;
      found = true;
    }
  }
  if (!found) {
    if (w->deferred_flush_count > 0 && w->slots_in_flight > 0) return drain_all_inflight(w);
    return true;
  }
  bool had_def = false;
  for (size_t k = 0; k < last_rel; k++) {
    if (!retire_oldest_slot(w, &had_def)) return false;
  }
  if ((had_def || w->deferred_flush_count > 0) && w->slots_in_flight > 0) return drain_all_inflight(w);
  return true;
}

static bool retire_up_to_queue_seq(worker_t *w, vk_queue_t *q, uint64_t target_seq) {
  bool had_deferred_flush = false;
  while (w->slots_in_flight > 0 && q->completed_seq < target_seq) {
    bool slot_def = false;
    if (!retire_oldest_slot(w, &slot_def)) return false;
    if (slot_def) had_deferred_flush = true;
  }
  if ((had_deferred_flush || w->deferred_flush_count > 0) && w->slots_in_flight > 0) {
    /* Ensure any buffer also written by a subsequent pipelined CB is fully flushed before return. */
    return drain_all_inflight(w);
  }
  return true;
}

static bool flush_gpu_dirty_buffers(worker_t *w, uint32_t cid) {
#if defined(__aarch64__)
  if (w->dma_coherent || w->gpu_dirty_count == 0 || !w->shm_base) return true;
  /* If any gpu_dirty buffer for cid also has a newer in-flight GPU write, drain first to avoid racing DMA. */
  bool need_drain = false;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    vk_buffer_t *b = &w->buffers[i];
    if (b->active && b->gpu_dirty && b->inflight_write_refs > 0 && (cid == 0 || b->client_id == cid)) {
      need_drain = true;
      break;
    }
  }
  if (need_drain && !drain_all_inflight(w)) return false;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    vk_buffer_t *b = &w->buffers[i];
    if (!b->active || !b->gpu_dirty) continue;
    if (cid != 0 && b->client_id != cid) continue;
    b->gpu_dirty = false;
    if (w->gpu_dirty_count > 0) w->gpu_dirty_count--;
    if (!b->pending_destroy && (b->is_dmabuf || b->is_host_ptr)) {
      arm64_flush_poc_parallel(w, w->shm_base + b->shm_offset, (size_t)b->aligned_len, true);
    }
  }
#else
  (void)w;
  (void)cid;
#endif
  return true;
}

static bool repack_active_set_bytes(worker_t *w,
                                    vk_cmd_slot_t *slot,
                                    const bool *bound_is_bytes,
                                    const uint8_t **bound_bytes_src,
                                    uint64_t *bound_bytes_off,
                                    const uint32_t *bound_bytes_len,
                                    uint64_t *staging_cursor) {
  *staging_cursor = 0;
  for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
    if (!bound_is_bytes[s]) continue;
    if (!slot_ensure_staging(w, slot)) return false;
    uint64_t off = align_up(*staging_cursor, w->staging_align);
    uint64_t end = off + bound_bytes_len[s];
    if (end > w->slot_staging_bytes) return false;
    memcpy(slot->staging_ptr + off, bound_bytes_src[s], bound_bytes_len[s]);
    slot_note_staging_write(slot, end);
    *staging_cursor = end;
    bound_bytes_off[s] = off;
  }
  return true;
}

static bool is_graphics_cmd_op(uint16_t op) {
  return (op == KMTL_CMD_SET_COMPUTE_TEXTURE || op == KMTL_CMD_SET_COMPUTE_SAMPLER ||
          (op >= KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE && op <= KMTL_CMD_BLIT_GENERATE_MIPMAPS) ||
          (op >= KMTL_CMD_BEGIN_RENDER_PASS && op <= KMTL_CMD_SET_BLEND_COLOR) ||
          (op >= KMTL_CMD_SET_VERTEX_BUFFER && op <= KMTL_CMD_SET_FRAGMENT_SAMPLER) ||
          (op >= KMTL_CMD_DRAW_PRIMITIVES && op <= KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT));
}

static uint64_t gfx_bytes_align(const worker_t *w) {
  uint64_t a = w->staging_align;
  if (w->props.limits.minUniformBufferOffsetAlignment > a) {
    a = w->props.limits.minUniformBufferOffsetAlignment;
  }
  return a ? a : 16u;
}

static bool worker_resolve_tex_pixfmt(const worker_t *w,
                                      uint32_t mtl_pixel_format,
                                      bool force_sw_bc,
                                      kido_vk_pixfmt_t *out_vk_pf,
                                      uint32_t *out_sw_bc_mtl_fmt) {
  if (out_sw_bc_mtl_fmt) *out_sw_bc_mtl_fmt = 0u;
  if ((!w->has_texture_compression_bc || force_sw_bc) && kido_bc_is_format(mtl_pixel_format)) {
    uint32_t dec_fmt = kido_bc_decoded_mtl_format(mtl_pixel_format);
    if (!dec_fmt || !kido_vk_map_pixel_format(dec_fmt, w->fallback_d32s8, out_vk_pf)) {
      return false;
    }
    if (out_sw_bc_mtl_fmt) *out_sw_bc_mtl_fmt = mtl_pixel_format;
    return true;
  }
  return kido_vk_map_pixel_format(mtl_pixel_format, w->fallback_d32s8, out_vk_pf);
}

static bool validate_blit_buf_tex_cmd(const vk_buffer_t *buf,
                                      const vk_texture_t *tex,
                                      const struct kmtl_cmd_blit_buf_tex *c,
                                      uint32_t *out_row_len,
                                      uint32_t *out_img_height) {
  if (!buf || !tex || !tex->backing) return false;
  if (tex->sample_count > 1u) return false;
  if (c->w == 0 || c->h == 0 || c->d == 0) return false;
  if (c->level >= tex->mip_levels || c->slice >= tex->total_slices) return false;
  uint32_t mw = tex->width >> c->level;
  uint32_t mh = tex->height >> c->level;
  uint32_t md = tex->depth >> c->level;
  if (mw == 0) mw = 1;
  if (mh == 0) mh = 1;
  if (md == 0) md = 1;
  if (c->ox > mw || c->w > mw - c->ox || c->oy > mh || c->h > mh - c->oy || c->oz > md || c->d > md - c->oz) {
    return false;
  }
  kido_vk_pixfmt_t sw_bc_pf;
  const kido_vk_pixfmt_t *pf = &tex->pixfmt;
  if (tex->sw_bc_mtl_fmt != 0u) {
    if (!kido_vk_map_pixel_format(tex->sw_bc_mtl_fmt, false, &sw_bc_pf)) return false;
    pf = &sw_bc_pf;
  }
  VkImageAspectFlags aspect = pf->aspect_mask;
  if (pf->is_depth && pf->is_stencil) {
    aspect = (c->options & 2u) ? VK_IMAGE_ASPECT_STENCIL_BIT : VK_IMAGE_ASPECT_DEPTH_BIT;
  }
  uint32_t eff_bpb = kido_vk_aspect_block_bytes(pf, aspect);
  if (pf->block_w == 0 || pf->block_h == 0 || eff_bpb == 0) return false;
  if ((c->ox % pf->block_w) != 0 || (c->oy % pf->block_h) != 0) return false;
  if (pf->block_w > 1u || pf->block_h > 1u) {
    if ((uint64_t)c->ox + (uint64_t)c->w < (uint64_t)mw && (c->w % pf->block_w) != 0u) return false;
    if ((uint64_t)c->oy + (uint64_t)c->h < (uint64_t)mh && (c->h % pf->block_h) != 0u) return false;
  }
  uint64_t off_align = (pf->is_depth || pf->is_stencil) ? 4ULL : (uint64_t)eff_bpb;
  if (off_align > 1ULL && (c->buf_offset % off_align) != 0ULL) return false;
  uint64_t bw = ((uint64_t)c->w + pf->block_w - 1ULL) / pf->block_w;
  uint64_t bh = ((uint64_t)c->h + pf->block_h - 1ULL) / pf->block_h;
  if (bw > UINT64_MAX / eff_bpb) return false;
  uint64_t min_row = bw * eff_bpb;
  uint64_t bpr = c->bytes_per_row ? c->bytes_per_row : min_row;
  if (bpr < min_row || (bpr % eff_bpb) != 0) return false;
  if (bh > UINT64_MAX / bpr) return false;
  uint64_t min_img = bpr * bh;
  uint64_t bpi = c->bytes_per_image ? c->bytes_per_image : min_img;
  if (c->d > 1u && (bpi < min_img || (bpi % bpr) != 0)) return false;

  uint64_t need = min_row;
  if (bh > 1u) {
    uint64_t row_span = (bh - 1ULL) * bpr;
    if (row_span > UINT64_MAX - need) return false;
    need += row_span;
  }
  if (c->d > 1u) {
    if (c->d - 1ULL > UINT64_MAX / bpi) return false;
    uint64_t img_span = (c->d - 1ULL) * bpi;
    if (img_span > UINT64_MAX - need) return false;
    need += img_span;
  }
  if (c->buf_offset > buf->aligned_len || need > buf->aligned_len - c->buf_offset) return false;

  if (out_row_len) {
    if (bpr == min_row) {
      *out_row_len = 0u;
    } else {
      uint64_t rl = (bpr / eff_bpb) * pf->block_w;
      if (rl > UINT32_MAX) return false;
      *out_row_len = (uint32_t)rl;
    }
  }
  if (out_img_height) {
    if (c->d <= 1u || bpi == min_img) {
      *out_img_height = 0u;
    } else {
      uint64_t ih = (bpi / bpr) * pf->block_h;
      if (ih > UINT32_MAX) return false;
      *out_img_height = (uint32_t)ih;
    }
  }
  return true;
}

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

static void render_enc_set_default_ds(vk_depth_stencil_t *ds) {
  memset(ds, 0, sizeof(*ds));
  ds->depth_compare = VK_COMPARE_OP_ALWAYS;
  ds->depth_write = false;
  ds->depth_test = false;
  ds->stencil_test = false;
  VkStencilOpState def_st = {
      .failOp = VK_STENCIL_OP_KEEP,
      .passOp = VK_STENCIL_OP_KEEP,
      .depthFailOp = VK_STENCIL_OP_KEEP,
      .compareOp = VK_COMPARE_OP_ALWAYS,
      .compareMask = 0xFFFFFFFFu,
      .writeMask = 0xFFFFFFFFu,
      .reference = 0,
  };
  ds->front = def_st;
  ds->back = def_st;
}

static void render_enc_reset(vk_render_enc_state_t *rs,
                             uint32_t rt_w,
                             uint32_t rt_h,
                             uint32_t eff_color_count,
                             bool has_depth,
                             bool has_stencil) {
  memset(rs, 0, sizeof(*rs));
  rs->active = true;
  rs->cur_rpso_idx = -1;
  rs->rt_w = rt_w;
  rs->rt_h = rt_h;
  rs->eff_color_count = eff_color_count;
  rs->has_depth = has_depth;
  rs->has_stencil = has_stencil;
  rs->num_viewports = 1u;
  rs->viewports[0] = (struct kmtl_viewport_data){0.0, 0.0, (double)rt_w, (double)rt_h, 0.0, 1.0};
  rs->num_scissors = 1u;
  rs->scissors[0] = (struct kmtl_scissor_data){0u, 0u, rt_w, rt_h};
  render_enc_set_default_ds(&rs->ds);
  for (uint32_t st = 0; st < 2u; st++) {
    for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) rs->buf_idx[st][i] = -1;
    for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) rs->tex_idx[st][i] = -1;
    for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) rs->samp_idx[st][i] = -1;
  }
}

static bool stage_has_bindings(const kido_spv_info_t *spv, uint32_t target_set, uint32_t extra_buf_mask) {
  if (extra_buf_mask != 0u) return true;
  if (!spv) return false;
  for (uint32_t i = 0; i < spv->num_bindings; i++) {
    if (spv->bindings[i].set == target_set) return true;
  }
  return false;
}

static ptrdiff_t find_accel_struct_idx(const worker_t *w, uint64_t handle, uint32_t client_id) {
  if (!w || handle == 0u) return -1;
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active && !w->accel_structs[i].pending_destroy &&
        w->accel_structs[i].handle == handle && w->accel_structs[i].client_id == client_id) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

static size_t count_client_accel_structs(const worker_t *w, uint32_t client_id) {
  size_t c = 0u;
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active && !w->accel_structs[i].pending_destroy &&
        w->accel_structs[i].client_id == client_id) {
      c++;
    }
  }
  return c;
}

static const uint8_t *buf_cpu_read_ptr(const worker_t *w, const vk_buffer_t *b);

static bool bind_stage_descriptor_set(worker_t *w,
                                      vk_cmd_slot_t *slot,
                                      VkPipelineBindPoint bind_point,
                                      VkPipelineLayout pipe_layout,
                                      VkDescriptorSetLayout ds_layout,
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
                                      const VkImageLayout *input_att_layouts) {
  if (!stage_has_bindings(spv, target_set, extra_ssbo_mask)) return true;

  VkDescriptorSet dset = VK_NULL_HANDLE;
  if (!slot_alloc_desc_set(w, slot, ds_layout, &dset)) return false;

  VkDescriptorBufferInfo dbis[KMTL_VK_MAX_SPV_BINDINGS];
  VkDescriptorImageInfo diis[KMTL_VK_MAX_SPV_BINDINGS];
  VkWriteDescriptorSetAccelerationStructureKHR as_writes[KMTL_MAX_BUFFER_SLOTS];
  VkAccelerationStructureKHR as_handles[KMTL_MAX_BUFFER_SLOTS];
  VkWriteDescriptorSet writes[KMTL_VK_MAX_SPV_BINDINGS];
  uint32_t nw = 0;
  uint32_t nbi = 0;
  uint32_t nii = 0;
  uint32_t nas = 0;
  uint64_t written_mask = 0;

  /* First write explicit SSBO bindings from extra_ssbo_mask (used by compute pipelines). */
  for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS && nw < KMTL_VK_MAX_SPV_BINDINGS; s++) {
    if (!(extra_ssbo_mask & (1u << s))) continue;
    if (is_bytes[s]) {
      if (!slot->staging_buf) return false;
      dbis[nbi] = (VkDescriptorBufferInfo){slot->staging_buf, bytes_off[s], bytes_len[s]};
    } else {
      if (buf_idx[s] < 0 || (size_t)buf_idx[s] >= w->buffers_cap) return false;
      const vk_buffer_t *vb = &w->buffers[buf_idx[s]];
      if (!vb->active) return false;
      uint64_t desc_off = buf_off[s];
      bool uses_ptr_pc = kido_vk_uses_ptr_pc_subalign(
          is_binary, spv && spv->has_push_constants, has_immediate,
          VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, s, w->staging_align);
      if (uses_ptr_pc) {
        desc_off = buf_off[s] - (buf_off[s] % w->staging_align);
      }
      if (desc_off >= vb->aligned_len) return false;
      uint64_t desc_range = vb->aligned_len - desc_off;
      dbis[nbi] = (VkDescriptorBufferInfo){vb->buffer, desc_off, desc_range};
    }
    writes[nw] = (VkWriteDescriptorSet){
        .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
        .dstSet = dset,
        .dstBinding = s,
        .descriptorCount = 1,
        .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .pBufferInfo = &dbis[nbi],
    };
    nbi++;
    nw++;
    written_mask |= (1ULL << s);
  }

  /* Write all reflected SPIR-V bindings for target_set (buffers, textures, samplers). */
  if (spv) {
    for (uint32_t i = 0; i < spv->num_bindings && nw < KMTL_VK_MAX_SPV_BINDINGS; i++) {
      const kido_spv_binding_t *bd = &spv->bindings[i];
      if (bd->set != target_set) continue;
      if (bd->binding < 64u && (written_mask & (1ULL << bd->binding))) continue;

      if (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||
          bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {
        if (bd->binding >= KMTL_MAX_BUFFER_SLOTS) return false;
        uint32_t s = bd->binding;
        if (is_bytes[s]) {
          if (!slot->staging_buf) return false;
          dbis[nbi] = (VkDescriptorBufferInfo){slot->staging_buf, bytes_off[s], bytes_len[s]};
        } else if (buf_idx[s] < 0) {
          if (!w->dummy_buf) return false;
          dbis[nbi] = (VkDescriptorBufferInfo){w->dummy_buf, 0u, 4096u};
        } else {
          if ((size_t)buf_idx[s] >= w->buffers_cap) return false;
          const vk_buffer_t *vb = &w->buffers[buf_idx[s]];
          if (!vb->active) return false;
          uint64_t desc_off = buf_off[s];
          uint64_t req_align = (bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)
                                   ? w->props.limits.minUniformBufferOffsetAlignment
                                   : w->staging_align;
          if (req_align < 1ULL) req_align = 1ULL;
          bool uses_ptr_pc = kido_vk_uses_ptr_pc_subalign(
              is_binary, spv && spv->has_push_constants, has_immediate,
              bd->desc_type, s, w->staging_align);
          VkBuffer desc_buf = vb->buffer;
          uint64_t desc_range = 0ULL;
          if (uses_ptr_pc) {
            desc_off = buf_off[s] - (buf_off[s] % w->staging_align);
            if (desc_off >= vb->aligned_len) return false;
            desc_range = vb->aligned_len - desc_off;
          } else if (req_align > 1ULL && (desc_off % req_align) != 0ULL) {
            kido_vk_align_result_t ar;
            if (!io_staging_cursor ||
                !kido_vk_align_cache_resolve(&slot->align_cache, vb->handle, vb->aligned_len,
                                             desc_off, req_align, w->staging_align,
                                             io_staging_cursor, w->slot_staging_bytes, &ar)) {
              return false;
            }
            if (ar.need_copy) {
              const uint8_t *cpu_src = buf_cpu_read_ptr(w, vb);
              if (!cpu_src || !slot_ensure_staging(w, slot)) return false;
              memcpy(slot->staging_ptr + ar.copy_dst_off, cpu_src + ar.copy_src_off,
                     (size_t)ar.copy_len);
              slot_note_staging_write(slot, *io_staging_cursor);
            }
            desc_buf = slot->staging_buf;
            desc_off = ar.stage_off;
            desc_range = ar.range;
          } else {
            if (desc_off >= vb->aligned_len) return false;
            desc_range = vb->aligned_len - desc_off;
          }
          if (bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER &&
              w->props.limits.maxUniformBufferRange > 0u &&
              desc_range > w->props.limits.maxUniformBufferRange) {
            desc_range = w->props.limits.maxUniformBufferRange;
          }
          dbis[nbi] = (VkDescriptorBufferInfo){desc_buf, desc_off, desc_range};
        }
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = dset,
            .dstBinding = bd->binding,
            .descriptorCount = 1,
            .descriptorType = bd->desc_type,
            .pBufferInfo = &dbis[nbi],
        };
        nbi++;
        nw++;
      } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||
                 bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) {
        if (bd->binding < KMTL_VK_TEX_BINDING_BASE ||
            bd->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
          return false;
        }
        uint32_t tslot = bd->binding - KMTL_VK_TEX_BINDING_BASE;
        VkImageView iv = VK_NULL_HANDLE;
        VkImageLayout il = (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE)
                               ? VK_IMAGE_LAYOUT_GENERAL
                               : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        if (!tex_idx || tex_idx[tslot] < 0) {
          iv = (bd->image_dim == 2u && w->dummy_view_3d) ? w->dummy_view_3d : w->dummy_view_2d;
          if (iv == VK_NULL_HANDLE) return false;
          il = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        } else {
          if ((size_t)tex_idx[tslot] >= w->textures_cap) return false;
          vk_texture_t *t = &w->textures[tex_idx[tslot]];
          if (!t->active || t->sample_view == VK_NULL_HANDLE) return false;
          iv = t->sample_view;
        }
        diis[nii] = (VkDescriptorImageInfo){
            .sampler = VK_NULL_HANDLE,
            .imageView = iv,
            .imageLayout = il,
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = dset,
            .dstBinding = bd->binding,
            .descriptorCount = 1,
            .descriptorType = bd->desc_type,
            .pImageInfo = &diis[nii],
        };
        nii++;
        nw++;
      } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLER) {
        if (bd->binding < KMTL_VK_SAMP_BINDING_BASE ||
            bd->binding >= KMTL_VK_SAMP_BINDING_BASE + KMTL_VK_MAX_GFX_SAMPLERS) {
          return false;
        }
        uint32_t sslot = bd->binding - KMTL_VK_SAMP_BINDING_BASE;
        VkSampler smp = VK_NULL_HANDLE;
        if (!samp_idx || samp_idx[sslot] < 0) {
          smp = w->dummy_sampler;
          if (smp == VK_NULL_HANDLE) return false;
        } else {
          if ((size_t)samp_idx[sslot] >= w->samplers_cap ||
              !w->samplers[samp_idx[sslot]].active) {
            return false;
          }
          smp = w->samplers[samp_idx[sslot]].sampler;
        }
        diis[nii] = (VkDescriptorImageInfo){
            .sampler = smp,
            .imageView = VK_NULL_HANDLE,
            .imageLayout = VK_IMAGE_LAYOUT_UNDEFINED,
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = dset,
            .dstBinding = bd->binding,
            .descriptorCount = 1,
            .descriptorType = VK_DESCRIPTOR_TYPE_SAMPLER,
            .pImageInfo = &diis[nii],
        };
        nii++;
        nw++;
      } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) {
        if (bd->binding < KMTL_VK_TEX_BINDING_BASE ||
            bd->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
          return false;
        }
        uint32_t tslot = bd->binding - KMTL_VK_TEX_BINDING_BASE;
        if (tslot >= KMTL_VK_MAX_GFX_SAMPLERS) return false;
        VkImageView iv = VK_NULL_HANDLE;
        if (!tex_idx || tex_idx[tslot] < 0) {
          iv = (bd->image_dim == 2u && w->dummy_view_3d) ? w->dummy_view_3d : w->dummy_view_2d;
        } else if ((size_t)tex_idx[tslot] < w->textures_cap &&
                   w->textures[tex_idx[tslot]].active) {
          iv = w->textures[tex_idx[tslot]].sample_view;
        }
        VkSampler smp = VK_NULL_HANDLE;
        if (!samp_idx || samp_idx[tslot] < 0) {
          smp = w->dummy_sampler;
        } else if ((size_t)samp_idx[tslot] < w->samplers_cap &&
                   w->samplers[samp_idx[tslot]].active) {
          smp = w->samplers[samp_idx[tslot]].sampler;
        }
        if (iv == VK_NULL_HANDLE || smp == VK_NULL_HANDLE) return false;
        diis[nii] = (VkDescriptorImageInfo){
            .sampler = smp,
            .imageView = iv,
            .imageLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = dset,
            .dstBinding = bd->binding,
            .descriptorCount = 1,
            .descriptorType = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,
            .pImageInfo = &diis[nii],
        };
        nii++;
        nw++;
      } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT) {
        uint32_t aidx = bd->input_att_index;
        if (target_set != 1u || aidx >= KMTL_MAX_COLOR_ATTACHMENTS ||
            !input_att_views || !input_att_layouts || input_att_views[aidx] == VK_NULL_HANDLE) {
          return false;
        }
        diis[nii] = (VkDescriptorImageInfo){
            .sampler = VK_NULL_HANDLE,
            .imageView = input_att_views[aidx],
            .imageLayout = input_att_layouts[aidx],
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = dset,
            .dstBinding = bd->binding,
            .descriptorCount = 1u,
            .descriptorType = VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT,
            .pImageInfo = &diis[nii],
        };
        nii++;
        nw++;
      } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR) {
        if (!w->has_raytracing || !accel_idx || bd->binding >= KMTL_MAX_BUFFER_SLOTS ||
            nas >= KMTL_MAX_BUFFER_SLOTS) {
          return false;
        }
        ptrdiff_t aidx = accel_idx[bd->binding];
        if (aidx < 0 || (size_t)aidx >= w->accel_structs_cap) return false;
        vk_accel_struct_t *as = &w->accel_structs[aidx];
        if (!as->active || !as->built) return false;
        VkAccelerationStructureKHR vk_as = VK_NULL_HANDLE;
        if (as->kind == KMTL_AS_KIND_TOP) {
          vk_as = as->vk_as;
        } else if (as->kind == KMTL_AS_KIND_BOTTOM) {
          if (!vk_rt_ensure_wrapped_tlas(w->device, &w->mem_props, &w->rt_fn, &w->rt_limits,
                                         slot->cmd_buf, w->has_sync2,
                                         w->pfn_cmd_pipeline_barrier2, as, &vk_as)) {
            return false;
          }
        }
        if (vk_as == VK_NULL_HANDLE) return false;
        as_handles[nas] = vk_as;
        as_writes[nas] = (VkWriteDescriptorSetAccelerationStructureKHR){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET_ACCELERATION_STRUCTURE_KHR,
            .accelerationStructureCount = 1u,
            .pAccelerationStructures = &as_handles[nas],
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .pNext = &as_writes[nas],
            .dstSet = dset,
            .dstBinding = bd->binding,
            .descriptorCount = 1u,
            .descriptorType = VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR,
        };
        nas++;
        nw++;
      }
      if (bd->binding < 64u) written_mask |= (1ULL << bd->binding);
    }
  }

  if (nw > 0) {
    vkUpdateDescriptorSets(w->device, nw, writes, 0, NULL);
    vkCmdBindDescriptorSets(slot->cmd_buf, bind_point, pipe_layout, target_set, 1, &dset, 0, NULL);
  }
  return true;
}

static const uint8_t *buf_cpu_read_ptr(const worker_t *w, const vk_buffer_t *b) {
  if (!b || !b->active) return NULL;
  if (b->mapped) return (const uint8_t *)b->mapped;
  if (w && w->shm_base && (b->is_dmabuf || b->is_host_ptr) && b->shm_len >= b->aligned_len) {
    return w->shm_base + b->shm_offset;
  }
  return NULL;
}

static bool prepare_draw_call(worker_t *w,
                              vk_cmd_slot_t *slot,
                              vk_render_enc_state_t *rs,
                              uint64_t *io_staging_cursor,
                              uint32_t primitive_type,
                              const char **out_err) {
  VkCommandBuffer cmd_buf = slot->cmd_buf;
  vk_render_pipeline_t *rpso = &w->render_pipelines[rs->cur_rpso_idx];
  VkPrimitiveTopology vk_topo = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
  if (!kido_vk_map_primitive_type(primitive_type, &vk_topo)) {
    *out_err = "invalid primitive type";
    return false;
  }
  uint32_t topo_class = kido_vk_topology_class(vk_topo);
  VkPipeline pipe = get_or_create_render_variant(
      w, rpso, topo_class, rs->fill_mode, rs->depth_clip_mode, rs->using_legacy_rp);
  if (pipe == VK_NULL_HANDLE) {
    *out_err = "vkCreateGraphicsPipelines failed";
    return false;
  }
  vkCmdBindPipeline(cmd_buf, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe);

  /* Match viewport & scissor counts (required by VK_DYNAMIC_STATE_{VIEWPORT,SCISSOR}_WITH_COUNT). */
  uint32_t n_vp = rs->num_viewports ? rs->num_viewports : 1u;
  uint32_t n_sc = rs->num_scissors ? rs->num_scissors : 1u;
  uint32_t cnt = (n_vp > n_sc) ? n_vp : n_sc;
  if (!w->has_multi_viewport) cnt = 1u;
  if (cnt > KMTL_MAX_VIEWPORTS) cnt = KMTL_MAX_VIEWPORTS;

  VkViewport vk_vps[KMTL_MAX_VIEWPORTS];
  VkRect2D vk_scs[KMTL_MAX_SCISSORS];
  float max_vp_w = (w->props.limits.maxViewportDimensions[0] > 0u)
                       ? (float)w->props.limits.maxViewportDimensions[0]
                       : 16384.0f;
  float max_vp_h = (w->props.limits.maxViewportDimensions[1] > 0u)
                       ? (float)w->props.limits.maxViewportDimensions[1]
                       : 16384.0f;
  double vp_min = (double)w->props.limits.viewportBoundsRange[0];
  double vp_max = (double)w->props.limits.viewportBoundsRange[1];
  if (!isfinite(vp_min) || !isfinite(vp_max) || !(vp_min < vp_max)) {
    vp_min = -32768.0;
    vp_max = 32767.0;
  }
  if (vp_min < -(double)FLT_MAX) vp_min = -(double)FLT_MAX;
  if (vp_max > (double)FLT_MAX) vp_max = (double)FLT_MAX;
  for (uint32_t i = 0; i < cnt; i++) {
    const struct kmtl_viewport_data *v = &rs->viewports[(i < n_vp) ? i : (n_vp - 1u)];
    double ox = isfinite(v->origin_x) ? v->origin_x : 0.0;
    double oy = isfinite(v->origin_y) ? v->origin_y : 0.0;
    double vw = (isfinite(v->width) && v->width >= 0.0) ? v->width : 0.0;
    double vh = (isfinite(v->height) && v->height >= 0.0) ? v->height : 0.0;
    if (ox < vp_min) ox = vp_min;
    if (ox > vp_max) ox = vp_max;
    if (oy < vp_min) oy = vp_min;
    if (oy > vp_max) oy = vp_max;
    if (vw > (double)max_vp_w) vw = (double)max_vp_w;
    if (vh > (double)max_vp_h) vh = (double)max_vp_h;
    if (vw > vp_max - ox) vw = vp_max - ox;
    if (vw < 0.0) vw = 0.0;
    double vy_d = oy + vh;
    if (!isfinite(vy_d) || vy_d > vp_max) vy_d = vp_max;
    if (vy_d < vp_min) vy_d = vp_min;
    if (vh > vy_d - vp_min) vh = vy_d - vp_min;
    if (vh < 0.0) vh = 0.0;
    double zn_d = isfinite(v->znear) ? v->znear : 0.0;
    double zf_d = isfinite(v->zfar) ? v->zfar : 1.0;
    if (zn_d < 0.0) zn_d = 0.0;
    if (zn_d > 1.0) zn_d = 1.0;
    if (zf_d < 0.0) zf_d = 0.0;
    if (zf_d > 1.0) zf_d = 1.0;
    /* Negative viewport height (Vulkan 1.1+ maintenance1) preserves Metal Y-up NDC natively. */
    vk_vps[i] = (VkViewport){
        .x = (float)ox,
        .y = (float)vy_d,
        .width = (float)vw,
        .height = (float)(-vh),
        .minDepth = (float)zn_d,
        .maxDepth = (float)zf_d,
    };
    const struct kmtl_scissor_data *s = &rs->scissors[(i < n_sc) ? i : (n_sc - 1u)];
    uint64_t sx = s->x > (uint64_t)INT32_MAX ? (uint64_t)INT32_MAX : s->x;
    uint64_t sy = s->y > (uint64_t)INT32_MAX ? (uint64_t)INT32_MAX : s->y;
    uint64_t max_sw = (uint64_t)INT32_MAX - sx;
    uint64_t max_sh = (uint64_t)INT32_MAX - sy;
    uint64_t sw = s->width > max_sw ? max_sw : s->width;
    uint64_t sh = s->height > max_sh ? max_sh : s->height;
    vk_scs[i] = (VkRect2D){
        .offset = {(int32_t)sx, (int32_t)sy},
        .extent = {(uint32_t)sw, (uint32_t)sh},
    };
  }
  w->pfn_cmd_set_viewport_with_count(cmd_buf, cnt, vk_vps);
  w->pfn_cmd_set_scissor_with_count(cmd_buf, cnt, vk_scs);

  VkCullModeFlags vk_cull = (rs->cull_mode == 1u)   ? VK_CULL_MODE_FRONT_BIT
                            : (rs->cull_mode == 2u) ? VK_CULL_MODE_BACK_BIT
                                                    : VK_CULL_MODE_NONE;
  /* With negative viewport height, framebuffer winding matches Metal directly (Vulkan Spec 27.6). */
  VkFrontFace vk_front = (rs->front_winding == 1u) ? VK_FRONT_FACE_COUNTER_CLOCKWISE
                                                   : VK_FRONT_FACE_CLOCKWISE;
  w->pfn_cmd_set_cull_mode(cmd_buf, vk_cull);
  w->pfn_cmd_set_front_face(cmd_buf, vk_front);
  w->pfn_cmd_set_primitive_topology(cmd_buf, vk_topo);
  if (w->pfn_cmd_set_primitive_restart_enable) {
    w->pfn_cmd_set_primitive_restart_enable(
        cmd_buf, kido_vk_topology_uses_prim_restart(vk_topo) ? VK_TRUE : VK_FALSE);
  }

  bool eff_depth_test = rs->has_depth && rs->ds.depth_test;
  bool eff_depth_write = rs->has_depth && rs->ds.depth_write;
  bool eff_stencil_test = rs->has_stencil && rs->ds.stencil_test;
  w->pfn_cmd_set_depth_test_enable(cmd_buf, eff_depth_test ? VK_TRUE : VK_FALSE);
  w->pfn_cmd_set_depth_write_enable(cmd_buf, eff_depth_write ? VK_TRUE : VK_FALSE);
  w->pfn_cmd_set_depth_compare_op(cmd_buf, rs->ds.depth_compare);

  w->pfn_cmd_set_stencil_test_enable(cmd_buf, eff_stencil_test ? VK_TRUE : VK_FALSE);
  w->pfn_cmd_set_stencil_op(cmd_buf, VK_STENCIL_FACE_FRONT_BIT, rs->ds.front.failOp, rs->ds.front.passOp,
                            rs->ds.front.depthFailOp, rs->ds.front.compareOp);
  w->pfn_cmd_set_stencil_op(cmd_buf, VK_STENCIL_FACE_BACK_BIT, rs->ds.back.failOp, rs->ds.back.passOp,
                            rs->ds.back.depthFailOp, rs->ds.back.compareOp);
  vkCmdSetStencilCompareMask(cmd_buf, VK_STENCIL_FACE_FRONT_BIT, rs->ds.front.compareMask);
  vkCmdSetStencilCompareMask(cmd_buf, VK_STENCIL_FACE_BACK_BIT, rs->ds.back.compareMask);
  vkCmdSetStencilWriteMask(cmd_buf, VK_STENCIL_FACE_FRONT_BIT, rs->ds.front.writeMask);
  vkCmdSetStencilWriteMask(cmd_buf, VK_STENCIL_FACE_BACK_BIT, rs->ds.back.writeMask);
  vkCmdSetStencilReference(cmd_buf, VK_STENCIL_FACE_FRONT_BIT, rs->stencil_ref_front);
  vkCmdSetStencilReference(cmd_buf, VK_STENCIL_FACE_BACK_BIT, rs->stencil_ref_back);

  float db_const = isfinite(rs->depth_bias) ? rs->depth_bias : 0.0f;
  float db_slope = isfinite(rs->depth_bias_slope) ? rs->depth_bias_slope : 0.0f;
  float db_clamp = (w->has_depth_bias_clamp && isfinite(rs->depth_bias_clamp)) ? rs->depth_bias_clamp : 0.0f;
  bool bias_en = (db_const != 0.0f || db_slope != 0.0f);
  w->pfn_cmd_set_depth_bias_enable(cmd_buf, bias_en ? VK_TRUE : VK_FALSE);
  vkCmdSetDepthBias(cmd_buf, db_const, db_clamp, db_slope);
  vkCmdSetBlendConstants(cmd_buf, rs->blend_color);

  /* Bind vertex input buffers declared in MTLVertexDescriptor layouts. */
  if (rpso->num_vtx_layouts > KMTL_MAX_VERTEX_LAYOUTS) {
    *out_err = "vertex layout count exceeds limit";
    return false;
  }
  for (uint32_t i = 0; i < rpso->num_vtx_layouts; i++) {
    uint32_t bslot = rpso->vtx_layouts[i].layout_index;
    if (bslot >= KMTL_MAX_BUFFER_SLOTS) {
      *out_err = "vertex layout index out of range";
      return false;
    }
    VkBuffer vb = VK_NULL_HANDLE;
    VkDeviceSize voff = 0;
    VkDeviceSize vsize = 0;
    if (rs->is_bytes[0][bslot]) {
      if (!slot->staging_buf || rs->bytes_off[0][bslot] >= w->slot_staging_bytes ||
          rs->bytes_len[0][bslot] > w->slot_staging_bytes - rs->bytes_off[0][bslot]) {
        *out_err = "invalid staging buffer range for vertex bytes";
        return false;
      }
      vb = slot->staging_buf;
      voff = rs->bytes_off[0][bslot];
      vsize = rs->bytes_len[0][bslot];
    } else if (rs->buf_idx[0][bslot] >= 0 && (size_t)rs->buf_idx[0][bslot] < w->buffers_cap &&
               w->buffers[rs->buf_idx[0][bslot]].active) {
      const vk_buffer_t *b = &w->buffers[rs->buf_idx[0][bslot]];
      if (rs->buf_off[0][bslot] >= b->aligned_len) {
        *out_err = "vertex buffer offset out of range";
        return false;
      }
      vb = b->buffer;
      voff = rs->buf_off[0][bslot];
      vsize = b->aligned_len - voff;
    } else {
      *out_err = "missing vertex input buffer binding";
      return false;
    }
    /* Pass explicit byte bounds so indexed/indirect draws cannot read past a setBytes slice. */
    w->pfn_cmd_bind_vertex_buffers2(cmd_buf, bslot, 1, &vb, &voff, &vsize, NULL);
  }

  /* Bind descriptor set 0 (vertex) and set 1 (fragment). */
  if (rpso->has_frag && rpso->frag_spv.input_att_mask != 0u) {
    /* Synchronize prior color writes/clears before fragment input attachment reads. */
    VkMemoryBarrier2 fb_mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER_2,
        .srcStageMask = VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT,
        .srcAccessMask = VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT,
        .dstStageMask = VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT,
        .dstAccessMask = VK_ACCESS_2_INPUT_ATTACHMENT_READ_BIT,
    };
    VkDependencyInfo fb_dep = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .dependencyFlags = VK_DEPENDENCY_BY_REGION_BIT,
        .memoryBarrierCount = 1u,
        .pMemoryBarriers = &fb_mb,
    };
    w->pfn_cmd_pipeline_barrier2(cmd_buf, &fb_dep);
  }
  if (!bind_stage_descriptor_set(w, slot, VK_PIPELINE_BIND_POINT_GRAPHICS, rpso->pipe_layout,
                                 rpso->ds_layouts[0], 0u, &rpso->vtx_spv, 0u, rpso->vtx_is_binary,
                                 rpso->vtx_immediate_size > 0u, io_staging_cursor,
                                 rs->buf_idx[0], rs->buf_off[0], rs->is_bytes[0], rs->bytes_off[0],
                                 rs->bytes_len[0], rs->tex_idx[0], rs->samp_idx[0], NULL, NULL, NULL)) {
    *out_err = "failed to bind vertex descriptor set";
    return false;
  }
  if (rpso->has_frag &&
      !bind_stage_descriptor_set(w, slot, VK_PIPELINE_BIND_POINT_GRAPHICS, rpso->pipe_layout,
                                 rpso->ds_layouts[1], 1u, &rpso->frag_spv, 0u, rpso->frag_is_binary,
                                 false, io_staging_cursor,
                                 rs->buf_idx[1], rs->buf_off[1], rs->is_bytes[1], rs->bytes_off[1],
                                 rs->bytes_len[1], rs->tex_idx[1], rs->samp_idx[1], NULL,
                                 rs->color_att_views, rs->color_att_layouts)) {
    *out_err = "failed to bind fragment descriptor set";
    return false;
  }

  if (rpso->vtx_immediate_size > 0u) {
    uint32_t s = rpso->vtx_immediate_slot;
    uint8_t imm_pc[KIDO_AIR2_MAX_IMMEDIATE_BYTES];
    const uint8_t *bmapped = NULL;
    uint64_t blen = 0ULL;
    uint64_t boff = 0ULL;
    bool bdirty = false;
    if (!rs->is_bytes[0][s] && rs->buf_idx[0][s] >= 0 &&
        (size_t)rs->buf_idx[0][s] < w->buffers_cap && w->buffers[rs->buf_idx[0][s]].active) {
      const vk_buffer_t *b = &w->buffers[rs->buf_idx[0][s]];
      bmapped = buf_cpu_read_ptr(w, b);
      blen = b->aligned_len;
      boff = rs->buf_off[0][s];
      bdirty = b->gpu_dirty;
    }
    if (!kido_vk_pack_immediate_push_data(
            rpso->vtx_immediate_size, w->props.limits.maxPushConstantsSize, rs->is_bytes[0][s],
            rs->bytes_src[0][s], rs->bytes_len[0][s], bmapped, blen, boff, bdirty, imm_pc,
            sizeof(imm_pc))) {
      *out_err = "failed to pack vertex immediate push constants";
      return false;
    }
    vkCmdPushConstants(cmd_buf, rpso->pipe_layout, VK_SHADER_STAGE_VERTEX_BIT, 0,
                       rpso->vtx_immediate_size, imm_pc);
  } else if (rpso->has_push_constants) {
    uint32_t ptr_pc[32] = {0};
    for (uint32_t s = 0; s < 16u; s++) {
      if (rs->is_bytes[0][s]) {
        ptr_pc[s] = KMTL_PTR_TAG_BYTES | s;
        ptr_pc[16u + s] = 0u;
      } else if (rs->buf_idx[0][s] >= 0) {
        ptr_pc[s] = (uint32_t)w->buffers[rs->buf_idx[0][s]].handle;
        ptr_pc[16u + s] = (uint32_t)rs->buf_off[0][s];
      }
    }
    vkCmdPushConstants(cmd_buf, rpso->pipe_layout,
                       VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT, 0, sizeof(ptr_pc), ptr_pc);
  }
  return true;
}

static bool flush_commit_chunk(worker_t *w,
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
                               bool *submitted_pending) {
  VkCommandBuffer cmd_buf = slot->cmd_buf;
  if (vkEndCommandBuffer(cmd_buf) != VK_SUCCESS) return false;
  if (!*did_intermediate_flush) *first_submit_ns = monotonic_ns();
  vkResetFences(w->device, 1, &slot->fence);
  VkSubmitInfo si = {
      .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
      .commandBufferCount = 1,
      .pCommandBuffers = &cmd_buf,
  };
  if (vkQueueSubmit(w->queue, 1, &si, slot->fence) != VK_SUCCESS) return false;
  *submitted_pending = true;
  if (vkWaitForFences(w->device, 1, &slot->fence, VK_TRUE, worker_fence_timeout_ns(w)) != VK_SUCCESS) {
    return false;
  }
  *submitted_pending = false;

  /* Retire any earlier FIFO slots that completed ahead of this chunk before freeing deferred objects. */
  if (w->slots_in_flight > 0 && !poll_retire_completed(w)) return false;

  if (w->slots_in_flight == 0) {
    slot_destroy_deferred(w, slot);
  }

  slot_reset_desc_pools(w, slot);
  vkResetCommandBuffer(cmd_buf, 0);
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(cmd_buf, &cbbi) != VK_SUCCESS) return false;

  *chunk_dispatches = 0;
  *chunk_workgroups = 0;
  *any_gpu_cmd = false;
  *did_intermediate_flush = true;
  *use_ts = false;
  (void)slot_snapshot_tex_layouts(w, slot);
  slot_scrub_staging(w, slot);

  return repack_active_set_bytes(w, slot, bound_is_bytes, bound_bytes_src, bound_bytes_off,
                                 bound_bytes_len, staging_cursor);
}

static uint32_t clamp_clear_u32(double v) {
  if (!isfinite(v) || v <= 0.0) return 0u;
  if (v >= (double)UINT32_MAX) return UINT32_MAX;
  return (uint32_t)v;
}

static int32_t clamp_clear_i32(double v) {
  if (!isfinite(v)) return 0;
  if (v <= (double)INT32_MIN) return INT32_MIN;
  if (v >= (double)INT32_MAX) return INT32_MAX;
  return (int32_t)v;
}

static float clamp_clear_f32(double v) {
  if (!isfinite(v)) return 0.0f;
  if (v < -(double)FLT_MAX) return -FLT_MAX;
  if (v > (double)FLT_MAX) return FLT_MAX;
  return (float)v;
}

static void fail_early_replied_queue(worker_t *w, vk_queue_t *q, uint64_t seq,
                                     int32_t err_code, bool can_drain) {
  bool prior_done = (w->slots_in_flight == 0u);
  if (can_drain && !prior_done) {
    prior_done = drain_all_inflight(w);
  }
  q->last_error = prior_done ? err_code : KMTL_ERR_GPU;
  uint64_t err_seq = seq;
  if (!prior_done && q->completed_seq + 1ULL < err_seq) {
    /* Earlier submissions did not retire cleanly; mark the uncompleted range failed. */
    err_seq = q->completed_seq + 1ULL;
  }
  if (prior_done && seq > q->completed_seq) {
    q->completed_seq = seq;
  }
  struct kmtl_queue_completion *cslot = queue_comp_slot(w, q);
  if (cslot) {
    __atomic_store_n(&cslot->last_error, q->last_error, __ATOMIC_RELAXED);
    uint64_t prev_err_seq = __atomic_load_n(&cslot->error_seq, __ATOMIC_RELAXED);
    if (err_seq > 0ULL && (prev_err_seq == 0ULL || err_seq < prev_err_seq)) {
      __atomic_store_n(&cslot->error_seq, err_seq, __ATOMIC_RELAXED);
    }
    uint64_t prev_comp = __atomic_load_n(&cslot->completed_seq, __ATOMIC_RELAXED);
    if (seq > prev_comp) {
      __atomic_store_n(&cslot->completed_seq, seq, __ATOMIC_RELEASE);
    } else {
      __atomic_thread_fence(__ATOMIC_RELEASE);
    }
  }
}

static bool handle_commit(worker_t *w,
                          const struct kmtl_req_hdr *req,
                          const uint8_t *stream,
                          uint32_t stream_len,
                          uint32_t out_cap,
                          bool host_preflushed) {
  if (!has_client(w, req->client_id)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  }
  vk_queue_t *q = find_queue(w, req->handle, req->client_id);
  if (!q) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown queue handle", out_cap);
  }
  if ((req->arg0 & ~(KMTL_COMMIT_WAIT_COMPLETED | KMTL_COMMIT_WAIT_SCHEDULED)) != 0) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported commit flags", out_cap);
  }
  if (stream_len > KMTL_MAX_CMD_PAYLOAD) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "command stream exceeds limit", out_cap);
  }

  /* Opportunistically retire completed slots, and enforce optional control-plane quota. */
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "previous GPU command buffer failed or timed out", out_cap);
    return false;
  }
  if (w->max_inflight_cmds > 0 && w->slots_in_flight >= w->max_inflight_cmds) {
    if (!retire_oldest_slot(w, NULL)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "previous GPU command buffer failed or timed out", out_cap);
      return false;
    }
  }
  vk_cmd_slot_t *slot = cmd_slot_acquire(w);
  if (!slot && w->slots_in_flight > 0) {
    if (!retire_oldest_slot(w, NULL)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "previous GPU command buffer failed or timed out", out_cap);
      return false;
    }
    slot = cmd_slot_acquire(w);
  }
  if (!slot) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to allocate command buffer slot", out_cap);
  }
  slot_clear_tracking(slot);

  uint64_t touch_gen = ++w->commit_gen;
  if (touch_gen == 0) {
    for (size_t i = 0; i < w->buffers_cap; i++) w->buffers[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->pipelines_cap; i++) w->pipelines[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->textures_cap; i++) w->textures[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->samplers_cap; i++) w->samplers[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->render_pipelines_cap; i++) w->render_pipelines[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->accel_structs_cap; i++) w->accel_structs[i].last_touch_gen = 0;
    touch_gen = ++w->commit_gen;
  }

  bool bad = false;
  int32_t bad_status = KMTL_ERR_INVAL;
  const char *bad_reason = "invalid command stream";
  uint64_t g_bytes_align = gfx_bytes_align(w);

  #define TOUCH_BUF_IDX(BIDX, WR)                                           \
    do {                                                                    \
      size_t bidx_ = (BIDX);                                                \
      if (bidx_ >= w->buffers_cap || !w->buffers[bidx_].active) {           \
        bad = true;                                                         \
        bad_reason = "buffer slot index out of range";                      \
        break;                                                              \
      }                                                                     \
      vk_buffer_t *tb_ = &w->buffers[bidx_];                                \
      if (tb_->last_touch_gen == touch_gen) {                               \
        if (WR) slot->touched_written[tb_->last_touch_pos] = true;          \
      } else {                                                              \
        size_t pos_ = 0;                                                    \
        if (!slot_push_touched_buf(slot, bidx_, (WR), &pos_)) {             \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer buffers";          \
        } else {                                                            \
          tb_->last_touch_gen = touch_gen;                                  \
          tb_->last_touch_pos = pos_;                                       \
        }                                                                   \
      }                                                                     \
    } while (0)

  #define TOUCH_PSO_IDX(PIDX)                                               \
    do {                                                                    \
      size_t pidx_ = (PIDX);                                                \
      if (pidx_ >= w->pipelines_cap || !w->pipelines[pidx_].active) {       \
        bad = true;                                                         \
        bad_reason = "pipeline slot index out of range";                    \
        break;                                                              \
      }                                                                     \
      vk_pipeline_t *tp_ = &w->pipelines[pidx_];                            \
      if (tp_->last_touch_gen != touch_gen) {                               \
        if (!slot_push_size(&slot->used_pso_idx, &slot->n_used_psos,        \
                            &slot->cap_used_psos, pidx_)) {                 \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer pipelines";        \
        } else {                                                            \
          tp_->last_touch_gen = touch_gen;                                  \
        }                                                                   \
      }                                                                     \
    } while (0)

  #define TOUCH_TEX_IDX(TIDX)                                               \
    do {                                                                    \
      size_t tidx_ = (TIDX);                                                \
      if (tidx_ >= w->textures_cap || !w->textures[tidx_].active) {         \
        bad = true;                                                         \
        bad_reason = "texture slot index out of range";                     \
        break;                                                              \
      }                                                                     \
      vk_texture_t *tt_ = &w->textures[tidx_];                              \
      if (tt_->last_touch_gen != touch_gen) {                               \
        if (!slot_push_size(&slot->used_tex_idx, &slot->n_used_texs,        \
                            &slot->cap_used_texs, tidx_)) {                 \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer textures";         \
        } else {                                                            \
          tt_->last_touch_gen = touch_gen;                                  \
        }                                                                   \
      }                                                                     \
    } while (0)

  #define TOUCH_SAMP_IDX(SIDX)                                              \
    do {                                                                    \
      size_t sidx_ = (SIDX);                                                \
      if (sidx_ >= w->samplers_cap || !w->samplers[sidx_].active) {         \
        bad = true;                                                         \
        bad_reason = "sampler slot index out of range";                     \
        break;                                                              \
      }                                                                     \
      vk_sampler_t *ts_ = &w->samplers[sidx_];                              \
      if (ts_->last_touch_gen != touch_gen) {                               \
        if (!slot_push_size(&slot->used_samp_idx, &slot->n_used_samps,      \
                            &slot->cap_used_samps, sidx_)) {                \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer samplers";         \
        } else {                                                            \
          ts_->last_touch_gen = touch_gen;                                  \
        }                                                                   \
      }                                                                     \
    } while (0)

  #define TOUCH_RPSO_IDX(RIDX)                                              \
    do {                                                                    \
      size_t ridx_ = (RIDX);                                                \
      if (ridx_ >= w->render_pipelines_cap ||                               \
          !w->render_pipelines[ridx_].active) {                             \
        bad = true;                                                         \
        bad_reason = "render pipeline slot index out of range";             \
        break;                                                              \
      }                                                                     \
      vk_render_pipeline_t *tr_ = &w->render_pipelines[ridx_];              \
      if (tr_->last_touch_gen != touch_gen) {                               \
        if (!slot_push_size(&slot->used_rpso_idx, &slot->n_used_rpsos,      \
                            &slot->cap_used_rpsos, ridx_)) {                \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer render pipelines"; \
        } else {                                                            \
          tr_->last_touch_gen = touch_gen;                                  \
        }                                                                   \
      }                                                                     \
    } while (0)

  #define TOUCH_AS_IDX(AIDX)                                                \
    do {                                                                    \
      size_t aidx_ = (AIDX);                                                \
      if (aidx_ >= w->accel_structs_cap || !w->accel_structs[aidx_].active) { \
        bad = true;                                                         \
        bad_reason = "acceleration structure slot index out of range";      \
        break;                                                              \
      }                                                                     \
      vk_accel_struct_t *ta_ = &w->accel_structs[aidx_];                    \
      if (ta_->last_touch_gen != touch_gen) {                               \
        if (!slot_push_size(&slot->used_as_idx, &slot->n_used_as,           \
                            &slot->cap_used_as, aidx_)) {                   \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer accel structs";    \
        } else {                                                            \
          ta_->last_touch_gen = touch_gen;                                  \
        }                                                                   \
      }                                                                     \
    } while (0)

  /* Pass 1: Validate full stream and collect touched resources with zero GPU side effects. */
  {
    bool in_comp = false, in_blit = false, in_render = false, in_accel = false;
    uint32_t rp_color_att_mask = 0u;
    uint32_t rp_occ_queries = 0u;
    uint64_t rp_stage_cursor = 0ULL;
    ptrdiff_t cur_pso_idx = -1;
    ptrdiff_t cur_rpso_idx = -1;
    ptrdiff_t bound_buf_idx[KMTL_MAX_BUFFER_SLOTS];
    ptrdiff_t comp_accel_idx[KMTL_MAX_BUFFER_SLOTS];
    for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
      bound_buf_idx[s] = -1;
      comp_accel_idx[s] = -1;
    }
    uint64_t bound_off[KMTL_MAX_BUFFER_SLOTS] = {0};
    bool bound_is_bytes[KMTL_MAX_BUFFER_SLOTS] = {false};
    uint32_t bound_bytes_len[KMTL_MAX_BUFFER_SLOTS] = {0};
    uint32_t tg_mem_lengths[KMTL_MAX_BUFFER_SLOTS] = {0};
    ptrdiff_t comp_tex_idx[KMTL_VK_MAX_GFX_TEXTURES];
    ptrdiff_t comp_samp_idx[KMTL_VK_MAX_GFX_SAMPLERS];
    for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) comp_tex_idx[i] = -1;
    for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) comp_samp_idx[i] = -1;

    /* Render pass validation tracking (0=vertex, 1=fragment). */
    ptrdiff_t r_buf_idx[2][KMTL_MAX_BUFFER_SLOTS];
    uint64_t r_buf_off[2][KMTL_MAX_BUFFER_SLOTS];
    bool r_is_bytes[2][KMTL_MAX_BUFFER_SLOTS];
    uint32_t r_bytes_len[2][KMTL_MAX_BUFFER_SLOTS];
    ptrdiff_t r_tex_idx[2][KMTL_VK_MAX_GFX_TEXTURES];
    ptrdiff_t r_samp_idx[2][KMTL_VK_MAX_GFX_SAMPLERS];
    memset(r_buf_off, 0, sizeof(r_buf_off));
    memset(r_is_bytes, 0, sizeof(r_is_bytes));
    memset(r_bytes_len, 0, sizeof(r_bytes_len));
    for (uint32_t st = 0; st < 2u; st++) {
      for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) r_buf_idx[st][i] = -1;
      for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) r_tex_idx[st][i] = -1;
      for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) r_samp_idx[st][i] = -1;
    }

    size_t pos = 0;
    while (pos < stream_len && !bad) {
      if (stream_len - pos < sizeof(struct kmtl_cmd_hdr)) { bad = true; break; }
      struct kmtl_cmd_hdr hdr;
      memcpy(&hdr, stream + pos, sizeof(hdr));
      if (hdr.size < sizeof(hdr) || (hdr.size & 7u) != 0 || hdr.size > stream_len - pos) {
        bad = true;
        break;
      }
      if (!w->has_graphics && is_graphics_cmd_op(hdr.op)) {
        bad = true;
        bad_status = KMTL_ERR_UNSUPP;
        bad_reason = "graphics commands disabled on compute-only worker";
        break;
      }
      const uint8_t *rec = stream + pos;
      pos += hdr.size;

      switch (hdr.op) {
      case KMTL_CMD_BEGIN_COMPUTE:
        if (in_comp || in_blit || in_render || in_accel) { bad = true; break; }
        in_comp = true;
        cur_pso_idx = -1;
        for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
          bound_buf_idx[s] = -1;
          comp_accel_idx[s] = -1;
        }
        for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) comp_tex_idx[i] = -1;
        for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) comp_samp_idx[i] = -1;
        memset(bound_off, 0, sizeof(bound_off));
        memset(bound_is_bytes, 0, sizeof(bound_is_bytes));
        memset(bound_bytes_len, 0, sizeof(bound_bytes_len));
        memset(tg_mem_lengths, 0, sizeof(tg_mem_lengths));
        break;

      case KMTL_CMD_BEGIN_BLIT:
        if (in_comp || in_blit || in_render || in_accel) { bad = true; break; }
        in_blit = true;
        break;

      case KMTL_CMD_BEGIN_ACCEL_STRUCT:
        if (!w->has_raytracing) {
          bad = true;
          bad_status = KMTL_ERR_UNSUPP;
          bad_reason = "raytracing acceleration structures unsupported on device";
          break;
        }
        if (in_comp || in_blit || in_render || in_accel) { bad = true; break; }
        in_accel = true;
        break;

      case KMTL_CMD_END_ENCODER:
        in_comp = false;
        in_blit = false;
        in_render = false;
        in_accel = false;
        cur_pso_idx = -1;
        cur_rpso_idx = -1;
        break;

      case KMTL_CMD_BUILD_ACCEL_STRUCT: {
        if (!w->has_raytracing) {
          bad = true;
          bad_status = KMTL_ERR_UNSUPP;
          bad_reason = "raytracing acceleration structures unsupported on device";
          break;
        }
        if (!in_accel || hdr.size < sizeof(struct kmtl_cmd_build_accel_struct)) {
          bad = true;
          break;
        }
        struct kmtl_cmd_build_accel_struct c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t dst_idx = find_accel_struct_idx(w, c.dst_as_handle, req->client_id);
        ptrdiff_t scr_idx = find_buffer_idx(w, c.scratch_buf_handle, req->client_id);
        uint64_t scr_len = (scr_idx >= 0) ? (w->buffers[scr_idx].requested_len
                                                 ? w->buffers[scr_idx].requested_len
                                                 : w->buffers[scr_idx].aligned_len)
                                          : 0u;
        if (dst_idx < 0 || scr_idx < 0 || c.scratch_buf_offset >= scr_len) {
          bad = true;
          bad_reason = "invalid acceleration structure or scratch buffer handle";
          break;
        }
        TOUCH_AS_IDX((size_t)dst_idx);
        TOUCH_BUF_IDX((size_t)scr_idx, true);
        if (bad) break;

        size_t avail_extra = hdr.size - sizeof(c);
        if (c.desc.kind == KMTL_AS_KIND_BOTTOM) {
          if (c.desc.geometry_count == 0u || c.desc.geometry_count > KMTL_MAX_AS_GEOMETRIES ||
              (size_t)c.desc.geometry_count * sizeof(struct kmtl_accel_tri_geom) > avail_extra) {
            bad = true;
            bad_reason = "invalid BLAS geometry count";
            break;
          }
          for (uint32_t gi = 0; gi < c.desc.geometry_count && !bad; gi++) {
            struct kmtl_accel_tri_geom g;
            memcpy(&g, rec + sizeof(c) + (size_t)gi * sizeof(g), sizeof(g));
            ptrdiff_t vb = find_buffer_idx(w, g.vertex_buf_handle, req->client_id);
            if (vb < 0) { bad = true; bad_reason = "invalid BLAS vertex buffer"; break; }
            TOUCH_BUF_IDX((size_t)vb, false);
            uint64_t vb_len = w->buffers[vb].requested_len ? w->buffers[vb].requested_len
                                                           : w->buffers[vb].aligned_len;
            uint64_t ib_len = 0u, tb_len = 0u;
            if (g.index_buf_handle != 0u) {
              ptrdiff_t ib = find_buffer_idx(w, g.index_buf_handle, req->client_id);
              if (ib < 0) { bad = true; bad_reason = "invalid BLAS index buffer"; break; }
              ib_len = w->buffers[ib].requested_len ? w->buffers[ib].requested_len
                                                    : w->buffers[ib].aligned_len;
              TOUCH_BUF_IDX((size_t)ib, false);
            }
            if (g.transform_buf_handle != 0u) {
              ptrdiff_t tb = find_buffer_idx(w, g.transform_buf_handle, req->client_id);
              if (tb < 0) { bad = true; bad_reason = "invalid BLAS transform buffer"; break; }
              tb_len = w->buffers[tb].requested_len ? w->buffers[tb].requested_len
                                                    : w->buffers[tb].aligned_len;
              TOUCH_BUF_IDX((size_t)tb, false);
            }
            if (!bad && !kido_rt_validate_tri_geom(&g, true, vb_len, ib_len, tb_len,
                                                   w->rt_limits.max_primitive_count, NULL)) {
              bad = true;
              bad_reason = "BLAS geometry bounds or format validation failed";
            }
          }
        } else if (c.desc.kind == KMTL_AS_KIND_TOP) {
          if (c.desc.instance_count > KMTL_MAX_AS_INSTANCES ||
              c.desc.blas_count > KMTL_MAX_AS_BLAS_REFS ||
              (size_t)c.desc.blas_count * sizeof(uint64_t) > avail_extra) {
            bad = true;
            bad_reason = "invalid TLAS instance or BLAS reference count";
            break;
          }
          if (c.desc.instance_count > 0u) {
            ptrdiff_t ib = find_buffer_idx(w, c.desc.instance_buf_handle, req->client_id);
            uint64_t ib_len = (ib >= 0) ? (w->buffers[ib].requested_len
                                               ? w->buffers[ib].requested_len
                                               : w->buffers[ib].aligned_len)
                                        : 0u;
            if (ib < 0 || c.desc.instance_buf_offset >= ib_len) {
              bad = true;
              bad_reason = "invalid TLAS instance descriptor buffer";
              break;
            }
            TOUCH_BUF_IDX((size_t)ib, false);
          }
          for (uint32_t bi = 0; bi < c.desc.blas_count && !bad; bi++) {
            uint64_t bh = 0u;
            memcpy(&bh, rec + sizeof(c) + (size_t)bi * sizeof(uint64_t), sizeof(uint64_t));
            ptrdiff_t bidx = find_accel_struct_idx(w, bh, req->client_id);
            if (bidx < 0) {
              bad = true;
              bad_reason = "invalid BLAS reference in TLAS build";
              break;
            }
            TOUCH_AS_IDX((size_t)bidx);
          }
        } else {
          bad = true;
          bad_reason = "invalid acceleration structure build kind";
        }
        break;
      }

      case KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT: {
        if (!w->has_raytracing) {
          bad = true;
          bad_status = KMTL_ERR_UNSUPP;
          bad_reason = "raytracing acceleration structures unsupported on device";
          break;
        }
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_accel_struct)) {
          bad = true;
          break;
        }
        struct kmtl_cmd_set_accel_struct c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS) { bad = true; break; }
        if (c.as_handle == 0u) {
          comp_accel_idx[c.index] = -1;
        } else {
          ptrdiff_t aidx = find_accel_struct_idx(w, c.as_handle, req->client_id);
          if (aidx < 0) {
            bad = true;
            bad_reason = "unknown acceleration structure handle";
            break;
          }
          comp_accel_idx[c.index] = aidx;
        }
        break;
      }

      case KMTL_CMD_SET_PIPELINE: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_pipeline)) { bad = true; break; }
        struct kmtl_cmd_set_pipeline c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t pidx = find_pipeline_idx(w, c.pso_handle, req->client_id);
        if (pidx < 0) { bad = true; bad_reason = "unknown pipeline handle"; break; }
        cur_pso_idx = pidx;
        break;
      }

      case KMTL_CMD_SET_BUFFER: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_buffer)) { bad = true; break; }
        struct kmtl_cmd_set_buffer c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS) { bad = true; break; }
        bound_is_bytes[c.index] = false;
        bound_bytes_len[c.index] = 0;
        if (c.buf_handle == 0) {
          bound_buf_idx[c.index] = -1;
          bound_off[c.index] = 0;
        } else {
          ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
          if (bidx < 0 || c.offset >= w->buffers[bidx].aligned_len) {
            bad = true;
            bad_reason = "invalid buffer offset";
            break;
          }
          bound_buf_idx[c.index] = bidx;
          bound_off[c.index] = c.offset;
        }
        break;
      }

      case KMTL_CMD_SET_BUFFER_OFFSET: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_buffer_offset)) { bad = true; break; }
        struct kmtl_cmd_set_buffer_offset c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS || bound_buf_idx[c.index] < 0 ||
            c.offset >= w->buffers[bound_buf_idx[c.index]].aligned_len) {
          bad = true;
          bad_reason = "invalid buffer offset";
          break;
        }
        bound_off[c.index] = c.offset;
        break;
      }

      case KMTL_CMD_SET_BYTES: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_bytes)) { bad = true; break; }
        struct kmtl_cmd_set_bytes c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS || c.length == 0 || c.length > KMTL_MAX_SET_BYTES ||
            sizeof(c) + c.length > hdr.size) {
          bad = true;
          break;
        }
        bound_buf_idx[c.index] = -1;
        bound_is_bytes[c.index] = true;
        bound_bytes_len[c.index] = c.length;
        uint64_t active_stage = 0;
        for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
          if (!bound_is_bytes[s]) continue;
          active_stage = align_up(active_stage, w->staging_align) + bound_bytes_len[s];
        }
        if (active_stage > w->slot_staging_bytes) {
          bad = true;
          bad_reason = "staging buffer exhausted for setBytes";
        }
        break;
      }

      case KMTL_CMD_SET_TG_MEM: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_tg_mem)) { bad = true; break; }
        struct kmtl_cmd_set_tg_mem c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS || (c.length & 15u) != 0 ||
            c.length > w->props.limits.maxComputeSharedMemorySize) {
          bad = true;
          break;
        }
        uint64_t total_tg = 0;
        for (uint32_t ti = 0; ti < KMTL_MAX_BUFFER_SLOTS; ti++) {
          total_tg += (ti == c.index) ? c.length : tg_mem_lengths[ti];
        }
        if (total_tg > w->props.limits.maxComputeSharedMemorySize) { bad = true; break; }
        tg_mem_lengths[c.index] = c.length;
        break;
      }

      case KMTL_CMD_SET_COMPUTE_TEXTURE: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_texture)) { bad = true; break; }
        struct kmtl_cmd_set_texture c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_TEXTURE_SLOTS) { bad = true; break; }
        if (c.tex_handle == 0) {
          if (c.index < KMTL_VK_MAX_GFX_TEXTURES) comp_tex_idx[c.index] = -1;
        } else {
          ptrdiff_t tidx = find_texture_idx(w, c.tex_handle, req->client_id);
          if (tidx < 0) { bad = true; bad_reason = "unknown texture handle"; break; }
          if (c.index < KMTL_VK_MAX_GFX_TEXTURES) comp_tex_idx[c.index] = tidx;
        }
        break;
      }

      case KMTL_CMD_SET_COMPUTE_SAMPLER: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_sampler)) { bad = true; break; }
        struct kmtl_cmd_set_sampler c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_SAMPLER_SLOTS) { bad = true; break; }
        if (c.sampler_handle == 0) {
          if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) comp_samp_idx[c.index] = -1;
        } else {
          ptrdiff_t sidx = find_sampler_idx(w, c.sampler_handle, req->client_id);
          if (sidx < 0) { bad = true; bad_reason = "unknown sampler handle"; break; }
          if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) comp_samp_idx[c.index] = sidx;
        }
        break;
      }

      case KMTL_CMD_DISPATCH_THREADGROUPS:
      case KMTL_CMD_DISPATCH_THREADS: {
        if (!in_comp || cur_pso_idx < 0 || hdr.size < sizeof(struct kmtl_cmd_dispatch)) { bad = true; break; }
        vk_pipeline_t *cur_pso = &w->pipelines[cur_pso_idx];
        struct kmtl_cmd_dispatch c;
        memcpy(&c, rec, sizeof(c));
        if (c.gx == 0 || c.gy == 0 || c.gz == 0 ||
            c.gx > UINT32_MAX || c.gy > UINT32_MAX || c.gz > UINT32_MAX ||
            !validate_tg_dims(w, cur_pso, c.tx, c.ty, c.tz)) {
          bad = true;
          bad_reason = "invalid dispatch dimensions";
          break;
        }
        uint64_t ngx = c.gx, ngy = c.gy, ngz = c.gz;
        if (hdr.op == KMTL_CMD_DISPATCH_THREADS) {
          ngx = (c.gx + c.tx - 1) / c.tx;
          ngy = (c.gy + c.ty - 1) / c.ty;
          ngz = (c.gz + c.tz - 1) / c.tz;
        }
        if (ngx > w->props.limits.maxComputeWorkGroupCount[0] ||
            ngy > w->props.limits.maxComputeWorkGroupCount[1] ||
            ngz > w->props.limits.maxComputeWorkGroupCount[2]) {
          bad = true;
          bad_reason = "dispatch workgroup count exceeds device limits";
          break;
        }
  #define VALIDATE_TOUCH_COMPUTE_BINDINGS(CPSO_)                                            \
    do {                                                                                    \
      const vk_pipeline_t *cp_ = (CPSO_);                                                   \
      for (uint32_t s_ = 0; s_ < KMTL_MAX_BUFFER_SLOTS && !bad; s_++) {                     \
        if (!((cp_->binding_mask | cp_->spv_info.buf_mask[0]) & (1u << s_))) continue;      \
        if (bound_is_bytes[s_]) continue;                                                   \
        if (bound_buf_idx[s_] >= 0) {                                                       \
          if ((!cp_->is_binary || s_ >= 16u) && (bound_off[s_] % w->staging_align) != 0) {  \
            bad = true;                                                                     \
            bad_reason = "unaligned buffer offset for non-AIR pipeline";                    \
            break;                                                                          \
          }                                                                                 \
          bool is_wr_ = (cp_->readonly_mask & (1u << s_)) == 0;                             \
          TOUCH_BUF_IDX((size_t)bound_buf_idx[s_], is_wr_);                                 \
        } else {                                                                            \
          bad = true;                                                                       \
          bad_reason = "missing buffer binding for compute kernel";                         \
          break;                                                                            \
        }                                                                                   \
      }                                                                                     \
      for (uint32_t bi_ = 0; bi_ < cp_->spv_info.num_bindings && !bad; bi_++) {             \
        const kido_spv_binding_t *bd_ = &cp_->spv_info.bindings[bi_];                     \
        if (bd_->set != 0u) continue;                                                       \
        if (bd_->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||                          \
            bd_->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {                          \
          if (bd_->binding >= KMTL_MAX_BUFFER_SLOTS) { bad = true; break; }                 \
          uint32_t s_ = bd_->binding;                                                       \
          if (bound_is_bytes[s_]) continue;                                                 \
          if (bound_buf_idx[s_] < 0) {                                                      \
            bad = true;                                                                     \
            bad_reason = "missing buffer binding for compute kernel";                       \
            break;                                                                          \
          }                                                                                 \
          uint64_t ralign_ = (bd_->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)          \
                                 ? w->props.limits.minUniformBufferOffsetAlignment          \
                                 : w->staging_align;                                        \
          if (ralign_ > 1u &&                                                               \
              (!cp_->is_binary || bd_->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER ||    \
               s_ >= 16u) &&                                                                \
              (bound_off[s_] % ralign_) != 0) {                                             \
            bad = true;                                                                     \
            bad_reason = "unaligned buffer offset for compute kernel";                      \
            break;                                                                          \
          }                                                                                 \
          bool is_wr_ = !bd_->readonly || ((cp_->readonly_mask & (1u << s_)) == 0u);        \
          TOUCH_BUF_IDX((size_t)bound_buf_idx[s_], is_wr_);                                 \
        } else if (bd_->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||                    \
                   bd_->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) {                    \
          if (bd_->binding < KMTL_VK_TEX_BINDING_BASE ||                                    \
              bd_->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {        \
            bad = true; break;                                                              \
          }                                                                                 \
          uint32_t tslot_ = bd_->binding - KMTL_VK_TEX_BINDING_BASE;                        \
          if (comp_tex_idx[tslot_] < 0) {                                                   \
            bad = true;                                                                     \
            bad_reason = "missing texture binding for compute kernel";                      \
            break;                                                                          \
          }                                                                                 \
          TOUCH_TEX_IDX((size_t)comp_tex_idx[tslot_]);                                      \
        } else if (bd_->desc_type == VK_DESCRIPTOR_TYPE_SAMPLER) {                          \
          if (bd_->binding < KMTL_VK_SAMP_BINDING_BASE ||                                   \
              bd_->binding >= KMTL_VK_SAMP_BINDING_BASE + KMTL_VK_MAX_GFX_SAMPLERS) {       \
            bad = true; break;                                                              \
          }                                                                                 \
          uint32_t sslot_ = bd_->binding - KMTL_VK_SAMP_BINDING_BASE;                       \
          if (comp_samp_idx[sslot_] < 0) {                                                  \
            bad = true;                                                                     \
            bad_reason = "missing sampler binding for compute kernel";                      \
            break;                                                                          \
          }                                                                                 \
          TOUCH_SAMP_IDX((size_t)comp_samp_idx[sslot_]);                                    \
        } else if (bd_->desc_type == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) {           \
          if (bd_->binding < KMTL_VK_TEX_BINDING_BASE ||                                    \
              bd_->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {        \
            bad = true; break;                                                              \
          }                                                                                 \
          uint32_t tslot_ = bd_->binding - KMTL_VK_TEX_BINDING_BASE;                        \
          if (tslot_ >= KMTL_VK_MAX_GFX_SAMPLERS ||                                         \
              comp_tex_idx[tslot_] < 0 || comp_samp_idx[tslot_] < 0) {                      \
            bad = true;                                                                     \
            bad_reason = "missing combined texture/sampler binding for compute kernel";     \
            break;                                                                          \
          }                                                                                 \
          TOUCH_TEX_IDX((size_t)comp_tex_idx[tslot_]);                                      \
          TOUCH_SAMP_IDX((size_t)comp_samp_idx[tslot_]);                                    \
        } else if (bd_->desc_type == VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR) {       \
          if (!w->has_raytracing || bd_->binding >= KMTL_MAX_BUFFER_SLOTS ||                \
              comp_accel_idx[bd_->binding] < 0) {                                           \
            bad = true;                                                                     \
            bad_reason = "missing acceleration structure binding for compute kernel";       \
            break;                                                                          \
          }                                                                                 \
          TOUCH_AS_IDX((size_t)comp_accel_idx[bd_->binding]);                               \
        }                                                                                   \
      }                                                                                     \
      for (uint32_t t_ = 0; t_ < KMTL_VK_MAX_GFX_TEXTURES && !bad; t_++) {                  \
        if (!(cp_->spv_info.tex_mask[0] & (1u << t_))) continue;                            \
        if (comp_tex_idx[t_] < 0) {                                                         \
          bad = true;                                                                       \
          bad_reason = "missing texture binding for compute kernel";                        \
          break;                                                                            \
        }                                                                                   \
        TOUCH_TEX_IDX((size_t)comp_tex_idx[t_]);                                            \
      }                                                                                     \
      for (uint32_t s_ = 0; s_ < KMTL_VK_MAX_GFX_SAMPLERS && !bad; s_++) {                  \
        if (!(cp_->spv_info.samp_mask[0] & (1u << s_))) continue;                           \
        if (comp_samp_idx[s_] < 0) {                                                        \
          bad = true;                                                                       \
          bad_reason = "missing sampler binding for compute kernel";                        \
          break;                                                                            \
        }                                                                                   \
        TOUCH_SAMP_IDX((size_t)comp_samp_idx[s_]);                                          \
      }                                                                                     \
      if (!bad && cp_->immediate_size > 0u) {                                               \
        uint32_t s_ = cp_->immediate_slot;                                                  \
        if (s_ >= KMTL_MAX_BUFFER_SLOTS) {                                                  \
          bad = true;                                                                       \
          bad_reason = "invalid compute immediate slot";                                    \
        } else if (bound_is_bytes[s_]) {                                                    \
          if (bound_bytes_len[s_] == 0u) {                                                  \
            bad = true;                                                                     \
            bad_reason = "empty setBytes payload for immediate push constant";              \
          }                                                                                 \
        } else if (bound_buf_idx[s_] >= 0) {                                                \
          vk_buffer_t *ib_ = &w->buffers[bound_buf_idx[s_]];                                \
          bool written_now_ = (ib_->last_touch_gen == touch_gen &&                          \
                               slot->touched_written[ib_->last_touch_pos]);                 \
          if (!buf_cpu_read_ptr(w, ib_) || ib_->gpu_dirty || ib_->inflight_write_refs > 0 ||\
              written_now_ || bound_off[s_] >= ib_->aligned_len ||                          \
              (ib_->aligned_len - bound_off[s_]) < (uint64_t)cp_->immediate_size) {         \
            bad = true;                                                                     \
            bad_reason = "immediate push constant slot requires coherent buffer or setBytes";\
          } else {                                                                          \
            TOUCH_BUF_IDX((size_t)bound_buf_idx[s_], false);                                \
          }                                                                                 \
        } else {                                                                            \
          bad = true;                                                                       \
          bad_reason = "missing buffer binding for compute immediate push constant";        \
        }                                                                                   \
      }                                                                                     \
    } while (0)

        TOUCH_PSO_IDX((size_t)cur_pso_idx);
        if (bad) break;
        VALIDATE_TOUCH_COMPUTE_BINDINGS(cur_pso);
        break;
      }

      case KMTL_CMD_DISPATCH_INDIRECT: {
        if (!in_comp || cur_pso_idx < 0 || hdr.size < sizeof(struct kmtl_cmd_dispatch_indirect)) { bad = true; break; }
        vk_pipeline_t *cur_pso = &w->pipelines[cur_pso_idx];
        struct kmtl_cmd_dispatch_indirect c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
        if (ibidx < 0 || (c.offset & 3ULL) != 0 || c.offset > w->buffers[ibidx].aligned_len ||
            w->buffers[ibidx].aligned_len - c.offset < 12 ||
            !validate_tg_dims(w, cur_pso, c.tx, c.ty, c.tz)) {
          bad = true;
          break;
        }
        TOUCH_BUF_IDX((size_t)ibidx, false);
        TOUCH_PSO_IDX((size_t)cur_pso_idx);
        if (bad) break;
        VALIDATE_TOUCH_COMPUTE_BINDINGS(cur_pso);
        break;
      }

      case KMTL_CMD_MEMORY_BARRIER: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_barrier)) { bad = true; break; }
        struct kmtl_cmd_barrier c;
        memcpy(&c, rec, sizeof(c));
        if (c.scope == 0 || (c.scope & ~3u) != 0) { bad = true; break; }
        break;
      }

      case KMTL_CMD_BLIT_COPY_BUFFER: {
        if (!in_blit || hdr.size < sizeof(struct kmtl_cmd_blit_copy)) { bad = true; break; }
        struct kmtl_cmd_blit_copy c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t sidx = find_buffer_idx(w, c.src_handle, req->client_id);
        ptrdiff_t didx = find_buffer_idx(w, c.dst_handle, req->client_id);
        if (sidx < 0 || didx < 0 ||
            c.src_offset > w->buffers[sidx].aligned_len || c.dst_offset > w->buffers[didx].aligned_len ||
            c.size > w->buffers[sidx].aligned_len - c.src_offset ||
            c.size > w->buffers[didx].aligned_len - c.dst_offset) {
          bad = true;
          break;
        }
        if (c.size > 0) {
          TOUCH_BUF_IDX((size_t)sidx, false);
          TOUCH_BUF_IDX((size_t)didx, true);
        }
        break;
      }

      case KMTL_CMD_BLIT_FILL_BUFFER: {
        if (!in_blit || hdr.size < sizeof(struct kmtl_cmd_blit_fill)) { bad = true; break; }
        struct kmtl_cmd_blit_fill c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t didx = find_buffer_idx(w, c.dst_handle, req->client_id);
        if (didx < 0 || c.offset > w->buffers[didx].aligned_len || c.size > w->buffers[didx].aligned_len - c.offset) {
          bad = true;
          break;
        }
        if (c.size > 0) {
          TOUCH_BUF_IDX((size_t)didx, true);
        }
        break;
      }

      case KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE:
      case KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER: {
        if (!in_blit || hdr.size < sizeof(struct kmtl_cmd_blit_buf_tex)) { bad = true; break; }
        struct kmtl_cmd_blit_buf_tex c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
        ptrdiff_t tidx = find_texture_idx(w, c.tex_handle, req->client_id);
        if (bidx < 0 || tidx < 0 ||
            !validate_blit_buf_tex_cmd(&w->buffers[bidx], &w->textures[tidx], &c, NULL, NULL)) {
          bad = true;
          bad_reason = "invalid buffer-texture blit parameters";
          break;
        }
        if (hdr.op == KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER &&
            w->textures[tidx].sw_bc_mtl_fmt != 0u) {
          bad = true;
          bad_status = KMTL_ERR_UNSUPP;
          bad_reason = "copyTextureToBuffer unsupported on software-decoded BC texture";
          break;
        }
        TOUCH_BUF_IDX((size_t)bidx, hdr.op == KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER);
        TOUCH_TEX_IDX((size_t)tidx);
        break;
      }

      case KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE: {
        if (!in_blit || hdr.size < sizeof(struct kmtl_cmd_blit_tex_tex)) { bad = true; break; }
        struct kmtl_cmd_blit_tex_tex c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t sidx = find_texture_idx(w, c.src_handle, req->client_id);
        ptrdiff_t didx = find_texture_idx(w, c.dst_handle, req->client_id);
        if (sidx < 0 || didx < 0 || c.w == 0 || c.h == 0 || c.d == 0) { bad = true; break; }
        const vk_texture_t *st = &w->textures[sidx];
        const vk_texture_t *dt = &w->textures[didx];
        kido_vk_pixfmt_t st_log = st->pixfmt;
        kido_vk_pixfmt_t dt_log = dt->pixfmt;
        if ((st->sw_bc_mtl_fmt != 0u) != (dt->sw_bc_mtl_fmt != 0u)) {
          bad = true;
          bad_reason = "incompatible compressed/uncompressed texture-to-texture copy";
          break;
        }
        if (st->sw_bc_mtl_fmt != 0u) {
          if (!kido_vk_map_pixel_format(st->sw_bc_mtl_fmt, false, &st_log) ||
              !kido_vk_map_pixel_format(dt->sw_bc_mtl_fmt, false, &dt_log) ||
              st->pixfmt.block_bytes != dt->pixfmt.block_bytes) {
            bad = true;
            bad_reason = "incompatible software-BC texture-to-texture copy format";
            break;
          }
        }
        if (st->sample_count != dt->sample_count ||
            st_log.aspect_mask != dt_log.aspect_mask ||
            st_log.block_bytes != dt_log.block_bytes ||
            st_log.block_w != dt_log.block_w ||
            st_log.block_h != dt_log.block_h ||
            ((st_log.is_depth || st_log.is_stencil) &&
             st_log.vk_format != dt_log.vk_format) ||
            (c.src_x % st_log.block_w) != 0u || (c.src_y % st_log.block_h) != 0u ||
            (c.dst_x % dt_log.block_w) != 0u || (c.dst_y % dt_log.block_h) != 0u ||
            c.src_level >= st->mip_levels || c.src_slice >= st->total_slices ||
            c.dst_level >= dt->mip_levels || c.dst_slice >= dt->total_slices) {
          bad = true;
          bad_reason = "incompatible texture-to-texture copy format or alignment";
          break;
        }
        uint32_t sw = st->width >> c.src_level, sh = st->height >> c.src_level, sd = st->depth >> c.src_level;
        uint32_t dw = dt->width >> c.dst_level, dh = dt->height >> c.dst_level, dd = dt->depth >> c.dst_level;
        if (!sw) sw = 1;
        if (!sh) sh = 1;
        if (!sd) sd = 1;
        if (!dw) dw = 1;
        if (!dh) dh = 1;
        if (!dd) dd = 1;
        if (c.src_x > sw || c.w > sw - c.src_x || c.src_y > sh || c.h > sh - c.src_y ||
            c.src_z > sd || c.d > sd - c.src_z || c.dst_x > dw || c.w > dw - c.dst_x ||
            c.dst_y > dh || c.h > dh - c.dst_y || c.dst_z > dd || c.d > dd - c.dst_z) {
          bad = true;
          bad_reason = "texture-to-texture copy out of bounds";
          break;
        }
        if ((st_log.block_w > 1u || st_log.block_h > 1u) &&
            (((uint64_t)c.src_x + c.w < sw && (c.w % st_log.block_w) != 0u) ||
             ((uint64_t)c.src_y + c.h < sh && (c.h % st_log.block_h) != 0u) ||
             ((uint64_t)c.dst_x + c.w < dw && (c.w % dt_log.block_w) != 0u) ||
             ((uint64_t)c.dst_y + c.h < dh && (c.h % dt_log.block_h) != 0u))) {
          bad = true;
          bad_reason = "unaligned compressed texture-to-texture copy extent";
          break;
        }
        TOUCH_TEX_IDX((size_t)sidx);
        TOUCH_TEX_IDX((size_t)didx);
        break;
      }

      case KMTL_CMD_BLIT_GENERATE_MIPMAPS: {
        if (!in_blit || hdr.size < sizeof(struct kmtl_cmd_blit_gen_mipmaps)) { bad = true; break; }
        struct kmtl_cmd_blit_gen_mipmaps c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t tidx = find_texture_idx(w, c.tex_handle, req->client_id);
        if (tidx < 0 || w->textures[tidx].sample_count > 1u ||
            w->textures[tidx].pixfmt.is_compressed ||
            w->textures[tidx].sw_bc_mtl_fmt != 0u ||
            w->textures[tidx].pixfmt.is_depth ||
            w->textures[tidx].pixfmt.is_stencil) {
          bad = true;
          bad_reason = "invalid texture for generateMipmaps";
          break;
        }
        TOUCH_TEX_IDX((size_t)tidx);
        break;
      }

      case KMTL_CMD_BEGIN_RENDER_PASS: {
        if (in_comp || in_blit || in_render || hdr.size < sizeof(struct kmtl_cmd_begin_render_pass)) {
          bad = true;
          break;
        }
        struct kmtl_cmd_begin_render_pass rp;
        memcpy(&rp, rec, sizeof(rp));
        if (rp.color_count > KMTL_MAX_COLOR_ATTACHMENTS) { bad = true; break; }
        size_t need = sizeof(rp) + (size_t)rp.color_count * sizeof(struct kmtl_rp_color_attach);
        if (hdr.size < need) { bad = true; break; }
        uint32_t rt_w = rp.rt_width, rt_h = rp.rt_height;
        uint32_t rp_layers = (rp.rt_array_length > 1u) ? rp.rt_array_length : 1u;
        if (rp_layers > 1u && w->props.limits.maxFramebufferLayers > 0u &&
            rp_layers > w->props.limits.maxFramebufferLayers) {
          bad = true;
          bad_reason = "render pass rt_array_length exceeds maxFramebufferLayers";
          break;
        }
        uint32_t rp_samples = 0u;
        uint32_t pass_color_mask = 0u;
        const uint8_t *ca_ptr = rec + sizeof(rp);
        for (uint32_t i = 0; i < rp.color_count && !bad; i++) {
          struct kmtl_rp_color_attach ca;
          memcpy(&ca, ca_ptr + (size_t)i * sizeof(ca), sizeof(ca));
          if (ca.tex_handle == 0) continue;
          pass_color_mask |= (1u << i);
          VkAttachmentLoadOp lop;
          VkAttachmentStoreOp sop;
          bool res = false;
          if (!kido_vk_map_load_op(ca.load_action, &lop) || !kido_vk_map_store_op(ca.store_action, &sop, &res)) {
            bad = true;
            break;
          }
          ptrdiff_t tidx = find_texture_idx(w, ca.tex_handle, req->client_id);
          if (tidx < 0) { bad = true; bad_reason = "unknown color attachment texture"; break; }
          const vk_texture_t *t = &w->textures[tidx];
          if (!t->backing || t->pixfmt.is_depth || t->pixfmt.is_stencil || t->pixfmt.is_compressed ||
              t->pixfmt.is_ycbcr_2p || t->sw_bc_mtl_fmt != 0u ||
              !kido_vk_validate_attachment_coords(t->mtl_texture_type, t->mip_levels, t->total_slices,
                                                    t->depth, t->base_level, t->base_slice,
                                                    t->backing->mip_levels, t->backing->array_layers,
                                                    t->backing->depth, ca.level, ca.slice, ca.depth_plane,
                                                    NULL, NULL)) {
            bad = true;
            bad_reason = "invalid color attachment";
            break;
          }
          if (rp_layers > 1u) {
            if (t->mtl_texture_type == 7u) {
              uint32_t md = (ca.level < 32u) ? (t->depth >> ca.level) : 0u;
              if (!md) md = 1u;
              if (rp_layers > md - ca.depth_plane) {
                bad = true;
                bad_reason = "color 3D attachment depth smaller than rt_array_length";
                break;
              }
            } else if (rp_layers > t->total_slices - ca.slice) {
              bad = true;
              bad_reason = "color attachment layers smaller than rt_array_length";
              break;
            }
          }
          if (rp_samples == 0u) rp_samples = t->sample_count;
          else if (rp_samples != t->sample_count) {
            bad = true;
            bad_reason = "mismatched render pass attachment sample counts";
            break;
          }
          uint32_t mw = t->width >> ca.level; if (!mw) mw = 1;
          uint32_t mh = t->height >> ca.level; if (!mh) mh = 1;
          if (rt_w == 0) rt_w = mw;
          if (rt_h == 0) rt_h = mh;
          if (rt_w > mw || rt_h > mh) { bad = true; bad_reason = "render area exceeds color attachment"; break; }
          TOUCH_TEX_IDX((size_t)tidx);
          if (ca.resolve_tex_handle != 0) {
            ptrdiff_t rtidx = find_texture_idx(w, ca.resolve_tex_handle, req->client_id);
            if (rtidx < 0 || !w->textures[rtidx].backing ||
                !kido_vk_validate_attachment_coords(
                    w->textures[rtidx].mtl_texture_type, w->textures[rtidx].mip_levels,
                    w->textures[rtidx].total_slices, w->textures[rtidx].depth,
                    w->textures[rtidx].base_level, w->textures[rtidx].base_slice,
                    w->textures[rtidx].backing->mip_levels, w->textures[rtidx].backing->array_layers,
                    w->textures[rtidx].backing->depth, ca.resolve_level, ca.resolve_slice,
                    ca.resolve_depth_plane, NULL, NULL)) {
              bad = true;
              bad_reason = "invalid color resolve texture";
              break;
            }
            if (res && t->sample_count > 1u) {
              const vk_texture_t *rt = &w->textures[rtidx];
              uint32_t rmw = rt->width >> ca.resolve_level; if (!rmw) rmw = 1;
              uint32_t rmh = rt->height >> ca.resolve_level; if (!rmh) rmh = 1;
              if (rt->sample_count != 1u || rt->pixfmt.vk_format != t->pixfmt.vk_format ||
                  rt_w > rmw || rt_h > rmh) {
                bad = true;
                bad_reason = "incompatible color resolve attachment";
                break;
              }
            }
            TOUCH_TEX_IDX((size_t)rtidx);
          }
        }
        if (!bad && rp.depth.tex_handle != 0) {
          VkAttachmentLoadOp lop;
          VkAttachmentStoreOp sop;
          bool res = false;
          if (!kido_vk_map_load_op(rp.depth.load_action, &lop) ||
              !kido_vk_map_store_op(rp.depth.store_action, &sop, &res) || rp.depth.resolve_filter > 2u) {
            bad = true;
          } else {
            ptrdiff_t tidx = find_texture_idx(w, rp.depth.tex_handle, req->client_id);
            if (tidx < 0 || !w->textures[tidx].backing || !w->textures[tidx].pixfmt.is_depth ||
                !kido_vk_validate_attachment_coords(
                    w->textures[tidx].mtl_texture_type, w->textures[tidx].mip_levels,
                    w->textures[tidx].total_slices, w->textures[tidx].depth,
                    w->textures[tidx].base_level, w->textures[tidx].base_slice,
                    w->textures[tidx].backing->mip_levels, w->textures[tidx].backing->array_layers,
                    w->textures[tidx].backing->depth, rp.depth.level, rp.depth.slice,
                    rp.depth.depth_plane, NULL, NULL)) {
              bad = true;
              bad_reason = "invalid depth attachment";
            } else {
              const vk_texture_t *dt = &w->textures[tidx];
              if (rp_samples == 0u) rp_samples = dt->sample_count;
              else if (rp_samples != dt->sample_count) {
                bad = true;
                bad_reason = "mismatched render pass attachment sample counts";
              }
              uint32_t mw = dt->width >> rp.depth.level; if (!mw) mw = 1;
              uint32_t mh = dt->height >> rp.depth.level; if (!mh) mh = 1;
              if (rt_w == 0) rt_w = mw;
              if (rt_h == 0) rt_h = mh;
              if (!bad && (rt_w > mw || rt_h > mh)) {
                bad = true;
                bad_reason = "render area exceeds depth attachment";
              }
              if (!bad) TOUCH_TEX_IDX((size_t)tidx);
            }
          }
          if (!bad && rp.depth.resolve_tex_handle != 0) {
            ptrdiff_t rtidx = find_texture_idx(w, rp.depth.resolve_tex_handle, req->client_id);
            ptrdiff_t dtidx = find_texture_idx(w, rp.depth.tex_handle, req->client_id);
            if (rtidx < 0 || dtidx < 0 || !w->textures[rtidx].backing ||
                !kido_vk_validate_attachment_coords(
                    w->textures[rtidx].mtl_texture_type, w->textures[rtidx].mip_levels,
                    w->textures[rtidx].total_slices, w->textures[rtidx].depth,
                    w->textures[rtidx].base_level, w->textures[rtidx].base_slice,
                    w->textures[rtidx].backing->mip_levels, w->textures[rtidx].backing->array_layers,
                    w->textures[rtidx].backing->depth, rp.depth.resolve_level, rp.depth.resolve_slice,
                    rp.depth.resolve_depth_plane, NULL, NULL)) {
              bad = true;
            } else if (res && w->textures[dtidx].sample_count > 1u) {
              const vk_texture_t *rt = &w->textures[rtidx];
              uint32_t rmw = rt->width >> rp.depth.resolve_level; if (!rmw) rmw = 1;
              uint32_t rmh = rt->height >> rp.depth.resolve_level; if (!rmh) rmh = 1;
              if (rt->sample_count != 1u || rt->pixfmt.vk_format != w->textures[dtidx].pixfmt.vk_format ||
                  rt_w > rmw || rt_h > rmh) {
                bad = true;
                bad_reason = "incompatible depth resolve attachment";
              } else {
                TOUCH_TEX_IDX((size_t)rtidx);
              }
            } else {
              TOUCH_TEX_IDX((size_t)rtidx);
            }
          }
        }
        if (!bad && rp.stencil.tex_handle != 0) {
          VkAttachmentLoadOp lop;
          VkAttachmentStoreOp sop;
          bool res = false;
          if (!kido_vk_map_load_op(rp.stencil.load_action, &lop) ||
              !kido_vk_map_store_op(rp.stencil.store_action, &sop, &res) || rp.stencil.resolve_filter > 1u) {
            bad = true;
          } else {
            ptrdiff_t tidx = find_texture_idx(w, rp.stencil.tex_handle, req->client_id);
            if (tidx < 0 || !w->textures[tidx].backing || !w->textures[tidx].pixfmt.is_stencil ||
                !kido_vk_validate_attachment_coords(
                    w->textures[tidx].mtl_texture_type, w->textures[tidx].mip_levels,
                    w->textures[tidx].total_slices, w->textures[tidx].depth,
                    w->textures[tidx].base_level, w->textures[tidx].base_slice,
                    w->textures[tidx].backing->mip_levels, w->textures[tidx].backing->array_layers,
                    w->textures[tidx].backing->depth, rp.stencil.level, rp.stencil.slice,
                    rp.stencil.depth_plane, NULL, NULL)) {
              bad = true;
              bad_reason = "invalid stencil attachment";
            } else {
              const vk_texture_t *st = &w->textures[tidx];
              if (rp_samples == 0u) rp_samples = st->sample_count;
              else if (rp_samples != st->sample_count) {
                bad = true;
                bad_reason = "mismatched render pass attachment sample counts";
              }
              uint32_t mw = st->width >> rp.stencil.level; if (!mw) mw = 1;
              uint32_t mh = st->height >> rp.stencil.level; if (!mh) mh = 1;
              if (rt_w == 0) rt_w = mw;
              if (rt_h == 0) rt_h = mh;
              if (!bad && (rt_w > mw || rt_h > mh)) {
                bad = true;
                bad_reason = "render area exceeds stencil attachment";
              }
              if (!bad) TOUCH_TEX_IDX((size_t)tidx);
            }
          }
          if (!bad && rp.stencil.resolve_tex_handle != 0) {
            ptrdiff_t rtidx = find_texture_idx(w, rp.stencil.resolve_tex_handle, req->client_id);
            ptrdiff_t stidx = find_texture_idx(w, rp.stencil.tex_handle, req->client_id);
            if (rtidx < 0 || stidx < 0 || !w->textures[rtidx].backing ||
                !kido_vk_validate_attachment_coords(
                    w->textures[rtidx].mtl_texture_type, w->textures[rtidx].mip_levels,
                    w->textures[rtidx].total_slices, w->textures[rtidx].depth,
                    w->textures[rtidx].base_level, w->textures[rtidx].base_slice,
                    w->textures[rtidx].backing->mip_levels, w->textures[rtidx].backing->array_layers,
                    w->textures[rtidx].backing->depth, rp.stencil.resolve_level, rp.stencil.resolve_slice,
                    rp.stencil.resolve_depth_plane, NULL, NULL)) {
              bad = true;
            } else if (res && w->textures[stidx].sample_count > 1u) {
              const vk_texture_t *rt = &w->textures[rtidx];
              uint32_t rmw = rt->width >> rp.stencil.resolve_level; if (!rmw) rmw = 1;
              uint32_t rmh = rt->height >> rp.stencil.resolve_level; if (!rmh) rmh = 1;
              if (rt->sample_count != 1u || rt->pixfmt.vk_format != w->textures[stidx].pixfmt.vk_format ||
                  rt_w > rmw || rt_h > rmh) {
                bad = true;
                bad_reason = "incompatible stencil resolve attachment";
              } else {
                TOUCH_TEX_IDX((size_t)rtidx);
              }
            } else {
              TOUCH_TEX_IDX((size_t)rtidx);
            }
          }
        }
        if (!bad && (rt_w == 0 || rt_h == 0)) {
          bad = true;
          bad_reason = "render pass has zero dimensions";
        }
        if (!bad) {
          in_render = true;
          rp_color_att_mask = pass_color_mask;
          rp_occ_queries = 0u;
          rp_stage_cursor = 0ULL;
          cur_rpso_idx = -1;
          memset(r_buf_off, 0, sizeof(r_buf_off));
          memset(r_is_bytes, 0, sizeof(r_is_bytes));
          memset(r_bytes_len, 0, sizeof(r_bytes_len));
          for (uint32_t st = 0; st < 2u; st++) {
            for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) r_buf_idx[st][i] = -1;
            for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) r_tex_idx[st][i] = -1;
            for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) r_samp_idx[st][i] = -1;
          }
        }
        break;
      }

      case KMTL_CMD_SET_RENDER_PIPELINE: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_state)) { bad = true; break; }
        struct kmtl_cmd_set_state c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t ridx = find_render_pipeline_idx(w, c.state_handle, req->client_id);
        if (ridx < 0) { bad = true; bad_reason = "unknown render pipeline handle"; break; }
        cur_rpso_idx = ridx;
        TOUCH_RPSO_IDX((size_t)ridx);
        break;
      }

      case KMTL_CMD_SET_VIEWPORT: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_viewport)) { bad = true; break; }
        break;
      }

      case KMTL_CMD_SET_VIEWPORTS: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_viewports)) { bad = true; break; }
        struct kmtl_cmd_set_viewports c;
        memcpy(&c, rec, sizeof(c));
        if (c.count == 0 || c.count > KMTL_MAX_VIEWPORTS ||
            hdr.size < sizeof(c) + (size_t)c.count * sizeof(struct kmtl_viewport_data)) {
          bad = true;
        }
        break;
      }

      case KMTL_CMD_SET_SCISSOR_RECT: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_scissor)) { bad = true; break; }
        break;
      }

      case KMTL_CMD_SET_SCISSOR_RECTS: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_scissors)) { bad = true; break; }
        struct kmtl_cmd_set_scissors c;
        memcpy(&c, rec, sizeof(c));
        if (c.count == 0 || c.count > KMTL_MAX_SCISSORS ||
            hdr.size < sizeof(c) + (size_t)c.count * sizeof(struct kmtl_scissor_data)) {
          bad = true;
        }
        break;
      }

      case KMTL_CMD_SET_CULL_MODE:
      case KMTL_CMD_SET_FRONT_FACING_WINDING:
      case KMTL_CMD_SET_TRIANGLE_FILL_MODE:
      case KMTL_CMD_SET_DEPTH_CLIP_MODE:
      case KMTL_CMD_SET_STENCIL_REF: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_u32)) { bad = true; break; }
        struct kmtl_cmd_set_u32 c;
        memcpy(&c, rec, sizeof(c));
        if (hdr.op == KMTL_CMD_SET_CULL_MODE && c.value > 2u) bad = true;
        if (hdr.op == KMTL_CMD_SET_FRONT_FACING_WINDING && c.value > 1u) bad = true;
        if (hdr.op == KMTL_CMD_SET_TRIANGLE_FILL_MODE && c.value > 1u) bad = true;
        if (hdr.op == KMTL_CMD_SET_DEPTH_CLIP_MODE && c.value > 1u) bad = true;
        break;
      }

      case KMTL_CMD_SET_DEPTH_STENCIL_STATE: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_state)) { bad = true; break; }
        struct kmtl_cmd_set_state c;
        memcpy(&c, rec, sizeof(c));
        if (c.state_handle != 0 && !find_depth_stencil(w, c.state_handle, req->client_id)) {
          bad = true;
          bad_reason = "unknown depth-stencil handle";
        }
        break;
      }

      case KMTL_CMD_SET_DEPTH_BIAS: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_depth_bias)) { bad = true; break; }
        break;
      }

      case KMTL_CMD_SET_BLEND_COLOR: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_blend_color)) { bad = true; break; }
        break;
      }

      case KMTL_CMD_SET_VISIBILITY_RESULT_MODE: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_visibility_mode)) { bad = true; break; }
        struct kmtl_cmd_set_visibility_mode c;
        memcpy(&c, rec, sizeof(c));
        if (c.mode > KMTL_VISIBILITY_MODE_COUNTING) {
          bad = true;
          bad_reason = "invalid visibility result mode";
          break;
        }
        if (c.mode != KMTL_VISIBILITY_MODE_DISABLED) {
          if (rp_occ_queries >= KMTL_OCC_QUERY_CAP) {
            bad = true;
            bad_reason = "occlusion query count exceeds per-pass limit";
            break;
          }
          ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
          if (bidx < 0 || (c.offset & 7ULL) != 0ULL ||
              c.offset > w->buffers[bidx].aligned_len ||
              w->buffers[bidx].aligned_len - c.offset < 8ULL) {
            bad = true;
            bad_reason = "invalid visibility result buffer or offset";
            break;
          }
          TOUCH_BUF_IDX((size_t)bidx, true);
          rp_occ_queries++;
        }
        break;
      }

      case KMTL_CMD_SET_VERTEX_BUFFER:
      case KMTL_CMD_SET_FRAGMENT_BUFFER: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_buffer)) { bad = true; break; }
        uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BUFFER) ? 1u : 0u;
        struct kmtl_cmd_set_buffer c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS) { bad = true; break; }
        r_is_bytes[st][c.index] = false;
        r_bytes_len[st][c.index] = 0;
        if (c.buf_handle == 0) {
          r_buf_idx[st][c.index] = -1;
          r_buf_off[st][c.index] = 0;
        } else {
          ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
          if (bidx < 0 || c.offset >= w->buffers[bidx].aligned_len) {
            bad = true;
            bad_reason = "invalid render buffer offset";
            break;
          }
          r_buf_idx[st][c.index] = bidx;
          r_buf_off[st][c.index] = c.offset;
        }
        break;
      }

      case KMTL_CMD_SET_VERTEX_BUFFER_OFFSET:
      case KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_buffer_offset)) { bad = true; break; }
        uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET) ? 1u : 0u;
        struct kmtl_cmd_set_buffer_offset c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS || r_buf_idx[st][c.index] < 0 ||
            c.offset >= w->buffers[r_buf_idx[st][c.index]].aligned_len) {
          bad = true;
          bad_reason = "invalid render buffer offset";
          break;
        }
        r_buf_off[st][c.index] = c.offset;
        break;
      }

      case KMTL_CMD_SET_VERTEX_BYTES:
      case KMTL_CMD_SET_FRAGMENT_BYTES: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_bytes)) { bad = true; break; }
        uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BYTES) ? 1u : 0u;
        struct kmtl_cmd_set_bytes c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS || c.length == 0 || c.length > KMTL_MAX_SET_BYTES ||
            sizeof(c) + c.length > hdr.size) {
          bad = true;
          break;
        }
        r_buf_idx[st][c.index] = -1;
        r_is_bytes[st][c.index] = true;
        r_bytes_len[st][c.index] = c.length;
        uint64_t next_off = align_up(rp_stage_cursor, g_bytes_align);
        if ((rp_stage_cursor > 0ULL && next_off == 0ULL) ||
            c.length > w->slot_staging_bytes ||
            next_off > w->slot_staging_bytes - c.length) {
          bad = true;
          bad_reason = "staging buffer exhausted for render setBytes";
        } else {
          rp_stage_cursor = next_off + c.length;
        }
        break;
      }

      case KMTL_CMD_SET_VERTEX_TEXTURE:
      case KMTL_CMD_SET_FRAGMENT_TEXTURE: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_texture)) { bad = true; break; }
        uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_TEXTURE) ? 1u : 0u;
        struct kmtl_cmd_set_texture c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_TEXTURE_SLOTS) { bad = true; break; }
        if (c.tex_handle == 0) {
          if (c.index < KMTL_VK_MAX_GFX_TEXTURES) r_tex_idx[st][c.index] = -1;
        } else {
          ptrdiff_t tidx = find_texture_idx(w, c.tex_handle, req->client_id);
          if (tidx < 0) { bad = true; bad_reason = "unknown texture handle"; break; }
          if (c.index < KMTL_VK_MAX_GFX_TEXTURES) {
            r_tex_idx[st][c.index] = tidx;
            /* Pin render-pass texture for pre-pass layout barrier lookahead lifetime. */
            TOUCH_TEX_IDX((size_t)tidx);
          }
        }
        break;
      }

      case KMTL_CMD_SET_VERTEX_SAMPLER:
      case KMTL_CMD_SET_FRAGMENT_SAMPLER: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_sampler)) { bad = true; break; }
        uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_SAMPLER) ? 1u : 0u;
        struct kmtl_cmd_set_sampler c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_SAMPLER_SLOTS) { bad = true; break; }
        if (c.sampler_handle == 0) {
          if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) r_samp_idx[st][c.index] = -1;
        } else {
          ptrdiff_t sidx = find_sampler_idx(w, c.sampler_handle, req->client_id);
          if (sidx < 0) { bad = true; bad_reason = "unknown sampler handle"; break; }
          if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) r_samp_idx[st][c.index] = sidx;
        }
        break;
      }

      case KMTL_CMD_DRAW_PRIMITIVES:
      case KMTL_CMD_DRAW_INDEXED_PRIMITIVES:
      case KMTL_CMD_DRAW_PRIMITIVES_INDIRECT:
      case KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT: {
        if (!in_render || cur_rpso_idx < 0) { bad = true; bad_reason = "draw without render pipeline"; break; }
        vk_render_pipeline_t *rpso = &w->render_pipelines[cur_rpso_idx];
        VkPrimitiveTopology vk_topo;
        bool is_direct_draw = false;
        bool is_indexed_draw = false;
        uint64_t draw_vstart = 0ULL, draw_vcount = 0ULL;
        uint64_t draw_base_inst = 0ULL, draw_inst_cnt = 1ULL;
        int64_t draw_base_vtx = 0;
        if (hdr.op == KMTL_CMD_DRAW_PRIMITIVES) {
          if (hdr.size < sizeof(struct kmtl_cmd_draw_primitives)) { bad = true; break; }
          struct kmtl_cmd_draw_primitives c;
          memcpy(&c, rec, sizeof(c));
          if (!kido_vk_map_primitive_type(c.primitive_type, &vk_topo) || c.instance_count == 0 ||
              c.vertex_start > UINT32_MAX || c.vertex_count > UINT32_MAX ||
              c.instance_count > UINT32_MAX || c.base_instance > UINT32_MAX ||
              c.vertex_start > (uint64_t)UINT32_MAX - c.vertex_count ||
              c.base_instance > (uint64_t)UINT32_MAX - c.instance_count) {
            bad = true;
            bad_reason = "invalid drawPrimitives arguments";
            break;
          }
          is_direct_draw = true;
          draw_vstart = c.vertex_start;
          draw_vcount = c.vertex_count;
          draw_base_inst = c.base_instance;
          draw_inst_cnt = c.instance_count;
        } else if (hdr.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES) {
          if (hdr.size < sizeof(struct kmtl_cmd_draw_indexed)) { bad = true; break; }
          struct kmtl_cmd_draw_indexed c;
          memcpy(&c, rec, sizeof(c));
          if (!kido_vk_map_primitive_type(c.primitive_type, &vk_topo) || c.index_type > 1u ||
              c.instance_count == 0 || c.index_count > UINT32_MAX || c.instance_count > UINT32_MAX ||
              c.base_instance > UINT32_MAX || c.base_vertex < INT32_MIN || c.base_vertex > INT32_MAX ||
              c.base_instance > (uint64_t)UINT32_MAX - c.instance_count) {
            bad = true;
            bad_reason = "invalid drawIndexedPrimitives arguments";
            break;
          }
          ptrdiff_t ibidx = find_buffer_idx(w, c.index_buf_handle, req->client_id);
          uint64_t elem_sz = (c.index_type == 0u) ? 2ULL : 4ULL;
          if (ibidx < 0 || (c.index_buf_offset & (elem_sz - 1ULL)) != 0 ||
              c.index_buf_offset >= w->buffers[ibidx].aligned_len ||
              c.index_count > (w->buffers[ibidx].aligned_len - c.index_buf_offset) / elem_sz) {
            bad = true;
            bad_reason = "invalid index buffer range";
            break;
          }
          TOUCH_BUF_IDX((size_t)ibidx, false);
          is_direct_draw = true;
          is_indexed_draw = true;
          draw_vcount = c.index_count;
          draw_base_vtx = c.base_vertex;
          draw_base_inst = c.base_instance;
          draw_inst_cnt = c.instance_count;
        } else if (hdr.op == KMTL_CMD_DRAW_PRIMITIVES_INDIRECT) {
          if (hdr.size < sizeof(struct kmtl_cmd_draw_indirect)) { bad = true; break; }
          struct kmtl_cmd_draw_indirect c;
          memcpy(&c, rec, sizeof(c));
          ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
          if (!kido_vk_map_primitive_type(c.primitive_type, &vk_topo) || ibidx < 0 ||
              (c.buf_offset & 3ULL) != 0 || c.buf_offset > w->buffers[ibidx].aligned_len ||
              w->buffers[ibidx].aligned_len - c.buf_offset < 16ULL) {
            bad = true;
            bad_reason = "invalid drawPrimitives indirect buffer";
            break;
          }
          TOUCH_BUF_IDX((size_t)ibidx, false);
        } else {
          if (hdr.size < sizeof(struct kmtl_cmd_draw_indexed_indirect)) { bad = true; break; }
          struct kmtl_cmd_draw_indexed_indirect c;
          memcpy(&c, rec, sizeof(c));
          ptrdiff_t idx_b = find_buffer_idx(w, c.index_buf_handle, req->client_id);
          ptrdiff_t ind_b = find_buffer_idx(w, c.indirect_buf_handle, req->client_id);
          uint64_t elem_sz = (c.index_type == 0u) ? 2ULL : 4ULL;
          if (!kido_vk_map_primitive_type(c.primitive_type, &vk_topo) || c.index_type > 1u ||
              idx_b < 0 || ind_b < 0 || (c.index_buf_offset & (elem_sz - 1ULL)) != 0 ||
              c.index_buf_offset >= w->buffers[idx_b].aligned_len ||
              (c.indirect_buf_offset & 3ULL) != 0 || c.indirect_buf_offset >= w->buffers[ind_b].aligned_len ||
              w->buffers[ind_b].aligned_len - c.indirect_buf_offset < 20ULL) {
            bad = true;
            bad_reason = "invalid drawIndexedPrimitives indirect buffers";
            break;
          }
          TOUCH_BUF_IDX((size_t)idx_b, false);
          TOUCH_BUF_IDX((size_t)ind_b, false);
        }

        /* Validate & pin vertex input buffers. */
        if (rpso->num_vtx_layouts > KMTL_MAX_VERTEX_LAYOUTS ||
            rpso->num_vtx_attrs > KMTL_MAX_VERTEX_ATTRS) {
          bad = true;
          bad_reason = "vertex layout count exceeds limit";
          break;
        }
        uint64_t vb_len[KMTL_MAX_BUFFER_SLOTS] = {0};
        uint64_t vb_off[KMTL_MAX_BUFFER_SLOTS] = {0};
        bool vb_bound[KMTL_MAX_BUFFER_SLOTS] = {false};
        for (uint32_t i = 0; i < rpso->num_vtx_layouts && !bad; i++) {
          uint32_t bslot = rpso->vtx_layouts[i].layout_index;
          if (bslot >= KMTL_MAX_BUFFER_SLOTS) {
            bad = true;
            bad_reason = "vertex layout index out of range";
            break;
          }
          if (r_is_bytes[0][bslot]) {
            vb_bound[bslot] = true;
            vb_len[bslot] = r_bytes_len[0][bslot];
            vb_off[bslot] = 0ULL;
            continue;
          }
          if (r_buf_idx[0][bslot] < 0) {
            bad = true;
            bad_reason = "missing vertex input buffer binding";
            break;
          }
          TOUCH_BUF_IDX((size_t)r_buf_idx[0][bslot], false);
          if (bad) break;
          vb_bound[bslot] = true;
          vb_len[bslot] = w->buffers[r_buf_idx[0][bslot]].aligned_len;
          vb_off[bslot] = r_buf_off[0][bslot];
          if (vb_off[bslot] >= vb_len[bslot]) {
            bad = true;
            bad_reason = "vertex buffer offset out of range";
            break;
          }
        }
        if (!bad && is_direct_draw && rpso->num_vtx_layouts > 0u &&
            !kido_vk_validate_draw_bounds(rpso->vtx_attrs, rpso->num_vtx_attrs,
                                            rpso->vtx_layouts, rpso->num_vtx_layouts,
                                            vb_len, vb_off, vb_bound, is_indexed_draw,
                                            draw_vstart, draw_vcount, draw_base_vtx,
                                            draw_base_inst, draw_inst_cnt)) {
          bad = true;
          bad_reason = "draw range exceeds bound vertex buffer";
          break;
        }
        /* Validate & pin vertex (set 0) and fragment (set 1) shader resources. */
        const kido_spv_info_t *stage_spvs[2] = {&rpso->vtx_spv, rpso->has_frag ? &rpso->frag_spv : NULL};
        bool stage_bin[2] = {rpso->vtx_is_binary, rpso->frag_is_binary};
        for (uint32_t st = 0; st < 2u && !bad; st++) {
          const kido_spv_info_t *spv = stage_spvs[st];
          if (!spv) continue;
          for (uint32_t bi = 0; bi < spv->num_bindings && !bad; bi++) {
            const kido_spv_binding_t *bd = &spv->bindings[bi];
            if (bd->set != st) continue;
            if (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||
                bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {
              if (bd->binding >= KMTL_MAX_BUFFER_SLOTS) { bad = true; break; }
              uint32_t s = bd->binding;
              if (r_is_bytes[st][s]) continue;
              if (r_buf_idx[st][s] < 0) {
                if (w->dummy_buf != VK_NULL_HANDLE) continue;
                bad = true;
                bad_reason = "missing shader buffer binding for draw";
                break;
              }
              uint64_t req_align = (bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)
                                       ? w->props.limits.minUniformBufferOffsetAlignment
                                       : w->staging_align;
              if (req_align > 1u &&
                  (!stage_bin[st] || bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER || s >= 16u) &&
                  (r_buf_off[st][s] % req_align) != 0) {
                bad = true;
                bad_reason = "unaligned shader buffer offset for draw";
                break;
              }
              TOUCH_BUF_IDX((size_t)r_buf_idx[st][s], !bd->readonly);
            } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||
                       bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) {
              if (bd->binding < KMTL_VK_TEX_BINDING_BASE ||
                  bd->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
                bad = true;
                break;
              }
              uint32_t tslot = bd->binding - KMTL_VK_TEX_BINDING_BASE;
              if (r_tex_idx[st][tslot] < 0) {
                if ((bd->image_dim == 2u ? w->dummy_view_3d : w->dummy_view_2d) != VK_NULL_HANDLE) {
                  continue;
                }
                bad = true;
                bad_reason = "missing shader texture binding for draw";
                break;
              }
              TOUCH_TEX_IDX((size_t)r_tex_idx[st][tslot]);
            } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLER) {
              if (bd->binding < KMTL_VK_SAMP_BINDING_BASE ||
                  bd->binding >= KMTL_VK_SAMP_BINDING_BASE + KMTL_VK_MAX_GFX_SAMPLERS) {
                bad = true;
                break;
              }
              uint32_t sslot = bd->binding - KMTL_VK_SAMP_BINDING_BASE;
              if (r_samp_idx[st][sslot] < 0) {
                if (w->dummy_sampler != VK_NULL_HANDLE) continue;
                bad = true;
                bad_reason = "missing shader sampler binding for draw";
                break;
              }
              TOUCH_SAMP_IDX((size_t)r_samp_idx[st][sslot]);
            } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) {
              if (bd->binding < KMTL_VK_TEX_BINDING_BASE ||
                  bd->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
                bad = true;
                break;
              }
              uint32_t tslot = bd->binding - KMTL_VK_TEX_BINDING_BASE;
              if (r_tex_idx[st][tslot] < 0) {
                if ((bd->image_dim == 2u ? w->dummy_view_3d : w->dummy_view_2d) == VK_NULL_HANDLE) {
                  bad = true;
                  bad_reason = "missing combined texture/sampler binding for draw";
                  break;
                }
              } else {
                TOUCH_TEX_IDX((size_t)r_tex_idx[st][tslot]);
              }
              if (r_samp_idx[st][tslot] < 0) {
                if (w->dummy_sampler == VK_NULL_HANDLE) {
                  bad = true;
                  bad_reason = "missing combined texture/sampler binding for draw";
                  break;
                }
              } else {
                TOUCH_SAMP_IDX((size_t)r_samp_idx[st][tslot]);
              }
            } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT) {
              if (st != 1u || bd->input_att_index >= KMTL_MAX_COLOR_ATTACHMENTS ||
                  (rp_color_att_mask & (1u << bd->input_att_index)) == 0u) {
                bad = true;
                bad_reason = "fragment framebuffer fetch references unbound color attachment";
                break;
              }
            }
          }
        }
        if (!bad && rpso->vtx_immediate_size > 0u) {
          uint32_t s = rpso->vtx_immediate_slot;
          if (s >= KMTL_MAX_BUFFER_SLOTS) {
            bad = true;
            bad_reason = "invalid vertex immediate slot";
          } else if (r_is_bytes[0][s]) {
            if (r_bytes_len[0][s] == 0u) {
              bad = true;
              bad_reason = "empty setVertexBytes payload for immediate push constant";
            }
          } else if (r_buf_idx[0][s] >= 0) {
            vk_buffer_t *ib = &w->buffers[r_buf_idx[0][s]];
            bool written_now = (ib->last_touch_gen == touch_gen &&
                                slot->touched_written[ib->last_touch_pos]);
            if (!buf_cpu_read_ptr(w, ib) || ib->gpu_dirty || ib->inflight_write_refs > 0 ||
                written_now || r_buf_off[0][s] >= ib->aligned_len ||
                (ib->aligned_len - r_buf_off[0][s]) < (uint64_t)rpso->vtx_immediate_size) {
              bad = true;
              bad_reason = "vertex immediate push constant requires coherent buffer or setBytes";
            } else {
              TOUCH_BUF_IDX((size_t)r_buf_idx[0][s], false);
            }
          } else {
            bad = true;
            bad_reason = "missing vertex buffer binding for immediate push constant";
          }
        }
        break;
      }

      case KMTL_CMD_PRESENT_DRAWABLE: {
        if (!w->display.enabled || !w->has_graphics || !w->surfaces_init) {
          bad = true;
          bad_status = KMTL_ERR_UNSUPP;
          bad_reason = "display presentation not supported on worker";
          break;
        }
        if (hdr.size != sizeof(struct kmtl_cmd_present_drawable)) {
          bad = true;
          bad_reason = "invalid presentDrawable command size";
          break;
        }
        struct kmtl_cmd_present_drawable pc;
        memcpy(&pc, rec, sizeof(pc));
        kmtl_surface_t *surf = kmtl_surface_find(&w->surfaces, pc.surface_handle, req->client_id);
        uint32_t sidx = 0u;
        uint64_t tex_h = 0u;
        if (!surf || !kmtl_surface_validate_present(surf, pc.drawable_id, &sidx, &tex_h)) {
          bad = true;
          bad_status = KMTL_ERR_INVAL;
          bad_reason = "invalid surface or drawable for presentDrawable";
          break;
        }
        if ((pc.flags & KMTL_PRESENT_FLAG_DISCARD) == 0u) {
          ptrdiff_t tidx = find_texture_idx(w, tex_h, req->client_id);
          if (tidx < 0) {
            bad = true;
            bad_status = KMTL_ERR_INVAL;
            bad_reason = "swapchain drawable texture missing";
            break;
          }
          TOUCH_TEX_IDX((size_t)tidx);
        }
        break;
      }

      default:
        bad = true;
        break;
      }
    }
  }
  #undef TOUCH_BUF_IDX
  #undef TOUCH_PSO_IDX
  #undef TOUCH_TEX_IDX
  #undef TOUCH_SAMP_IDX
  #undef VALIDATE_TOUCH_COMPUTE_BINDINGS
  #undef TOUCH_RPSO_IDX

  if (bad) {
    cmd_slot_release_idle(w, slot);
    return send_err(w->sock_fd, bad_status, bad_reason, out_cap);
  }

  /* Pass 2: Pre-submit CPU->GPU coherency sync once over all touched buffers. */
  for (size_t i = 0; i < slot->n_touched; i++) {
    vk_buffer_t *b = &w->buffers[slot->touched_idx[i]];
    if (b->is_dmabuf || b->is_host_ptr) {
      if (!w->dma_coherent && !host_preflushed) {
#if defined(__aarch64__)
        if (b->inflight_write_refs > 0) {
          /* Do not race CPU cache clean/invalidate against an in-flight GPU DMA write. */
          if (!drain_all_inflight(w)) {
            cmd_slot_release_idle(w, slot);
            send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
            return false;
          }
          b = &w->buffers[slot->touched_idx[i]];
        }
        if (w->shm_base) {
          arm64_flush_poc_parallel(w, w->shm_base + b->shm_offset, (size_t)b->aligned_len,
                                   slot->touched_written[i]);
          if (slot->touched_written[i] && b->gpu_dirty) {
            b->gpu_dirty = false;
            if (w->gpu_dirty_count > 0) w->gpu_dirty_count--;
          }
        }
#else
        if (b->is_dmabuf) {
          if (b->inflight_refs > 0) {
            if (!drain_all_inflight(w)) {
              cmd_slot_release_idle(w, slot);
              send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
              return false;
            }
            b = &w->buffers[slot->touched_idx[i]];
          }
          dmabuf_sync(b->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
        }
#endif
      }
    } else if (b->mapped && w->shm_base) {
      /* Staging memcpy must not race with an earlier in-flight GPU slot touching this buffer. */
      if (b->inflight_refs > 0) {
        if (!drain_all_inflight(w)) {
          cmd_slot_release_idle(w, slot);
          send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
          return false;
        }
        /* Re-fetch pointer after drain (w->buffers does not realloc during drain). */
        b = &w->buffers[slot->touched_idx[i]];
      }
      memcpy(b->mapped, w->shm_base + b->shm_offset, (size_t)b->aligned_len);
    }
  }

  /* Snapshot mip_layouts before Pass 3 recording so failed unsubmitted CBs can roll back cleanly. */
  if (!slot_snapshot_tex_layouts(w, slot)) {
    cmd_slot_release_idle(w, slot);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM snapshotting texture layouts", out_cap);
  }

  /*
   * Fast async commit reply: once Pass 1 stream validation and Pass 2
   * CPU->GPU coherency sync have succeeded, an async commit only returns the
   * assigned sequence number. Replying before vkBeginCommandBuffer +
   * vkQueueSubmit cuts the virtio RPC latency from ~120-260 us down to ~25 us
   * so guest VirtioMetalDevice stays inside its 60 us spin window even when
   * KVM GICv2 SPIs are delayed, while keeping strict FIFO ordering on sock_fd
   * because the next RPC is not read until Pass 3 submits to Vulkan.
   */
  bool early_replied = false;
  uint64_t seq = 0;
  if ((req->arg0 & (KMTL_COMMIT_WAIT_COMPLETED | KMTL_COMMIT_WAIT_SCHEDULED)) == 0 &&
      q->comp_slot_idx > 0 && q->last_error == 0) {
    seq = ++q->submitted_seq;
    struct kmtl_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    resp.status = KMTL_OK;
    resp.arg0 = seq;
    if (!send_resp(w->sock_fd, resp, NULL, 0, out_cap)) {
      cmd_slot_release_idle(w, slot);
      return false;
    }
    early_replied = true;
  }

  /* Pass 3: Record Vulkan command buffer(s), splitting only on small GPUs or staging wrap. */
  VkCommandBuffer cmd_buf = slot->cmd_buf;

  slot_reset_desc_pools(w, slot);
  vkResetCommandBuffer(cmd_buf, 0);
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(cmd_buf, &cbbi) != VK_SUCCESS) {
    cmd_slot_release_idle(w, slot);
    if (early_replied) {
      fail_early_replied_queue(w, q, seq, KMTL_ERR_GPU, true);
      return false;
    }
    return send_err(w->sock_fd, KMTL_ERR_GPU, "vkBeginCommandBuffer failed", out_cap);
  }

  bool use_ts = w->has_timestamps && slot->query_pool != VK_NULL_HANDLE;
  if (use_ts) {
    vkCmdResetQueryPool(cmd_buf, slot->query_pool, 0, 2);
    vkCmdWriteTimestamp(cmd_buf, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, slot->query_pool, 0);
  }

  ptrdiff_t cur_pso_idx = -1;
  bool in_comp_concurrent = false;
  ptrdiff_t bound_buf_idx[KMTL_MAX_BUFFER_SLOTS];
  ptrdiff_t comp_accel_idx[KMTL_MAX_BUFFER_SLOTS];
  for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
    bound_buf_idx[s] = -1;
    comp_accel_idx[s] = -1;
  }
  uint64_t bound_off[KMTL_MAX_BUFFER_SLOTS] = {0};
  bool bound_is_bytes[KMTL_MAX_BUFFER_SLOTS] = {false};
  const uint8_t *bound_bytes_src[KMTL_MAX_BUFFER_SLOTS] = {NULL};
  uint64_t bound_bytes_off[KMTL_MAX_BUFFER_SLOTS] = {0};
  uint32_t bound_bytes_len[KMTL_MAX_BUFFER_SLOTS] = {0};
  ptrdiff_t comp_tex_idx[KMTL_VK_MAX_GFX_TEXTURES];
  ptrdiff_t comp_samp_idx[KMTL_VK_MAX_GFX_SAMPLERS];
  for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) comp_tex_idx[i] = -1;
  for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) comp_samp_idx[i] = -1;

  vk_render_enc_state_t rs;
  memset(&rs, 0, sizeof(rs));
  rs.cur_rpso_idx = -1;

  uint64_t staging_cursor = 0;
  kido_vk_align_cache_reset(&slot->align_cache);
  uint32_t chunk_dispatches = 0;
  uint64_t chunk_workgroups = 0;
  bool any_gpu_cmd = false;
  bool did_intermediate_flush = false;
  bool submitted_pending = false;
  uint64_t first_submit_ns = 0;
  bool gpu_fatal = false;

  size_t pos = 0;
  while (pos < stream_len && !bad) {
    struct kmtl_cmd_hdr hdr;
    memcpy(&hdr, stream + pos, sizeof(hdr));
    const uint8_t *rec = stream + pos;
    pos += hdr.size;

    switch (hdr.op) {
    case KMTL_CMD_BEGIN_COMPUTE:
      in_comp_concurrent = (hdr.flags == 1u);
      cur_pso_idx = -1;
      for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
        bound_buf_idx[s] = -1;
        comp_accel_idx[s] = -1;
      }
      for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) comp_tex_idx[i] = -1;
      for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) comp_samp_idx[i] = -1;
      memset(bound_off, 0, sizeof(bound_off));
      memset(bound_is_bytes, 0, sizeof(bound_is_bytes));
      memset(bound_bytes_src, 0, sizeof(bound_bytes_src));
      memset(bound_bytes_len, 0, sizeof(bound_bytes_len));
      if (any_gpu_cmd || w->slots_in_flight > 0) emit_full_barrier(w, cmd_buf);
      break;

    case KMTL_CMD_BEGIN_BLIT:
    case KMTL_CMD_BEGIN_ACCEL_STRUCT:
      if (any_gpu_cmd || w->slots_in_flight > 0) emit_full_barrier(w, cmd_buf);
      break;

    case KMTL_CMD_BUILD_ACCEL_STRUCT: {
      struct kmtl_cmd_build_accel_struct c;
      memcpy(&c, rec, sizeof(c));
      ptrdiff_t dst_idx = find_accel_struct_idx(w, c.dst_as_handle, req->client_id);
      ptrdiff_t scr_idx = find_buffer_idx(w, c.scratch_buf_handle, req->client_id);
      if (dst_idx < 0 || scr_idx < 0) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "missing AS or scratch buffer during record";
        break;
      }
      vk_accel_struct_t *dst_as = &w->accel_structs[dst_idx];
      vk_buffer_t *scr_buf = &w->buffers[scr_idx];
      uint64_t scr_len = scr_buf->requested_len ? scr_buf->requested_len : scr_buf->aligned_len;

      if (c.desc.kind == KMTL_AS_KIND_BOTTOM) {
        struct kmtl_accel_tri_geom geoms[KMTL_MAX_AS_GEOMETRIES];
        kido_rt_geom_bufs_t gbufs[KMTL_MAX_AS_GEOMETRIES];
        memset(gbufs, 0, sizeof(gbufs));
        for (uint32_t gi = 0; gi < c.desc.geometry_count; gi++) {
          memcpy(&geoms[gi], rec + sizeof(c) + (size_t)gi * sizeof(struct kmtl_accel_tri_geom),
                 sizeof(struct kmtl_accel_tri_geom));
          ptrdiff_t vb = find_buffer_idx(w, geoms[gi].vertex_buf_handle, req->client_id);
          gbufs[gi].vertex_buf = w->buffers[vb].buffer;
          gbufs[gi].vertex_buf_len = w->buffers[vb].requested_len ? w->buffers[vb].requested_len
                                                                  : w->buffers[vb].aligned_len;
          if (geoms[gi].index_buf_handle != 0u) {
            ptrdiff_t ib = find_buffer_idx(w, geoms[gi].index_buf_handle, req->client_id);
            gbufs[gi].index_buf = w->buffers[ib].buffer;
            gbufs[gi].index_buf_len = w->buffers[ib].requested_len ? w->buffers[ib].requested_len
                                                                   : w->buffers[ib].aligned_len;
          }
          if (geoms[gi].transform_buf_handle != 0u) {
            ptrdiff_t tb = find_buffer_idx(w, geoms[gi].transform_buf_handle, req->client_id);
            gbufs[gi].transform_buf = w->buffers[tb].buffer;
            gbufs[gi].transform_buf_len = w->buffers[tb].requested_len
                                              ? w->buffers[tb].requested_len
                                              : w->buffers[tb].aligned_len;
          }
        }
        if (!vk_rt_record_build_blas(w->device, &w->rt_fn, &w->rt_limits, cmd_buf, w->has_sync2,
                                     w->pfn_cmd_pipeline_barrier2, dst_as, scr_buf->buffer,
                                     c.scratch_buf_offset, scr_len, &c.desc, geoms,
                                     gbufs)) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "vkCmdBuildAccelerationStructuresKHR (BLAS) failed";
          break;
        }
      } else {
        const uint8_t *inst_ptr = NULL;
        uint64_t inst_len = 0u;
        if (c.desc.instance_count > 0u) {
          ptrdiff_t ib = find_buffer_idx(w, c.desc.instance_buf_handle, req->client_id);
          inst_ptr = buf_cpu_read_ptr(w, &w->buffers[ib]);
          inst_len = w->buffers[ib].requested_len ? w->buffers[ib].requested_len
                                                  : w->buffers[ib].aligned_len;
        }
        VkDeviceAddress blas_addrs[KMTL_MAX_AS_BLAS_REFS];
        bool blas_ok = true;
        for (uint32_t bi = 0; bi < c.desc.blas_count; bi++) {
          uint64_t bh = 0u;
          memcpy(&bh, rec + sizeof(c) + (size_t)bi * sizeof(uint64_t), sizeof(uint64_t));
          ptrdiff_t bidx = find_accel_struct_idx(w, bh, req->client_id);
          if (bidx < 0 || !w->accel_structs[bidx].built ||
              w->accel_structs[bidx].kind != KMTL_AS_KIND_BOTTOM ||
              w->accel_structs[bidx].dev_addr == 0u) {
            blas_ok = false;
            break;
          }
          blas_addrs[bi] = w->accel_structs[bidx].dev_addr;
        }
        if (!blas_ok ||
            !vk_rt_record_build_tlas(w->device, &w->mem_props, &w->rt_fn, &w->rt_limits, cmd_buf,
                                     w->has_sync2, w->pfn_cmd_pipeline_barrier2, dst_as,
                                     scr_buf->buffer, c.scratch_buf_offset, scr_len,
                                     &c.desc, inst_ptr, inst_len, blas_addrs, c.desc.blas_count)) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "vkCmdBuildAccelerationStructuresKHR (TLAS) failed";
          break;
        }
      }
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT: {
      struct kmtl_cmd_set_accel_struct c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_MAX_BUFFER_SLOTS) {
        comp_accel_idx[c.index] =
            c.as_handle ? find_accel_struct_idx(w, c.as_handle, req->client_id) : -1;
      }
      break;
    }

    case KMTL_CMD_END_ENCODER:
      if (rs.active) {
        if (rs.occ_active && slot->occ_query_pool) {
          vkCmdEndQuery(cmd_buf, slot->occ_query_pool, rs.occ_cur_query);
          rs.occ_active = false;
        }
        if (rs.using_legacy_rp) {
          vkCmdEndRenderPass(cmd_buf);
        } else {
          w->pfn_cmd_end_rendering(cmd_buf);
        }
        if (rs.occ_rec_count > 0u && slot->occ_query_pool) {
          for (uint32_t qi = 0u; qi < rs.occ_rec_count; qi++) {
            ptrdiff_t bidx = rs.occ_rec_buf[qi];
            if (bidx >= 0 && (size_t)bidx < w->buffers_cap && w->buffers[bidx].active) {
              vkCmdCopyQueryPoolResults(
                  cmd_buf, slot->occ_query_pool, rs.occ_rec_qidx[qi], 1u,
                  w->buffers[bidx].buffer, rs.occ_rec_off[qi], sizeof(uint64_t),
                  VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT);
            }
          }
          emit_full_barrier(w, cmd_buf);
        }
        rs.active = false;
        rs.using_legacy_rp = false;
        rs.cur_rpso_idx = -1;
      } else {
        if (in_comp_concurrent && any_gpu_cmd) emit_full_barrier(w, cmd_buf);
        in_comp_concurrent = false;
        cur_pso_idx = -1;
        memset(bound_is_bytes, 0, sizeof(bound_is_bytes));
        memset(bound_bytes_src, 0, sizeof(bound_bytes_src));
        memset(bound_bytes_len, 0, sizeof(bound_bytes_len));
      }
      break;

    case KMTL_CMD_SET_PIPELINE: {
      struct kmtl_cmd_set_pipeline c;
      memcpy(&c, rec, sizeof(c));
      cur_pso_idx = find_pipeline_idx(w, c.pso_handle, req->client_id);
      break;
    }

    case KMTL_CMD_SET_BUFFER: {
      struct kmtl_cmd_set_buffer c;
      memcpy(&c, rec, sizeof(c));
      bound_is_bytes[c.index] = false;
      bound_bytes_src[c.index] = NULL;
      bound_bytes_len[c.index] = 0;
      if (c.buf_handle == 0) {
        bound_buf_idx[c.index] = -1;
        bound_off[c.index] = 0;
      } else {
        bound_buf_idx[c.index] = find_buffer_idx(w, c.buf_handle, req->client_id);
        bound_off[c.index] = c.offset;
      }
      break;
    }

    case KMTL_CMD_SET_BUFFER_OFFSET: {
      struct kmtl_cmd_set_buffer_offset c;
      memcpy(&c, rec, sizeof(c));
      bound_off[c.index] = c.offset;
      break;
    }

    case KMTL_CMD_SET_BYTES: {
      struct kmtl_cmd_set_bytes c;
      memcpy(&c, rec, sizeof(c));
      if (!slot_ensure_staging(w, slot)) {
        bad = true;
        bad_status = KMTL_ERR_NOMEM;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "failed to allocate slot staging buffer";
        break;
      }
      uint64_t off = align_up(staging_cursor, w->staging_align);
      if (off + c.length > w->slot_staging_bytes) {
        bound_is_bytes[c.index] = false;
        bound_bytes_src[c.index] = NULL;
        bound_bytes_len[c.index] = 0;
        if (!any_gpu_cmd) {
          if (!repack_active_set_bytes(w, slot, bound_is_bytes, bound_bytes_src, bound_bytes_off,
                                       bound_bytes_len, &staging_cursor)) {
            bad = true;
            gpu_fatal = did_intermediate_flush;
            bad_reason = "staging buffer exhausted for setBytes";
            break;
          }
        } else if (!flush_commit_chunk(w, slot,
                                       bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                       &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                       &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                       &submitted_pending)) {
          bad = true;
          gpu_fatal = true;
          bad_reason = "intermediate command buffer chunk flush failed";
          break;
        }
        off = align_up(staging_cursor, w->staging_align);
        if (off + c.length > w->slot_staging_bytes) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "staging buffer exhausted for setBytes";
          break;
        }
      }
      memcpy(slot->staging_ptr + off, rec + sizeof(c), c.length);
      staging_cursor = off + c.length;
      slot_note_staging_write(slot, staging_cursor);
      bound_buf_idx[c.index] = -1;
      bound_is_bytes[c.index] = true;
      bound_bytes_src[c.index] = rec + sizeof(c);
      bound_bytes_off[c.index] = off;
      bound_bytes_len[c.index] = c.length;
      break;
    }

    case KMTL_CMD_SET_TG_MEM:
      break;

    case KMTL_CMD_SET_COMPUTE_TEXTURE: {
      struct kmtl_cmd_set_texture c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_VK_MAX_GFX_TEXTURES) {
        comp_tex_idx[c.index] = c.tex_handle ? find_texture_idx(w, c.tex_handle, req->client_id) : -1;
      }
      break;
    }

    case KMTL_CMD_SET_COMPUTE_SAMPLER: {
      struct kmtl_cmd_set_sampler c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) {
        comp_samp_idx[c.index] = c.sampler_handle ? find_sampler_idx(w, c.sampler_handle, req->client_id) : -1;
      }
      break;
    }

    case KMTL_CMD_DISPATCH_THREADGROUPS:
    case KMTL_CMD_DISPATCH_THREADS: {
      vk_pipeline_t *cur_pso = &w->pipelines[cur_pso_idx];
      struct kmtl_cmd_dispatch c;
      memcpy(&c, rec, sizeof(c));
      uint64_t ngx = c.gx, ngy = c.gy, ngz = c.gz;
      if (hdr.op == KMTL_CMD_DISPATCH_THREADS) {
        ngx = (c.gx + c.tx - 1) / c.tx;
        ngy = (c.gy + c.ty - 1) / c.ty;
        ngz = (c.gz + c.tz - 1) / c.tz;
      }
      uint64_t disp_wgs = ngx;
      if (ngy > 0 && disp_wgs <= UINT64_MAX / ngy) disp_wgs *= ngy;
      else disp_wgs = UINT64_MAX;
      if (ngz > 0 && disp_wgs <= UINT64_MAX / ngz) disp_wgs *= ngz;
      else disp_wgs = UINT64_MAX;
      bool split_disp = (w->max_chunk_dispatches > 0 && chunk_dispatches >= w->max_chunk_dispatches);
      bool split_wg = (w->max_chunk_workgroups > 0 &&
                       (chunk_workgroups >= w->max_chunk_workgroups ||
                        (disp_wgs <= w->max_chunk_workgroups &&
                         chunk_workgroups > w->max_chunk_workgroups - disp_wgs)));
      if (any_gpu_cmd && (split_disp || split_wg)) {
        if (!flush_commit_chunk(w, slot,
                                bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                &submitted_pending)) {
          bad = true;
          gpu_fatal = true;
          bad_reason = "intermediate command buffer chunk flush failed";
          break;
        }
      }
      VkPipeline pipe = get_or_create_vk_pipeline(w, slot, cur_pso, (uint32_t)c.tx, (uint32_t)c.ty, (uint32_t)c.tz);
      if (!pipe) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "vkCreateComputePipelines failed";
        break;
      }

      /* Transition any compute textures to SHADER_READ_ONLY_OPTIMAL or GENERAL. */
      for (uint32_t t = 0; t < KMTL_VK_MAX_GFX_TEXTURES; t++) {
        if (!(cur_pso->spv_info.tex_mask[0] & (1u << t)) || comp_tex_idx[t] < 0) continue;
        vk_texture_t *tx = &w->textures[comp_tex_idx[t]];
        VkImageLayout want = (cur_pso->spv_info.storage_tex_mask[0] & (1u << t))
                                 ? VK_IMAGE_LAYOUT_GENERAL
                                 : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        cmd_transition_image(w, cmd_buf, tx->backing, tx->base_level, tx->mip_levels, want);
      }

      if (!bind_stage_descriptor_set(w, slot, VK_PIPELINE_BIND_POINT_COMPUTE, cur_pso->pipe_layout,
                                     cur_pso->ds_layout, 0u, &cur_pso->spv_info, cur_pso->binding_mask,
                                     cur_pso->is_binary, cur_pso->immediate_size > 0u, &staging_cursor,
                                     bound_buf_idx, bound_off, bound_is_bytes,
                                     bound_bytes_off, bound_bytes_len, comp_tex_idx, comp_samp_idx,
                                     comp_accel_idx, NULL, NULL)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "vkAllocateDescriptorSets failed";
        break;
      }

      if (cur_pso->immediate_size > 0u) {
        uint32_t s = cur_pso->immediate_slot;
        uint8_t imm_pc[KIDO_AIR2_MAX_IMMEDIATE_BYTES];
        const uint8_t *bmapped = NULL;
        uint64_t blen = 0ULL;
        uint64_t boff = 0ULL;
        bool bdirty = false;
        if (!bound_is_bytes[s] && bound_buf_idx[s] >= 0 &&
            (size_t)bound_buf_idx[s] < w->buffers_cap && w->buffers[bound_buf_idx[s]].active) {
          const vk_buffer_t *b = &w->buffers[bound_buf_idx[s]];
          bmapped = buf_cpu_read_ptr(w, b);
          blen = b->aligned_len;
          boff = bound_off[s];
          bdirty = b->gpu_dirty;
        }
        if (!kido_vk_pack_immediate_push_data(
                cur_pso->immediate_size, w->props.limits.maxPushConstantsSize, bound_is_bytes[s],
                bound_bytes_src[s], bound_bytes_len[s], bmapped, blen, boff, bdirty, imm_pc,
                sizeof(imm_pc))) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "failed to pack compute immediate push constants";
          break;
        }
        vkCmdPushConstants(cmd_buf, cur_pso->pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0,
                           cur_pso->immediate_size, imm_pc);
      } else {
        uint32_t ptr_pc[32] = {0};
        for (uint32_t s = 0; s < 16u; s++) {
          if (bound_is_bytes[s]) {
            ptr_pc[s] = KMTL_PTR_TAG_BYTES | s;
            ptr_pc[16u + s] = 0u;
          } else if (bound_buf_idx[s] >= 0) {
            ptr_pc[s] = (uint32_t)w->buffers[bound_buf_idx[s]].handle;
            ptr_pc[16u + s] = (uint32_t)bound_off[s];
          }
        }
        vkCmdPushConstants(cmd_buf, cur_pso->pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(ptr_pc), ptr_pc);
      }
      vkCmdBindPipeline(cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
      vkCmdDispatch(cmd_buf, (uint32_t)ngx, (uint32_t)ngy, (uint32_t)ngz);
      if (!in_comp_concurrent) emit_full_barrier(w, cmd_buf);
      chunk_dispatches++;
      if (disp_wgs <= UINT64_MAX - chunk_workgroups) chunk_workgroups += disp_wgs;
      else chunk_workgroups = UINT64_MAX;
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_DISPATCH_INDIRECT: {
      bool split_disp = (w->max_chunk_dispatches > 0 && chunk_dispatches >= w->max_chunk_dispatches);
      bool split_wg = (w->max_chunk_workgroups > 0 && chunk_workgroups >= w->max_chunk_workgroups);
      if (any_gpu_cmd && (split_disp || split_wg)) {
        if (!flush_commit_chunk(w, slot,
                                bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                &submitted_pending)) {
          bad = true;
          gpu_fatal = true;
          bad_reason = "intermediate command buffer chunk flush failed";
          break;
        }
      }
      vk_pipeline_t *cur_pso = &w->pipelines[cur_pso_idx];
      struct kmtl_cmd_dispatch_indirect c;
      memcpy(&c, rec, sizeof(c));
      ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
      VkPipeline pipe = get_or_create_vk_pipeline(w, slot, cur_pso, (uint32_t)c.tx, (uint32_t)c.ty, (uint32_t)c.tz);
      if (!pipe) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "vkCreateComputePipelines failed";
        break;
      }
      for (uint32_t t = 0; t < KMTL_VK_MAX_GFX_TEXTURES; t++) {
        if (!(cur_pso->spv_info.tex_mask[0] & (1u << t)) || comp_tex_idx[t] < 0) continue;
        vk_texture_t *tx = &w->textures[comp_tex_idx[t]];
        VkImageLayout want = (cur_pso->spv_info.storage_tex_mask[0] & (1u << t))
                                 ? VK_IMAGE_LAYOUT_GENERAL
                                 : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        cmd_transition_image(w, cmd_buf, tx->backing, tx->base_level, tx->mip_levels, want);
      }
      if (!bind_stage_descriptor_set(w, slot, VK_PIPELINE_BIND_POINT_COMPUTE, cur_pso->pipe_layout,
                                     cur_pso->ds_layout, 0u, &cur_pso->spv_info, cur_pso->binding_mask,
                                     cur_pso->is_binary, cur_pso->immediate_size > 0u, &staging_cursor,
                                     bound_buf_idx, bound_off, bound_is_bytes,
                                     bound_bytes_off, bound_bytes_len, comp_tex_idx, comp_samp_idx,
                                     comp_accel_idx, NULL, NULL)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "vkAllocateDescriptorSets failed";
        break;
      }
      if (cur_pso->immediate_size > 0u) {
        uint32_t s = cur_pso->immediate_slot;
        uint8_t imm_pc[KIDO_AIR2_MAX_IMMEDIATE_BYTES];
        const uint8_t *bmapped = NULL;
        uint64_t blen = 0ULL;
        uint64_t boff = 0ULL;
        bool bdirty = false;
        if (!bound_is_bytes[s] && bound_buf_idx[s] >= 0 &&
            (size_t)bound_buf_idx[s] < w->buffers_cap && w->buffers[bound_buf_idx[s]].active) {
          const vk_buffer_t *b = &w->buffers[bound_buf_idx[s]];
          bmapped = buf_cpu_read_ptr(w, b);
          blen = b->aligned_len;
          boff = bound_off[s];
          bdirty = b->gpu_dirty;
        }
        if (!kido_vk_pack_immediate_push_data(
                cur_pso->immediate_size, w->props.limits.maxPushConstantsSize, bound_is_bytes[s],
                bound_bytes_src[s], bound_bytes_len[s], bmapped, blen, boff, bdirty, imm_pc,
                sizeof(imm_pc))) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "failed to pack compute immediate push constants";
          break;
        }
        vkCmdPushConstants(cmd_buf, cur_pso->pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0,
                           cur_pso->immediate_size, imm_pc);
      } else {
        uint32_t ptr_pc[32] = {0};
        for (uint32_t s = 0; s < 16u; s++) {
          if (bound_is_bytes[s]) {
            ptr_pc[s] = KMTL_PTR_TAG_BYTES | s;
            ptr_pc[16u + s] = 0u;
          } else if (bound_buf_idx[s] >= 0) {
            ptr_pc[s] = (uint32_t)w->buffers[bound_buf_idx[s]].handle;
            ptr_pc[16u + s] = (uint32_t)bound_off[s];
          }
        }
        vkCmdPushConstants(cmd_buf, cur_pso->pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(ptr_pc), ptr_pc);
      }
      vkCmdBindPipeline(cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
      vkCmdDispatchIndirect(cmd_buf, w->buffers[ibidx].buffer, c.offset);
      if (!in_comp_concurrent) emit_full_barrier(w, cmd_buf);
      chunk_dispatches++;
      if (KMTL_INDIRECT_WG_ESTIMATE <= UINT64_MAX - chunk_workgroups) {
        chunk_workgroups += KMTL_INDIRECT_WG_ESTIMATE;
      } else {
        chunk_workgroups = UINT64_MAX;
      }
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_MEMORY_BARRIER:
      emit_full_barrier(w, cmd_buf);
      break;

    case KMTL_CMD_BLIT_COPY_BUFFER: {
      struct kmtl_cmd_blit_copy c;
      memcpy(&c, rec, sizeof(c));
      if (c.size > 0) {
        ptrdiff_t sidx = find_buffer_idx(w, c.src_handle, req->client_id);
        ptrdiff_t didx = find_buffer_idx(w, c.dst_handle, req->client_id);
        VkBufferCopy region = {.srcOffset = c.src_offset, .dstOffset = c.dst_offset, .size = c.size};
        vkCmdCopyBuffer(cmd_buf, w->buffers[sidx].buffer, w->buffers[didx].buffer, 1, &region);
        kido_vk_align_cache_invalidate_handle(&slot->align_cache, c.dst_handle);
        emit_full_barrier(w, cmd_buf);
        any_gpu_cmd = true;
      }
      break;
    }

    case KMTL_CMD_BLIT_FILL_BUFFER: {
      struct kmtl_cmd_blit_fill c;
      memcpy(&c, rec, sizeof(c));
      if (c.size > 0) {
        ptrdiff_t didx = find_buffer_idx(w, c.dst_handle, req->client_id);
        kido_vk_align_cache_invalidate_handle(&slot->align_cache, c.dst_handle);
        if ((c.offset & 3ULL) == 0 && (c.size & 3ULL) == 0) {
          uint32_t v32 = (uint32_t)c.value * 0x01010101u;
          vkCmdFillBuffer(cmd_buf, w->buffers[didx].buffer, c.offset, c.size, v32);
          emit_full_barrier(w, cmd_buf);
          any_gpu_cmd = true;
        } else {
          if (!slot_ensure_staging(w, slot)) {
            bad = true;
            bad_status = KMTL_ERR_NOMEM;
            gpu_fatal = did_intermediate_flush;
            bad_reason = "failed to allocate slot staging buffer";
            break;
          }
          uint64_t remaining = c.size;
          uint64_t dst_off = c.offset;
          while (remaining > 0) {
            uint64_t off = align_up(staging_cursor, 4);
            if (off >= w->slot_staging_bytes) {
              if (!any_gpu_cmd) {
                staging_cursor = 0;
              } else if (!flush_commit_chunk(w, slot,
                                             bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                             &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                             &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                             &submitted_pending)) {
                bad = true;
                gpu_fatal = true;
                bad_reason = "intermediate command buffer chunk flush failed";
                break;
              }
              off = align_up(staging_cursor, 4);
              if (off >= w->slot_staging_bytes) {
                bad = true;
                gpu_fatal = did_intermediate_flush;
                bad_reason = "staging full for unaligned fill";
                break;
              }
            }
            uint64_t chunk = w->slot_staging_bytes - off;
            if (chunk > remaining) chunk = remaining;
            memset(slot->staging_ptr + off, c.value, (size_t)chunk);
            VkBufferCopy r = {.srcOffset = off, .dstOffset = dst_off, .size = chunk};
            vkCmdCopyBuffer(cmd_buf, slot->staging_buf, w->buffers[didx].buffer, 1, &r);
            staging_cursor = off + chunk;
            slot_note_staging_write(slot, staging_cursor);
            dst_off += chunk;
            remaining -= chunk;
            any_gpu_cmd = true;
          }
          if (!bad) emit_full_barrier(w, cmd_buf);
        }
      }
      break;
    }

    case KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE:
    case KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER: {
      struct kmtl_cmd_blit_buf_tex c;
      memcpy(&c, rec, sizeof(c));
      ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
      ptrdiff_t tidx = find_texture_idx(w, c.tex_handle, req->client_id);
      vk_buffer_t *buf = &w->buffers[bidx];
      vk_texture_t *tex = &w->textures[tidx];
      uint32_t row_len = 0, img_h = 0;
      (void)validate_blit_buf_tex_cmd(buf, tex, &c, &row_len, &img_h);
      VkImageAspectFlags aspect = tex->pixfmt.aspect_mask;
      if (tex->pixfmt.is_depth && tex->pixfmt.is_stencil) {
        aspect = (c.options & 2u) ? VK_IMAGE_ASPECT_STENCIL_BIT : VK_IMAGE_ASPECT_DEPTH_BIT;
      }
      uint32_t abs_mip = tex->base_level + c.level;
      uint32_t abs_slice = (tex->mtl_texture_type == 7u) ? 0u : (tex->base_slice + c.slice);
      bool is_b2t = (hdr.op == KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE);
      if (is_b2t && tex->sw_bc_mtl_fmt != 0u) {
        /* Software-decoded BC buffer-to-texture copy: wait for any prior GPU writes to buf,
           decode BC blocks into slot staging buffer in bounded row slabs, and copy to image. */
        bool did_sync_here = false;
        if (buf->inflight_write_refs > 0u) {
          if (!drain_all_inflight(w)) {
            bad = true;
            gpu_fatal = true;
            bad_reason = "software BC blit buffer drain failed";
            break;
          }
          buf = &w->buffers[bidx];
          tex = &w->textures[tidx];
          did_sync_here = true;
        }
        if (any_gpu_cmd || buf->gpu_dirty) {
          if (!flush_commit_chunk(w, slot,
                                  bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                  &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                  &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                  &submitted_pending)) {
            bad = true;
            gpu_fatal = true;
            bad_reason = "software BC blit pre-flush failed";
            break;
          }
          did_sync_here = true;
        }
        const uint8_t *src_base = buf->mapped ? (const uint8_t *)buf->mapped
                                              : (w->shm_base ? (w->shm_base + buf->shm_offset) : NULL);
        if (!src_base) {
          bad = true;
          bad_reason = "software BC blit source buffer is not host accessible";
          break;
        }
        uint32_t bc_blk_b = kido_bc_block_bytes(tex->sw_bc_mtl_fmt);
        uint32_t dec_px_b = kido_bc_decoded_pixel_bytes(tex->sw_bc_mtl_fmt);
        uint64_t bw = ((uint64_t)c.w + 3ULL) / 4ULL;
        uint64_t bh = ((uint64_t)c.h + 3ULL) / 4ULL;
        uint64_t bc_min_row = bw * bc_blk_b;
        uint64_t bc_bpr = c.bytes_per_row ? c.bytes_per_row : bc_min_row;
        uint64_t bc_bpi = c.bytes_per_image ? c.bytes_per_image : (bc_bpr * bh);
        uint64_t bc_span = (c.d > 1u ? (uint64_t)(c.d - 1u) * bc_bpi : 0ULL) +
                           (bh > 1u ? (bh - 1ULL) * bc_bpr : 0ULL) + bc_min_row;
        if (bc_blk_b == 0u || dec_px_b == 0u ||
            (uint64_t)c.w > UINT64_MAX / dec_px_b ||
            c.buf_offset > buf->aligned_len || bc_span > buf->aligned_len - c.buf_offset) {
          bad = true;
          bad_reason = "software BC blit bounds overflow";
          break;
        }
        uint64_t dec_row = (uint64_t)c.w * dec_px_b;
        if (dec_row > UINT64_MAX / 4ULL) {
          bad = true;
          bad_reason = "software BC blit decoded row overflow";
          break;
        }
        uint64_t dec_brow_bytes = dec_row * 4ULL;
        if (!slot_ensure_staging(w, slot)) {
          bad = true;
          bad_status = KMTL_ERR_NOMEM;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "failed to allocate slot staging buffer for software BC blit";
          break;
        }
        if (dec_brow_bytes > w->slot_staging_bytes) {
          bad = true;
          bad_status = KMTL_ERR_NOMEM;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "software BC blit row slab exceeds staging capacity";
          break;
        }
#if defined(__aarch64__)
        if (!buf->mapped && !w->dma_coherent && (did_sync_here || buf->gpu_dirty)) {
          arm64_flush_poc_parallel(w, src_base + c.buf_offset, (size_t)bc_span, true);
        }
#else
        if (buf->is_dmabuf) {
          dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
        }
#endif
        const uint8_t *bc_src = src_base + c.buf_offset;
        uint64_t bc_avail = buf->aligned_len - c.buf_offset;
        cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
        for (uint32_t z = 0u; z < c.d && !bad; z++) {
          uint64_t z_off = (uint64_t)z * bc_bpi;
          for (uint64_t brow = 0ULL; brow < bh && !bad; ) {
            uint64_t off = align_up(staging_cursor, 16ULL);
            uint64_t avail_stg = (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
            uint64_t max_brows = avail_stg / dec_brow_bytes;
            if (max_brows == 0ULL) {
              if (!any_gpu_cmd) {
                staging_cursor = 0ULL;
              } else if (!flush_commit_chunk(w, slot,
                                             bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                             &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                             &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                             &submitted_pending)) {
                bad = true;
                gpu_fatal = true;
                bad_reason = "software BC blit staging chunk flush failed";
                break;
              }
              cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
              off = align_up(staging_cursor, 16ULL);
              avail_stg = (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
              max_brows = avail_stg / dec_brow_bytes;
              if (max_brows == 0ULL) {
                bad = true;
                gpu_fatal = did_intermediate_flush;
                bad_reason = "software BC blit staging buffer exhausted";
                break;
              }
            }
            uint64_t cbr = bh - brow;
            if (cbr > max_brows) cbr = max_brows;
            uint32_t y_off = (uint32_t)(brow * 4ULL);
            uint64_t y_end = (brow + cbr) * 4ULL;
            if (y_end > (uint64_t)c.h) y_end = (uint64_t)c.h;
            uint32_t y_ext = (uint32_t)(y_end - y_off);
            uint64_t slab_bytes = (uint64_t)y_ext * dec_row;
            uint64_t src_off = z_off + brow * bc_bpr;
            if (src_off > bc_avail ||
                !kido_bc_decode_region(tex->sw_bc_mtl_fmt,
                                       bc_src + src_off, (size_t)(bc_avail - src_off),
                                       bc_bpr, 0ULL,
                                       slot->staging_ptr + off, (size_t)slab_bytes,
                                       dec_row, 0ULL,
                                       c.w, y_ext, 1u)) {
              bad = true;
              gpu_fatal = did_intermediate_flush;
              bad_reason = "software BC decode failed during buffer-to-texture blit";
              break;
            }
            VkBufferImageCopy breg = {
                .bufferOffset = off,
                .bufferRowLength = 0u,
                .bufferImageHeight = 0u,
                .imageSubresource = {
                    .aspectMask = aspect,
                    .mipLevel = abs_mip,
                    .baseArrayLayer = abs_slice,
                    .layerCount = 1u,
                },
                .imageOffset = {(int32_t)c.ox, (int32_t)(c.oy + y_off), (int32_t)(c.oz + z)},
                .imageExtent = {c.w, y_ext, 1u},
            };
            vkCmdCopyBufferToImage(cmd_buf, slot->staging_buf, tex->backing->image,
                                   VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &breg);
            staging_cursor = off + slab_bytes;
            slot_note_staging_write(slot, staging_cursor);
            any_gpu_cmd = true;
            brow += cbr;
          }
        }
#if !defined(__aarch64__)
        if (buf->is_dmabuf) {
          dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
        }
#endif
        if (!bad) {
          cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
          emit_full_barrier(w, cmd_buf);
        }
        break;
      }
      VkImageLayout xfer_layout = is_b2t ? VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL
                                         : VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
      cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, xfer_layout);
      VkBufferImageCopy reg = {
          .bufferOffset = c.buf_offset,
          .bufferRowLength = row_len,
          .bufferImageHeight = img_h,
          .imageSubresource = {
              .aspectMask = aspect,
              .mipLevel = abs_mip,
              .baseArrayLayer = abs_slice,
              .layerCount = 1,
          },
          .imageOffset = {(int32_t)c.ox, (int32_t)c.oy, (int32_t)c.oz},
          .imageExtent = {c.w, c.h, c.d},
      };
      if (is_b2t) {
        vkCmdCopyBufferToImage(cmd_buf, buf->buffer, tex->backing->image, xfer_layout, 1, &reg);
      } else {
        vkCmdCopyImageToBuffer(cmd_buf, tex->backing->image, xfer_layout, buf->buffer, 1, &reg);
      }
      cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
      emit_full_barrier(w, cmd_buf);
      any_gpu_cmd = true;
      /* Mask undefined top 8 bits of D24_UNORM_S8_UINT depth readbacks before guest exposure. */
      if (!is_b2t && tex->backing->vk_format == VK_FORMAT_D24_UNORM_S8_UINT &&
          aspect == VK_IMAGE_ASPECT_DEPTH_BIT) {
        if (!flush_commit_chunk(w, slot,
                                bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                &submitted_pending)) {
          bad = true;
          gpu_fatal = true;
          bad_reason = "D24S8 depth blit mask flush failed";
          break;
        }
        uint8_t *dst_base = buf->mapped ? (uint8_t *)buf->mapped
                                        : (w->shm_base ? (w->shm_base + buf->shm_offset) : NULL);
        if (dst_base) {
          uint64_t row_bytes = (uint64_t)c.w * 4ULL;
          uint64_t bpr = c.bytes_per_row ? c.bytes_per_row : row_bytes;
          uint64_t bpi = c.bytes_per_image ? c.bytes_per_image : (bpr * (uint64_t)c.h);
#if defined(__aarch64__)
          if (!buf->mapped && !w->dma_coherent) {
            uint64_t span = (c.d > 1u ? (uint64_t)(c.d - 1u) * bpi : 0ULL) +
                            (c.h > 1u ? (uint64_t)(c.h - 1u) * bpr : 0ULL) + row_bytes;
            arm64_flush_poc_parallel(w, dst_base + c.buf_offset, (size_t)span, true);
          }
#endif
          for (uint32_t z = 0u; z < c.d; z++) {
            uint64_t zoff = c.buf_offset + (uint64_t)z * bpi;
            for (uint32_t y = 0u; y < c.h; y++) {
              uint8_t *rp_row = dst_base + zoff + (uint64_t)y * bpr;
              for (uint64_t xo = 0ULL; xo + 4ULL <= row_bytes; xo += 4ULL) {
                uint32_t px = 0u;
                memcpy(&px, rp_row + xo, 4u);
                px &= 0x00FFFFFFu;
                memcpy(rp_row + xo, &px, 4u);
              }
            }
          }
#if defined(__aarch64__)
          if (!buf->mapped && !w->dma_coherent) {
            uint64_t span = (c.d > 1u ? (uint64_t)(c.d - 1u) * bpi : 0ULL) +
                            (c.h > 1u ? (uint64_t)(c.h - 1u) * bpr : 0ULL) + row_bytes;
            arm64_flush_poc_parallel(w, dst_base + c.buf_offset, (size_t)span, false);
          }
#endif
        }
      }
      break;
    }

    case KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE: {
      struct kmtl_cmd_blit_tex_tex c;
      memcpy(&c, rec, sizeof(c));
      vk_texture_t *src = &w->textures[find_texture_idx(w, c.src_handle, req->client_id)];
      vk_texture_t *dst = &w->textures[find_texture_idx(w, c.dst_handle, req->client_id)];
      uint32_t abs_smip = src->base_level + c.src_level;
      uint32_t abs_dmip = dst->base_level + c.dst_level;
      uint32_t abs_sslice = (src->mtl_texture_type == 7u) ? 0u : (src->base_slice + c.src_slice);
      uint32_t abs_dslice = (dst->mtl_texture_type == 7u) ? 0u : (dst->base_slice + c.dst_slice);
      VkImageLayout src_l = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
      VkImageLayout dst_l = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
      if (src->backing == dst->backing && abs_smip == abs_dmip) {
        src_l = VK_IMAGE_LAYOUT_GENERAL;
        dst_l = VK_IMAGE_LAYOUT_GENERAL;
        cmd_transition_image(w, cmd_buf, src->backing, abs_smip, 1u, VK_IMAGE_LAYOUT_GENERAL);
      } else {
        cmd_transition_image(w, cmd_buf, src->backing, abs_smip, 1u, src_l);
        cmd_transition_image(w, cmd_buf, dst->backing, abs_dmip, 1u, dst_l);
      }
      VkImageCopy reg = {
          .srcSubresource = {src->pixfmt.aspect_mask, abs_smip, abs_sslice, 1},
          .srcOffset = {(int32_t)c.src_x, (int32_t)c.src_y, (int32_t)c.src_z},
          .dstSubresource = {dst->pixfmt.aspect_mask, abs_dmip, abs_dslice, 1},
          .dstOffset = {(int32_t)c.dst_x, (int32_t)c.dst_y, (int32_t)c.dst_z},
          .extent = {c.w, c.h, c.d},
      };
      vkCmdCopyImage(cmd_buf, src->backing->image, src_l, dst->backing->image, dst_l, 1, &reg);
      cmd_transition_image(w, cmd_buf, src->backing, abs_smip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
      if (src->backing != dst->backing || abs_smip != abs_dmip) {
        cmd_transition_image(w, cmd_buf, dst->backing, abs_dmip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
      }
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_BLIT_GENERATE_MIPMAPS: {
      struct kmtl_cmd_blit_gen_mipmaps c;
      memcpy(&c, rec, sizeof(c));
      vk_texture_t *tex = &w->textures[find_texture_idx(w, c.tex_handle, req->client_id)];
      if (tex->mip_levels > 1u) {
        VkFilter filt = tex->can_linear_blit ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
        uint32_t layer_base = (tex->mtl_texture_type == 7u) ? 0u : tex->base_slice;
        uint32_t layer_cnt = (tex->mtl_texture_type == 7u) ? 1u : tex->total_slices;
        for (uint32_t m = 1u; m < tex->mip_levels; m++) {
          uint32_t smip = tex->base_level + m - 1u;
          uint32_t dmip = tex->base_level + m;
          cmd_transition_image(w, cmd_buf, tex->backing, smip, 1u, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
          cmd_transition_image(w, cmd_buf, tex->backing, dmip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
          int32_t sw = (int32_t)(tex->width >> (m - 1u)); if (sw < 1) sw = 1;
          int32_t sh = (int32_t)(tex->height >> (m - 1u)); if (sh < 1) sh = 1;
          int32_t sd = (int32_t)(tex->depth >> (m - 1u)); if (sd < 1) sd = 1;
          int32_t dw = (int32_t)(tex->width >> m); if (dw < 1) dw = 1;
          int32_t dh = (int32_t)(tex->height >> m); if (dh < 1) dh = 1;
          int32_t dd = (int32_t)(tex->depth >> m); if (dd < 1) dd = 1;
          VkImageBlit blit = {
              .srcSubresource = {tex->pixfmt.aspect_mask, smip, layer_base, layer_cnt},
              .srcOffsets = {{0, 0, 0}, {sw, sh, sd}},
              .dstSubresource = {tex->pixfmt.aspect_mask, dmip, layer_base, layer_cnt},
              .dstOffsets = {{0, 0, 0}, {dw, dh, dd}},
          };
          vkCmdBlitImage(cmd_buf, tex->backing->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                         tex->backing->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &blit, filt);
        }
        cmd_transition_image(w, cmd_buf, tex->backing, tex->base_level, tex->mip_levels,
                             VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
        any_gpu_cmd = true;
      }
      break;
    }

    case KMTL_CMD_BEGIN_RENDER_PASS: {
      /* Compute cumulative setBytes + unaligned-buffer staging needed by this render pass so we flush before beginRendering. */
      uint64_t rp_need_stage = 0ULL;
      {
        size_t sscan = pos;
        bool rp_has_unaligned = false;
        while (sscan < stream_len) {
          struct kmtl_cmd_hdr sh;
          memcpy(&sh, stream + sscan, sizeof(sh));
          const uint8_t *srec = stream + sscan;
          sscan += sh.size;
          if (sh.op == KMTL_CMD_END_ENCODER) break;
          if (sh.op == KMTL_CMD_SET_VERTEX_BYTES || sh.op == KMTL_CMD_SET_FRAGMENT_BYTES) {
            struct kmtl_cmd_set_bytes sb;
            memcpy(&sb, srec, sizeof(sb));
            rp_need_stage = align_up(rp_need_stage, g_bytes_align) + sb.length;
          } else if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER || sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER) {
            struct kmtl_cmd_set_buffer sb;
            memcpy(&sb, srec, sizeof(sb));
            if (sb.buf_handle != 0ULL && w->staging_align > 1ULL &&
                (sb.offset % w->staging_align) != 0ULL) {
              rp_has_unaligned = true;
            }
          } else if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER_OFFSET ||
                     sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET) {
            struct kmtl_cmd_set_buffer_offset sb;
            memcpy(&sb, srec, sizeof(sb));
            if (w->staging_align > 1ULL && (sb.offset % w->staging_align) != 0ULL) {
              rp_has_unaligned = true;
            }
          }
        }
        if (rp_has_unaligned) {
          rp_need_stage = align_up(rp_need_stage, g_bytes_align) + 3ULL * KIDO_VK_ALIGN_WIN_MAX;
        }
      }
      uint64_t aligned_cur = align_up(staging_cursor, g_bytes_align);
      bool stage_tight = (staging_cursor >= w->slot_staging_bytes / 2u) ||
                         (rp_need_stage > 0ULL &&
                          (aligned_cur > w->slot_staging_bytes ||
                           rp_need_stage > w->slot_staging_bytes - aligned_cur));
      /* Flush before starting a render pass if staging budget is tight or small-GPU chunk cap reached. */
      bool split_rp = stage_tight ||
                      (w->max_chunk_dispatches > 0 && chunk_dispatches >= w->max_chunk_dispatches);
      if (any_gpu_cmd && split_rp) {
        if (!flush_commit_chunk(w, slot,
                                bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                &submitted_pending)) {
          bad = true;
          gpu_fatal = true;
          bad_reason = "intermediate command buffer chunk flush failed";
          break;
        }
      } else if (!any_gpu_cmd && stage_tight) {
        /* No prior GPU commands reference earlier setBytes staging (e.g. empty compute encoder). */
        slot_scrub_staging(w, slot);
        staging_cursor = 0ULL;
      }
      if (any_gpu_cmd || w->slots_in_flight > 0) emit_full_barrier(w, cmd_buf);

      struct kmtl_cmd_begin_render_pass rp;
      memcpy(&rp, rec, sizeof(rp));
      const uint8_t *ca_ptr = rec + sizeof(rp);

      /* Collect render pass attachment backings so lookahead transitions never conflict with them. */
      vk_image_backing_t *att_bks[KMTL_MAX_COLOR_ATTACHMENTS * 2u + 4u];
      uint32_t att_mips[KMTL_MAX_COLOR_ATTACHMENTS * 2u + 4u];
      uint32_t n_att_bks = 0;

      uint32_t rt_w = rp.rt_width, rt_h = rp.rt_height;
      uint32_t eff_color_count = 0;
      struct kmtl_rp_color_attach cas[KMTL_MAX_COLOR_ATTACHMENTS];
      for (uint32_t i = 0; i < rp.color_count; i++) {
        memcpy(&cas[i], ca_ptr + (size_t)i * sizeof(cas[i]), sizeof(cas[i]));
        if (cas[i].tex_handle != 0) {
          eff_color_count = i + 1u;
          vk_texture_t *t = find_texture(w, cas[i].tex_handle, req->client_id);
          if (t && t->backing) {
            uint32_t mw = t->width >> cas[i].level; if (!mw) mw = 1;
            uint32_t mh = t->height >> cas[i].level; if (!mh) mh = 1;
            if (rt_w == 0) rt_w = mw;
            if (rt_h == 0) rt_h = mh;
            att_bks[n_att_bks] = t->backing;
            att_mips[n_att_bks++] = t->base_level + cas[i].level;
          }
          if (cas[i].resolve_tex_handle != 0) {
            vk_texture_t *rt = find_texture(w, cas[i].resolve_tex_handle, req->client_id);
            if (rt && rt->backing) {
              att_bks[n_att_bks] = rt->backing;
              att_mips[n_att_bks++] = rt->base_level + cas[i].resolve_level;
            }
          }
        }
      }
      if (rp.depth.tex_handle != 0) {
        vk_texture_t *dt = find_texture(w, rp.depth.tex_handle, req->client_id);
        if (dt && dt->backing) {
          uint32_t mw = dt->width >> rp.depth.level; if (!mw) mw = 1;
          uint32_t mh = dt->height >> rp.depth.level; if (!mh) mh = 1;
          if (rt_w == 0) rt_w = mw;
          if (rt_h == 0) rt_h = mh;
          att_bks[n_att_bks] = dt->backing;
          att_mips[n_att_bks++] = dt->base_level + rp.depth.level;
        }
        if (rp.depth.resolve_tex_handle != 0) {
          vk_texture_t *rt = find_texture(w, rp.depth.resolve_tex_handle, req->client_id);
          if (rt && rt->backing) {
            att_bks[n_att_bks] = rt->backing;
            att_mips[n_att_bks++] = rt->base_level + rp.depth.resolve_level;
          }
        }
      }
      if (rp.stencil.tex_handle != 0) {
        vk_texture_t *st = find_texture(w, rp.stencil.tex_handle, req->client_id);
        if (st && st->backing) {
          uint32_t mw = st->width >> rp.stencil.level; if (!mw) mw = 1;
          uint32_t mh = st->height >> rp.stencil.level; if (!mh) mh = 1;
          if (rt_w == 0) rt_w = mw;
          if (rt_h == 0) rt_h = mh;
          att_bks[n_att_bks] = st->backing;
          att_mips[n_att_bks++] = st->base_level + rp.stencil.level;
        }
        if (rp.stencil.resolve_tex_handle != 0) {
          vk_texture_t *rt = find_texture(w, rp.stencil.resolve_tex_handle, req->client_id);
          if (rt && rt->backing) {
            att_bks[n_att_bks] = rt->backing;
            att_mips[n_att_bks++] = rt->base_level + rp.stencil.resolve_level;
          }
        }
      }

      /* Look ahead to matching END_ENCODER: transition sampled/storage textures BEFORE vkCmdBeginRendering,
         detect framebuffer fetch input attachments & occlusion queries, and ensure eff_color_count
         covers any pipeline bound in this pass (up to rp.color_count). */
      uint32_t rp_input_att_mask = 0u;
      bool rp_uses_occ_query = false;
      {
        size_t scan = pos;
        uint32_t storage_mask[2] = {0, 0};
        while (scan < stream_len) {
          struct kmtl_cmd_hdr sh;
          memcpy(&sh, stream + scan, sizeof(sh));
          const uint8_t *srec = stream + scan;
          scan += sh.size;
          if (sh.op == KMTL_CMD_END_ENCODER) break;
          if (sh.op == KMTL_CMD_SET_VISIBILITY_RESULT_MODE) {
            rp_uses_occ_query = true;
          } else if (sh.op == KMTL_CMD_SET_RENDER_PIPELINE) {
            struct kmtl_cmd_set_state c;
            memcpy(&c, srec, sizeof(c));
            vk_render_pipeline_t *rp_scan = find_render_pipeline(w, c.state_handle, req->client_id);
            if (rp_scan) {
              if (rp_scan->color_count > eff_color_count && rp_scan->color_count <= rp.color_count) {
                eff_color_count = rp_scan->color_count;
              }
              storage_mask[0] |= rp_scan->vtx_spv.storage_tex_mask[0];
              if (rp_scan->has_frag) {
                storage_mask[1] |= rp_scan->frag_spv.storage_tex_mask[1];
                rp_input_att_mask |= rp_scan->frag_spv.input_att_mask;
              }
            }
          }
        }
        scan = pos;
        while (scan < stream_len) {
          struct kmtl_cmd_hdr sh;
          memcpy(&sh, stream + scan, sizeof(sh));
          const uint8_t *srec = stream + scan;
          scan += sh.size;
          if (sh.op == KMTL_CMD_END_ENCODER) break;
          if (sh.op == KMTL_CMD_SET_VERTEX_TEXTURE || sh.op == KMTL_CMD_SET_FRAGMENT_TEXTURE) {
            struct kmtl_cmd_set_texture c;
            memcpy(&c, srec, sizeof(c));
            if (c.tex_handle == 0 || c.index >= KMTL_VK_MAX_GFX_TEXTURES) continue;
            vk_texture_t *t = find_texture(w, c.tex_handle, req->client_id);
            if (!t || !t->backing || t->last_touch_gen != touch_gen) continue;
            uint32_t st = (sh.op == KMTL_CMD_SET_FRAGMENT_TEXTURE) ? 1u : 0u;
            bool is_stor = ((storage_mask[st] & (1u << c.index)) != 0);
            VkImageLayout want = is_stor ? VK_IMAGE_LAYOUT_GENERAL : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
            for (uint32_t m = 0; m < t->mip_levels; m++) {
              uint32_t amip = t->base_level + m;
              bool is_att = false;
              for (uint32_t a = 0; a < n_att_bks; a++) {
                if (att_bks[a] == t->backing && att_mips[a] == amip) { is_att = true; break; }
              }
              if (!is_att) {
                cmd_transition_image(w, cmd_buf, t->backing, amip, 1u, want);
              }
            }
          }
        }
      }

      if (rp_uses_occ_query && slot->occ_query_pool) {
        vkCmdResetQueryPool(cmd_buf, slot->occ_query_pool, 0u, KMTL_OCC_QUERY_CAP);
      }

      uint32_t layer_count = (rp.rt_array_length > 1u) ? rp.rt_array_length : 1u;
      bool rp_uses_fbfetch = (rp_input_att_mask != 0u);
      bool rp_use_legacy_rp = rp_uses_fbfetch && !w->has_dynamic_rendering_local_read;
      VkImageLayout color_att_layout =
          rp_uses_fbfetch
              ? (w->has_dynamic_rendering_local_read ? VK_IMAGE_LAYOUT_RENDERING_LOCAL_READ_KHR
                                                     : VK_IMAGE_LAYOUT_GENERAL)
              : VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;

      /* Build VkRenderingAttachmentInfo structs and transition all render pass attachments. */
      VkRenderingAttachmentInfo color_atts[KMTL_MAX_COLOR_ATTACHMENTS];
      VkImageView pass_color_views[KMTL_MAX_COLOR_ATTACHMENTS] = {0};
      VkImageLayout pass_color_layouts[KMTL_MAX_COLOR_ATTACHMENTS] = {0};
      VkFormat legacy_color_fmts[KMTL_MAX_COLOR_ATTACHMENTS];
      VkAttachmentLoadOp legacy_color_loads[KMTL_MAX_COLOR_ATTACHMENTS];
      VkAttachmentStoreOp legacy_color_stores[KMTL_MAX_COLOR_ATTACHMENTS];
      VkClearValue legacy_clears[KMTL_MAX_COLOR_ATTACHMENTS + 1u];
      VkImageView legacy_fb_views[KMTL_MAX_COLOR_ATTACHMENTS + 1u];
      uint32_t legacy_fb_count = 0u;
      uint32_t pass_sample_count = 1u;
      for (uint32_t i = 0; i < KMTL_MAX_COLOR_ATTACHMENTS; i++) {
        legacy_color_fmts[i] = VK_FORMAT_UNDEFINED;
        legacy_color_loads[i] = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        legacy_color_stores[i] = VK_ATTACHMENT_STORE_OP_DONT_CARE;
      }
      for (uint32_t i = 0; i < eff_color_count && !bad; i++) {
        memset(&color_atts[i], 0, sizeof(color_atts[i]));
        color_atts[i].sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO;
        if (cas[i].tex_handle == 0) {
          color_atts[i].imageView = VK_NULL_HANDLE;
          continue;
        }
        vk_texture_t *t = find_texture(w, cas[i].tex_handle, req->client_id);
        pass_sample_count = t->sample_count;
        uint32_t amip = t->base_level + cas[i].level;
        cmd_transition_image(w, cmd_buf, t->backing, amip, 1u, color_att_layout);
        VkImageView view = get_or_create_attachment_view(w, t, cas[i].level, cas[i].slice, cas[i].depth_plane,
                                                         layer_count, VK_IMAGE_ASPECT_COLOR_BIT, slot);
        if (view == VK_NULL_HANDLE) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "failed creating color attachment view";
          break;
        }
        pass_color_views[i] = view;
        pass_color_layouts[i] = color_att_layout;
        VkAttachmentLoadOp lop = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        VkAttachmentStoreOp sop = VK_ATTACHMENT_STORE_OP_STORE;
        bool wants_res = false;
        (void)kido_vk_map_load_op(cas[i].load_action, &lop);
        (void)kido_vk_map_store_op(cas[i].store_action, &sop, &wants_res);

        color_atts[i].imageView = view;
        color_atts[i].imageLayout = color_att_layout;
        color_atts[i].loadOp = lop;
        color_atts[i].storeOp = sop;
        if (t->pixfmt.is_uint) {
          color_atts[i].clearValue.color.uint32[0] = clamp_clear_u32(cas[i].clear_r);
          color_atts[i].clearValue.color.uint32[1] = clamp_clear_u32(cas[i].clear_g);
          color_atts[i].clearValue.color.uint32[2] = clamp_clear_u32(cas[i].clear_b);
          color_atts[i].clearValue.color.uint32[3] = clamp_clear_u32(cas[i].clear_a);
        } else if (t->pixfmt.is_sint) {
          color_atts[i].clearValue.color.int32[0] = clamp_clear_i32(cas[i].clear_r);
          color_atts[i].clearValue.color.int32[1] = clamp_clear_i32(cas[i].clear_g);
          color_atts[i].clearValue.color.int32[2] = clamp_clear_i32(cas[i].clear_b);
          color_atts[i].clearValue.color.int32[3] = clamp_clear_i32(cas[i].clear_a);
        } else {
          color_atts[i].clearValue.color.float32[0] = clamp_clear_f32(cas[i].clear_r);
          color_atts[i].clearValue.color.float32[1] = clamp_clear_f32(cas[i].clear_g);
          color_atts[i].clearValue.color.float32[2] = clamp_clear_f32(cas[i].clear_b);
          color_atts[i].clearValue.color.float32[3] = clamp_clear_f32(cas[i].clear_a);
        }
        legacy_color_fmts[i] = t->pixfmt.vk_format;
        legacy_color_loads[i] = lop;
        legacy_color_stores[i] = sop;
        legacy_clears[legacy_fb_count] = color_atts[i].clearValue;
        legacy_fb_views[legacy_fb_count++] = view;
        if (wants_res && cas[i].resolve_tex_handle != 0 && t->sample_count > 1u) {
          vk_texture_t *rt = find_texture(w, cas[i].resolve_tex_handle, req->client_id);
          uint32_t rmip = rt->base_level + cas[i].resolve_level;
          cmd_transition_image(w, cmd_buf, rt->backing, rmip, 1u, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL);
          VkImageView rview = get_or_create_attachment_view(w, rt, cas[i].resolve_level, cas[i].resolve_slice,
                                                            cas[i].resolve_depth_plane, layer_count,
                                                            VK_IMAGE_ASPECT_COLOR_BIT, slot);
          if (rview == VK_NULL_HANDLE) {
            bad = true;
            gpu_fatal = did_intermediate_flush;
            bad_reason = "failed creating resolve attachment view";
            break;
          }
          color_atts[i].resolveMode = VK_RESOLVE_MODE_AVERAGE_BIT;
          color_atts[i].resolveImageView = rview;
          color_atts[i].resolveImageLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
        }
      }
      if (bad) break;

      VkRenderingAttachmentInfo depth_att = {.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO};
      VkRenderingAttachmentInfo stencil_att = {.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO};
      bool has_depth = (rp.depth.tex_handle != 0);
      bool has_stencil = (rp.stencil.tex_handle != 0);
      VkImageView shared_ds_view = VK_NULL_HANDLE;
      VkImageView shared_ds_res_view = VK_NULL_HANDLE;
      VkFormat legacy_depth_fmt = VK_FORMAT_UNDEFINED;
      VkFormat legacy_stencil_fmt = VK_FORMAT_UNDEFINED;
      VkAttachmentLoadOp legacy_depth_load = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
      VkAttachmentStoreOp legacy_depth_store = VK_ATTACHMENT_STORE_OP_DONT_CARE;
      VkAttachmentLoadOp legacy_stencil_load = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
      VkAttachmentStoreOp legacy_stencil_store = VK_ATTACHMENT_STORE_OP_DONT_CARE;
      VkResolveModeFlagBits chosen_depth_resolve = VK_RESOLVE_MODE_NONE;

      if (has_depth) {
        vk_texture_t *dt = find_texture(w, rp.depth.tex_handle, req->client_id);
        pass_sample_count = dt->sample_count;
        uint32_t amip = dt->base_level + rp.depth.level;
        cmd_transition_image(w, cmd_buf, dt->backing, amip, 1u, VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL);
        VkImageView dview = get_or_create_attachment_view(w, dt, rp.depth.level, rp.depth.slice,
                                                          rp.depth.depth_plane, layer_count,
                                                          dt->pixfmt.aspect_mask, slot);
        if (dview == VK_NULL_HANDLE) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "failed creating depth attachment view";
          break;
        }
        shared_ds_view = dview;
        VkAttachmentLoadOp lop = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        VkAttachmentStoreOp sop = VK_ATTACHMENT_STORE_OP_DONT_CARE;
        bool wants_res = false;
        (void)kido_vk_map_load_op(rp.depth.load_action, &lop);
        (void)kido_vk_map_store_op(rp.depth.store_action, &sop, &wants_res);
        depth_att.imageView = dview;
        depth_att.imageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        depth_att.loadOp = lop;
        depth_att.storeOp = sop;
        depth_att.clearValue.depthStencil.depth = (float)rp.depth.clear_depth;
        depth_att.clearValue.depthStencil.stencil = rp.stencil.clear_stencil;
        legacy_depth_fmt = dt->pixfmt.vk_format;
        legacy_depth_load = lop;
        legacy_depth_store = sop;
        if (wants_res && rp.depth.resolve_tex_handle != 0 && dt->sample_count > 1u) {
          vk_texture_t *rt = find_texture(w, rp.depth.resolve_tex_handle, req->client_id);
          uint32_t rmip = rt->base_level + rp.depth.resolve_level;
          cmd_transition_image(w, cmd_buf, rt->backing, rmip, 1u,
                               VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL);
          VkImageView rview = get_or_create_attachment_view(
              w, rt, rp.depth.resolve_level, rp.depth.resolve_slice, rp.depth.resolve_depth_plane,
              layer_count, rt->pixfmt.aspect_mask, slot);
          if (rview == VK_NULL_HANDLE) {
            bad = true;
            gpu_fatal = did_intermediate_flush;
            bad_reason = "failed creating depth resolve view";
            break;
          }
          shared_ds_res_view = rview;
          chosen_depth_resolve =
              kido_vk_map_depth_resolve_mode(rp.depth.resolve_filter, w->supported_depth_resolve_modes);
          depth_att.resolveMode = chosen_depth_resolve;
          depth_att.resolveImageView = rview;
          depth_att.resolveImageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        }
      }

      if (has_stencil) {
        vk_texture_t *st = find_texture(w, rp.stencil.tex_handle, req->client_id);
        pass_sample_count = st->sample_count;
        bool same_as_depth = has_depth && rp.stencil.tex_handle == rp.depth.tex_handle &&
                             rp.stencil.level == rp.depth.level && rp.stencil.slice == rp.depth.slice &&
                             rp.stencil.depth_plane == rp.depth.depth_plane;
        VkImageView sview = shared_ds_view;
        if (!same_as_depth) {
          uint32_t amip = st->base_level + rp.stencil.level;
          cmd_transition_image(w, cmd_buf, st->backing, amip, 1u,
                               VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL);
          sview = get_or_create_attachment_view(w, st, rp.stencil.level, rp.stencil.slice,
                                                rp.stencil.depth_plane, layer_count,
                                                st->pixfmt.aspect_mask, slot);
          if (sview == VK_NULL_HANDLE) {
            bad = true;
            gpu_fatal = did_intermediate_flush;
            bad_reason = "failed creating stencil attachment view";
            break;
          }
          shared_ds_view = sview;
        }
        VkAttachmentLoadOp lop = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        VkAttachmentStoreOp sop = VK_ATTACHMENT_STORE_OP_DONT_CARE;
        bool wants_res = false;
        (void)kido_vk_map_load_op(rp.stencil.load_action, &lop);
        (void)kido_vk_map_store_op(rp.stencil.store_action, &sop, &wants_res);
        stencil_att.imageView = sview;
        stencil_att.imageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        stencil_att.loadOp = lop;
        stencil_att.storeOp = sop;
        stencil_att.clearValue.depthStencil.depth = (float)rp.depth.clear_depth;
        stencil_att.clearValue.depthStencil.stencil = rp.stencil.clear_stencil;
        legacy_stencil_fmt = st->pixfmt.vk_format;
        legacy_stencil_load = lop;
        legacy_stencil_store = sop;
        if (wants_res && rp.stencil.resolve_tex_handle != 0 && st->sample_count > 1u) {
          bool same_res = (shared_ds_res_view != VK_NULL_HANDLE) &&
                          rp.stencil.resolve_tex_handle == rp.depth.resolve_tex_handle &&
                          rp.stencil.resolve_level == rp.depth.resolve_level &&
                          rp.stencil.resolve_slice == rp.depth.resolve_slice &&
                          rp.stencil.resolve_depth_plane == rp.depth.resolve_depth_plane;
          VkImageView rview = shared_ds_res_view;
          if (!same_res) {
            vk_texture_t *rt = find_texture(w, rp.stencil.resolve_tex_handle, req->client_id);
            uint32_t rmip = rt->base_level + rp.stencil.resolve_level;
            cmd_transition_image(w, cmd_buf, rt->backing, rmip, 1u,
                                 VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL);
            rview = get_or_create_attachment_view(w, rt, rp.stencil.resolve_level, rp.stencil.resolve_slice,
                                                  rp.stencil.resolve_depth_plane, layer_count,
                                                  rt->pixfmt.aspect_mask, slot);
            if (rview == VK_NULL_HANDLE) {
              bad = true;
              gpu_fatal = did_intermediate_flush;
              bad_reason = "failed creating stencil resolve view";
              break;
            }
          }
          stencil_att.resolveMode = kido_vk_map_stencil_resolve_mode(
              rp.stencil.resolve_filter, chosen_depth_resolve,
              w->supported_stencil_resolve_modes, w->independent_ds_resolve);
          stencil_att.resolveImageView = rview;
          stencil_att.resolveImageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        }
      }

      if (rp_use_legacy_rp) {
        if (has_depth || has_stencil) {
          legacy_clears[legacy_fb_count].depthStencil.depth = (float)rp.depth.clear_depth;
          legacy_clears[legacy_fb_count].depthStencil.stencil = rp.stencil.clear_stencil;
          legacy_fb_views[legacy_fb_count++] = shared_ds_view;
        }
        if (!begin_fbfetch_legacy_render_pass(
                w, slot, cmd_buf, eff_color_count, legacy_color_fmts, legacy_color_loads,
                legacy_color_stores, legacy_depth_fmt, legacy_depth_load, legacy_depth_store,
                legacy_stencil_fmt, legacy_stencil_load, legacy_stencil_store, pass_sample_count,
                legacy_fb_count, legacy_fb_views, legacy_clears, rt_w, rt_h, layer_count,
                &bad_reason)) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          break;
        }
      } else {
        VkRenderingInfo ri = {
            .sType = VK_STRUCTURE_TYPE_RENDERING_INFO,
            .renderArea = {{0, 0}, {rt_w, rt_h}},
            .layerCount = layer_count,
            .colorAttachmentCount = eff_color_count,
            .pColorAttachments = eff_color_count ? color_atts : NULL,
            .pDepthAttachment = has_depth ? &depth_att : NULL,
            .pStencilAttachment = has_stencil ? &stencil_att : NULL,
        };
        w->pfn_cmd_begin_rendering(cmd_buf, &ri);
      }
      render_enc_reset(&rs, rt_w, rt_h, eff_color_count, has_depth, has_stencil);
      rs.layer_count = layer_count;
      rs.using_legacy_rp = rp_use_legacy_rp;
      for (uint32_t i = 0u; i < eff_color_count; i++) {
        rs.color_att_views[i] = pass_color_views[i];
        rs.color_att_layouts[i] = pass_color_layouts[i];
      }
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_SET_RENDER_PIPELINE: {
      struct kmtl_cmd_set_state c;
      memcpy(&c, rec, sizeof(c));
      rs.cur_rpso_idx = find_render_pipeline_idx(w, c.state_handle, req->client_id);
      break;
    }

    case KMTL_CMD_SET_VIEWPORT: {
      struct kmtl_cmd_set_viewport c;
      memcpy(&c, rec, sizeof(c));
      rs.num_viewports = 1u;
      rs.viewports[0] = c.vp;
      break;
    }

    case KMTL_CMD_SET_VIEWPORTS: {
      struct kmtl_cmd_set_viewports c;
      memcpy(&c, rec, sizeof(c));
      rs.num_viewports = c.count;
      memcpy(rs.viewports, rec + sizeof(c), (size_t)c.count * sizeof(struct kmtl_viewport_data));
      break;
    }

    case KMTL_CMD_SET_SCISSOR_RECT: {
      struct kmtl_cmd_set_scissor c;
      memcpy(&c, rec, sizeof(c));
      rs.num_scissors = 1u;
      rs.scissors[0] = c.rect;
      break;
    }

    case KMTL_CMD_SET_SCISSOR_RECTS: {
      struct kmtl_cmd_set_scissors c;
      memcpy(&c, rec, sizeof(c));
      rs.num_scissors = c.count;
      memcpy(rs.scissors, rec + sizeof(c), (size_t)c.count * sizeof(struct kmtl_scissor_data));
      break;
    }

    case KMTL_CMD_SET_CULL_MODE: {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      rs.cull_mode = c.value;
      break;
    }

    case KMTL_CMD_SET_FRONT_FACING_WINDING: {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      rs.front_winding = c.value;
      break;
    }

    case KMTL_CMD_SET_TRIANGLE_FILL_MODE: {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      rs.fill_mode = c.value;
      break;
    }

    case KMTL_CMD_SET_DEPTH_STENCIL_STATE: {
      struct kmtl_cmd_set_state c;
      memcpy(&c, rec, sizeof(c));
      if (c.state_handle == 0) {
        render_enc_set_default_ds(&rs.ds);
      } else {
        vk_depth_stencil_t *d = find_depth_stencil(w, c.state_handle, req->client_id);
        if (d) rs.ds = *d;
      }
      break;
    }

    case KMTL_CMD_SET_DEPTH_BIAS: {
      struct kmtl_cmd_set_depth_bias c;
      memcpy(&c, rec, sizeof(c));
      rs.depth_bias = c.depth_bias;
      rs.depth_bias_slope = c.slope_scale;
      rs.depth_bias_clamp = c.clamp;
      break;
    }

    case KMTL_CMD_SET_DEPTH_CLIP_MODE: {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      rs.depth_clip_mode = c.value;
      break;
    }

    case KMTL_CMD_SET_STENCIL_REF: {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      rs.stencil_ref_front = c.value;
      rs.stencil_ref_back = (hdr.flags & 1u) ? c.aux : c.value;
      break;
    }

    case KMTL_CMD_SET_BLEND_COLOR: {
      struct kmtl_cmd_set_blend_color c;
      memcpy(&c, rec, sizeof(c));
      rs.blend_color[0] = c.r;
      rs.blend_color[1] = c.g;
      rs.blend_color[2] = c.b;
      rs.blend_color[3] = c.a;
      break;
    }

    case KMTL_CMD_SET_VISIBILITY_RESULT_MODE: {
      struct kmtl_cmd_set_visibility_mode c;
      memcpy(&c, rec, sizeof(c));
      if (rs.occ_active && slot->occ_query_pool) {
        vkCmdEndQuery(cmd_buf, slot->occ_query_pool, rs.occ_cur_query);
        rs.occ_active = false;
      }
      if (c.mode != KMTL_VISIBILITY_MODE_DISABLED && slot->occ_query_pool &&
          rs.occ_next_query < KMTL_OCC_QUERY_CAP && rs.occ_rec_count < KMTL_OCC_QUERY_CAP) {
        ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
        if (bidx >= 0) {
          uint32_t qidx = rs.occ_next_query++;
          VkQueryControlFlags qflags =
              (c.mode == KMTL_VISIBILITY_MODE_COUNTING && w->has_occlusion_query_precise)
                  ? VK_QUERY_CONTROL_PRECISE_BIT
                  : 0u;
          vkCmdBeginQuery(cmd_buf, slot->occ_query_pool, qidx, qflags);
          rs.occ_active = true;
          rs.occ_cur_query = qidx;
          rs.occ_rec_qidx[rs.occ_rec_count] = qidx;
          rs.occ_rec_buf[rs.occ_rec_count] = bidx;
          rs.occ_rec_off[rs.occ_rec_count] = c.offset;
          rs.occ_rec_count++;
          any_gpu_cmd = true;
        }
      }
      break;
    }

    case KMTL_CMD_SET_VERTEX_BUFFER:
    case KMTL_CMD_SET_FRAGMENT_BUFFER: {
      uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BUFFER) ? 1u : 0u;
      struct kmtl_cmd_set_buffer c;
      memcpy(&c, rec, sizeof(c));
      rs.is_bytes[st][c.index] = false;
      rs.bytes_src[st][c.index] = NULL;
      rs.bytes_len[st][c.index] = 0;
      if (c.buf_handle == 0) {
        rs.buf_idx[st][c.index] = -1;
        rs.buf_off[st][c.index] = 0;
      } else {
        rs.buf_idx[st][c.index] = find_buffer_idx(w, c.buf_handle, req->client_id);
        rs.buf_off[st][c.index] = c.offset;
      }
      break;
    }

    case KMTL_CMD_SET_VERTEX_BUFFER_OFFSET:
    case KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET: {
      uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET) ? 1u : 0u;
      struct kmtl_cmd_set_buffer_offset c;
      memcpy(&c, rec, sizeof(c));
      rs.buf_off[st][c.index] = c.offset;
      break;
    }

    case KMTL_CMD_SET_VERTEX_BYTES:
    case KMTL_CMD_SET_FRAGMENT_BYTES: {
      uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BYTES) ? 1u : 0u;
      struct kmtl_cmd_set_bytes c;
      memcpy(&c, rec, sizeof(c));
      if (!slot_ensure_staging(w, slot)) {
        bad = true;
        bad_status = KMTL_ERR_NOMEM;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "failed to allocate slot staging buffer";
        break;
      }
      uint64_t off = align_up(staging_cursor, g_bytes_align);
      if (off + c.length > w->slot_staging_bytes) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "staging buffer exhausted inside render pass";
        break;
      }
      memcpy(slot->staging_ptr + off, rec + sizeof(c), c.length);
      staging_cursor = off + c.length;
      slot_note_staging_write(slot, staging_cursor);
      rs.buf_idx[st][c.index] = -1;
      rs.is_bytes[st][c.index] = true;
      rs.bytes_src[st][c.index] = rec + sizeof(c);
      rs.bytes_off[st][c.index] = off;
      rs.bytes_len[st][c.index] = c.length;
      break;
    }

    case KMTL_CMD_SET_VERTEX_TEXTURE:
    case KMTL_CMD_SET_FRAGMENT_TEXTURE: {
      uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_TEXTURE) ? 1u : 0u;
      struct kmtl_cmd_set_texture c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_VK_MAX_GFX_TEXTURES) {
        rs.tex_idx[st][c.index] = c.tex_handle ? find_texture_idx(w, c.tex_handle, req->client_id) : -1;
      }
      break;
    }

    case KMTL_CMD_SET_VERTEX_SAMPLER:
    case KMTL_CMD_SET_FRAGMENT_SAMPLER: {
      uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_SAMPLER) ? 1u : 0u;
      struct kmtl_cmd_set_sampler c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) {
        rs.samp_idx[st][c.index] = c.sampler_handle ? find_sampler_idx(w, c.sampler_handle, req->client_id) : -1;
      }
      break;
    }

    case KMTL_CMD_DRAW_PRIMITIVES: {
      struct kmtl_cmd_draw_primitives c;
      memcpy(&c, rec, sizeof(c));
      const char *derr = NULL;
      if (!prepare_draw_call(w, slot, &rs, &staging_cursor, c.primitive_type, &derr)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = derr ? derr : "drawPrimitives failed";
        break;
      }
      if (c.vertex_count > 0) {
        vkCmdDraw(cmd_buf, (uint32_t)c.vertex_count, (uint32_t)c.instance_count,
                  (uint32_t)c.vertex_start, (uint32_t)c.base_instance);
      }
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_DRAW_INDEXED_PRIMITIVES: {
      struct kmtl_cmd_draw_indexed c;
      memcpy(&c, rec, sizeof(c));
      const char *derr = NULL;
      if (!prepare_draw_call(w, slot, &rs, &staging_cursor, c.primitive_type, &derr)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = derr ? derr : "drawIndexedPrimitives failed";
        break;
      }
      ptrdiff_t ibidx = find_buffer_idx(w, c.index_buf_handle, req->client_id);
      VkIndexType itype = (c.index_type == 0u) ? VK_INDEX_TYPE_UINT16 : VK_INDEX_TYPE_UINT32;
      vkCmdBindIndexBuffer(cmd_buf, w->buffers[ibidx].buffer, c.index_buf_offset, itype);
      if (c.index_count > 0) {
        vkCmdDrawIndexed(cmd_buf, (uint32_t)c.index_count, (uint32_t)c.instance_count, 0u,
                         (int32_t)c.base_vertex, (uint32_t)c.base_instance);
      }
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_DRAW_PRIMITIVES_INDIRECT: {
      struct kmtl_cmd_draw_indirect c;
      memcpy(&c, rec, sizeof(c));
      const char *derr = NULL;
      if (!prepare_draw_call(w, slot, &rs, &staging_cursor, c.primitive_type, &derr)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = derr ? derr : "drawPrimitives indirect failed";
        break;
      }
      ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
      vkCmdDrawIndirect(cmd_buf, w->buffers[ibidx].buffer, c.buf_offset, 1u, 16u);
      chunk_dispatches++;
      if (KMTL_INDIRECT_WG_ESTIMATE <= UINT64_MAX - chunk_workgroups) chunk_workgroups += KMTL_INDIRECT_WG_ESTIMATE;
      else chunk_workgroups = UINT64_MAX;
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT: {
      struct kmtl_cmd_draw_indexed_indirect c;
      memcpy(&c, rec, sizeof(c));
      const char *derr = NULL;
      if (!prepare_draw_call(w, slot, &rs, &staging_cursor, c.primitive_type, &derr)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = derr ? derr : "drawIndexedPrimitives indirect failed";
        break;
      }
      ptrdiff_t idx_b = find_buffer_idx(w, c.index_buf_handle, req->client_id);
      ptrdiff_t ind_b = find_buffer_idx(w, c.indirect_buf_handle, req->client_id);
      VkIndexType itype = (c.index_type == 0u) ? VK_INDEX_TYPE_UINT16 : VK_INDEX_TYPE_UINT32;
      vkCmdBindIndexBuffer(cmd_buf, w->buffers[idx_b].buffer, c.index_buf_offset, itype);
      vkCmdDrawIndexedIndirect(cmd_buf, w->buffers[ind_b].buffer, c.indirect_buf_offset, 1u, 20u);
      chunk_dispatches++;
      if (KMTL_INDIRECT_WG_ESTIMATE <= UINT64_MAX - chunk_workgroups) chunk_workgroups += KMTL_INDIRECT_WG_ESTIMATE;
      else chunk_workgroups = UINT64_MAX;
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_PRESENT_DRAWABLE: {
      struct kmtl_cmd_present_drawable pc;
      memcpy(&pc, rec, sizeof(pc));
      kmtl_surface_t *surf = kmtl_surface_find(&w->surfaces, pc.surface_handle, req->client_id);
      if (!surf) {
        bad = true;
        bad_status = KMTL_ERR_INVAL;
        bad_reason = "presentDrawable surface disappeared";
        break;
      }
      if ((pc.flags & KMTL_PRESENT_FLAG_DISCARD) != 0u) {
        (void)kmtl_surface_discard(surf, pc.drawable_id);
        break;
      }
      if (rs.active) {
        w->pfn_cmd_end_rendering(cmd_buf);
        rs.active = false;
      }
      uint32_t sidx = 0u;
      uint32_t sgen = 0u;
      uint64_t tex_h = 0u;
      if (!kmtl_surface_begin_present(surf, pc.drawable_id, &sidx, &tex_h, &sgen)) {
        bad = true;
        bad_status = KMTL_ERR_INVAL;
        bad_reason = "failed transitioning drawable to presenting";
        break;
      }
      vk_texture_t *tx = find_texture(w, tex_h, req->client_id);
      slot->has_present = true;
      slot->present_surface_handle = pc.surface_handle;
      slot->present_slot_idx = sidx;
      slot->present_slot_gen = sgen;
      slot->present_data_len = 0u;
      if (tx && tx->backing && !tx->pixfmt.is_compressed && !tx->pixfmt.is_ycbcr_2p &&
          tx->width > 0u && tx->height > 0u && tx->pixfmt.block_bytes > 0u) {
        uint64_t stage_bpp = tx->pixfmt.is_xr10 ? 8ULL : (uint64_t)tx->pixfmt.block_bytes;
        uint32_t wire_pf = tx->pixfmt.is_xr10 ? MTL_FMT_RGBA16_FLOAT : tx->mtl_pixel_format;
        uint64_t row_bytes = (uint64_t)tx->width * stage_bpp;
        uint64_t total_bytes = row_bytes * (uint64_t)tx->height;
        uint64_t cap_limit = w->display.map_base ? (uint64_t)w->display.max_slot_bytes : 0ULL;
        if (total_bytes > 0ULL && total_bytes <= cap_limit && total_bytes <= (uint64_t)UINT32_MAX) {
          uint64_t need_alloc = align_up(total_bytes, 4096u);
          if (need_alloc > 0ULL && slot->present_cap < need_alloc) {
            if (slot->present_ptr && slot->present_mem) {
              vkUnmapMemory(w->device, slot->present_mem);
              slot->present_ptr = NULL;
            }
            if (slot->present_buf) vkDestroyBuffer(w->device, slot->present_buf, NULL);
            if (slot->present_mem) vkFreeMemory(w->device, slot->present_mem, NULL);
            slot->present_buf = VK_NULL_HANDLE;
            slot->present_mem = VK_NULL_HANDLE;
            slot->present_cap = 0ULL;
            void *mapped = NULL;
            if (alloc_host_visible_vk_buffer(w, need_alloc, &slot->present_buf, &slot->present_mem, &mapped)) {
              slot->present_ptr = (uint8_t *)mapped;
              slot->present_cap = need_alloc;
            }
          }
          if (slot->present_buf && slot->present_ptr && slot->present_cap >= total_bytes) {
            cmd_transition_image(w, cmd_buf, tx->backing, 0u, 1u, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
            VkBufferImageCopy reg = {
                .bufferOffset = 0,
                .bufferRowLength = 0,
                .bufferImageHeight = 0,
                .imageSubresource = {
                    .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
                    .mipLevel = 0u,
                    .baseArrayLayer = 0u,
                    .layerCount = 1u,
                },
                .imageOffset = {0, 0, 0},
                .imageExtent = {tx->width, tx->height, 1u},
            };
            vkCmdCopyImageToBuffer(cmd_buf, tx->backing->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                                   slot->present_buf, 1u, &reg);
            cmd_transition_image(w, cmd_buf, tx->backing, 0u, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
            slot->present_width = tx->width;
            slot->present_height = tx->height;
            slot->present_mtl_pf = wire_pf;
            slot->present_bpr = (uint32_t)row_bytes;
            slot->present_data_len = (uint32_t)total_bytes;
            any_gpu_cmd = true;
          }
        }
      }
      break;
    }

    default:
      break;
    }
  }

  if (!bad && rs.active) {
    w->pfn_cmd_end_rendering(cmd_buf);
    rs.active = false;
  }
  if (use_ts && any_gpu_cmd && !bad) {
    vkCmdWriteTimestamp(cmd_buf, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, slot->query_pool, 1);
  }
  if (!bad && vkEndCommandBuffer(cmd_buf) != VK_SUCCESS) {
    bad = true;
    gpu_fatal = did_intermediate_flush;
    bad_reason = "vkEndCommandBuffer failed";
  }
  if (bad) {
    if (submitted_pending) {
      /* Never reset a pending VkCommandBuffer or destroy objects while GPU execution may be active. */
      if (early_replied) {
        fail_early_replied_queue(w, q, seq, KMTL_ERR_GPU, false);
      } else {
        send_err(w->sock_fd, KMTL_ERR_GPU, bad_reason, out_cap);
      }
      return false;
    }
    slot_restore_tex_layouts(w, slot);
    if (slot->has_present) {
      if (w->surfaces_init) {
        kmtl_surface_t *psurf = kmtl_surface_find(&w->surfaces, slot->present_surface_handle, req->client_id);
        if (psurf) {
          (void)kmtl_surface_finish_present(psurf, slot->present_slot_idx, slot->present_slot_gen);
        }
      }
      slot->has_present = false;
      slot->present_data_len = 0u;
    }
    vkResetCommandBuffer(cmd_buf, 0);
    if ((slot->n_deferred_pipes > 0 || slot->n_deferred_views > 0) && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        if (early_replied) {
          fail_early_replied_queue(w, q, seq, KMTL_ERR_GPU, false);
        } else {
          send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        }
        return false;
      }
    }
    slot_destroy_deferred(w, slot);
    slot_reset_desc_pools(w, slot);
    cmd_slot_release_idle(w, slot);
    if (early_replied) {
      int32_t err_code = gpu_fatal ? KMTL_ERR_GPU : bad_status;
      fail_early_replied_queue(w, q, seq, err_code, true);
      return !gpu_fatal && q->last_error != KMTL_ERR_GPU;
    }
    if (gpu_fatal) {
      send_err(w->sock_fd, KMTL_ERR_GPU, bad_reason, out_cap);
      return false;
    }
    return send_err(w->sock_fd, bad_status, bad_reason, out_cap);
  }

  uint64_t submit_ns = did_intermediate_flush ? first_submit_ns : monotonic_ns();
  if (any_gpu_cmd) {
    vkResetFences(w->device, 1, &slot->fence);
    VkSubmitInfo si = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1,
        .pCommandBuffers = &cmd_buf,
    };
    VkResult vr = vkQueueSubmit(w->queue, 1, &si, slot->fence);
    if (vr != VK_SUCCESS) {
      slot_restore_tex_layouts(w, slot);
      bool safe_destroy = ((slot->n_deferred_pipes == 0 && slot->n_deferred_views == 0) ||
                           w->slots_in_flight == 0 || drain_all_inflight(w));
      if (safe_destroy) {
        slot_destroy_deferred(w, slot);
        slot_reset_desc_pools(w, slot);
        cmd_slot_release_idle(w, slot);
      }
      if (early_replied) {
        fail_early_replied_queue(w, q, seq, KMTL_ERR_GPU, false);
      } else {
        send_err(w->sock_fd, KMTL_ERR_GPU, "vkQueueSubmit failed", out_cap);
      }
      return false;
    }
  }

  if (!early_replied) {
    seq = ++q->submitted_seq;
  }
  w->last_submit_ns = submit_ns;
  if (!any_gpu_cmd && !did_intermediate_flush && w->slots_in_flight == 0) {
    slot_destroy_deferred(w, slot);
    slot_reset_desc_pools(w, slot);
    cmd_slot_release_idle(w, slot);
    q->completed_seq = seq;
    q->last_start_ns = submit_ns;
    q->last_end_ns = submit_ns;
    q->timings[seq & 63u] = (vk_seq_timing_t){seq, submit_ns, submit_ns};
    publish_queue_completed(w, q);
  } else {
    publish_queue_scheduled(w, q, seq);
    /* Pin all referenced resources until slot retires. */
    slot->in_flight = true;
    slot->has_gpu_cmd = any_gpu_cmd;
    slot->had_timestamps = use_ts && any_gpu_cmd && !did_intermediate_flush;
    slot->queue_handle = q->handle;
    slot->client_id = req->client_id;
    slot->queue_seq = seq;
    slot->submit_ns = submit_ns;
    for (size_t i = 0; i < slot->n_touched; i++) {
      size_t bidx = slot->touched_idx[i];
      w->buffers[bidx].inflight_refs++;
      if (slot->touched_written[i]) w->buffers[bidx].inflight_write_refs++;
    }
    for (size_t i = 0; i < slot->n_used_psos; i++) {
      w->pipelines[slot->used_pso_idx[i]].inflight_refs++;
    }
    for (size_t i = 0; i < slot->n_used_texs; i++) {
      w->textures[slot->used_tex_idx[i]].inflight_refs++;
    }
    for (size_t i = 0; i < slot->n_used_samps; i++) {
      w->samplers[slot->used_samp_idx[i]].inflight_refs++;
    }
    for (size_t i = 0; i < slot->n_used_rpsos; i++) {
      w->render_pipelines[slot->used_rpso_idx[i]].inflight_refs++;
    }
    for (size_t i = 0; i < slot->n_used_as; i++) {
      w->accel_structs[slot->used_as_idx[i]].inflight_refs++;
    }
    inflight_push(w, slot);
  }

  if (req->arg0 & KMTL_COMMIT_WAIT_COMPLETED) {
    if (!retire_up_to_queue_seq(w, q, seq) || !flush_gpu_dirty_buffers(w, req->client_id)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "vkWaitForFences failed or timed out", out_cap);
      return false;
    }
    vk_seq_timing_t t = q->timings[seq & 63u];
    struct kmtl_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    resp.status = KMTL_OK;
    resp.arg0 = (t.seq == seq) ? t.gpu_start_ns : q->last_start_ns;
    resp.arg1 = (t.seq == seq) ? t.gpu_end_ns : q->last_end_ns;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  /* Pipelined async commit: return sequence immediately while GPU executes in parallel! */
  if (early_replied) {
    return true;
  }
  struct kmtl_resp_hdr resp;
  memset(&resp, 0, sizeof(resp));
  resp.status = KMTL_OK;
  resp.arg0 = seq;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

static bool submit_oneshot_sync_cmd(worker_t *w, VkCommandBuffer cb, VkFence fence) {
  if (w->aux_gpu_fault) return false;
  if (vkEndCommandBuffer(cb) != VK_SUCCESS) return false;
  vkResetFences(w->device, 1, &fence);
  VkSubmitInfo si = {
      .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
      .commandBufferCount = 1,
      .pCommandBuffers = &cb,
  };
  if (vkQueueSubmit(w->queue, 1, &si, fence) != VK_SUCCESS) {
    w->aux_gpu_fault = true;
    return false;
  }
  if (vkWaitForFences(w->device, 1, &fence, VK_TRUE, worker_fence_timeout_ns(w)) != VK_SUCCESS) {
    w->aux_gpu_fault = true;
    return false;
  }
  return true;
}

static uint32_t max_mip_levels_for_extent(uint32_t w, uint32_t h, uint32_t d) {
  uint32_t m = w;
  if (h > m) m = h;
  if (d > m) m = d;
  uint32_t levels = 1u;
  while (m > 1u) {
    m >>= 1u;
    levels++;
  }
  return levels;
}

static bool zero_clear_image_backing(worker_t *w,
                                     vk_image_backing_t *bk,
                                     const kido_vk_pixfmt_t *pf,
                                     VkImageType img_type,
                                     VkImageUsageFlags vk_usage) {
  if (!w || !bk || !pf || w->aux_gpu_fault || !w->pfn_cmd_pipeline_barrier2) return false;
  VkCommandBuffer cb = w->aux_cmd_buf;
  VkFence fence = w->aux_fence;

  if (!pf->is_compressed && bk->sample_count == 1u && (vk_usage & VK_IMAGE_USAGE_TRANSFER_DST_BIT) &&
      (!((pf->is_depth || pf->is_stencil) && img_type == VK_IMAGE_TYPE_3D))) {
    vkResetCommandBuffer(cb, 0);
    VkCommandBufferBeginInfo cbbi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    if (vkBeginCommandBuffer(cb, &cbbi) != VK_SUCCESS) return false;
    cmd_transition_image(w, cb, bk, 0u, bk->mip_levels, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
    VkImageSubresourceRange rng = {
        .aspectMask = bk->aspect_mask,
        .baseMipLevel = 0u,
        .levelCount = bk->mip_levels,
        .baseArrayLayer = 0u,
        .layerCount = bk->array_layers,
    };
    if (pf->is_depth || pf->is_stencil) {
      VkClearDepthStencilValue zds = {.depth = 0.0f, .stencil = 0u};
      vkCmdClearDepthStencilImage(cb, bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &zds, 1u, &rng);
    } else {
      VkClearColorValue zc;
      memset(&zc, 0, sizeof(zc));
      vkCmdClearColorImage(cb, bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &zc, 1u, &rng);
    }
    return submit_oneshot_sync_cmd(w, cb, fence);
  }

  if (pf->is_compressed && bk->sample_count == 1u && (vk_usage & VK_IMAGE_USAGE_TRANSFER_DST_BIT)) {
    if (pf->block_w == 0u || pf->block_h == 0u || pf->block_bytes == 0u) return false;
    uint64_t top_bw = ((uint64_t)bk->width + pf->block_w - 1ULL) / pf->block_w;
    if (top_bw > UINT64_MAX / pf->block_bytes) return false;
    uint64_t top_bpr = top_bw * pf->block_bytes;

    VkBuffer xfer_buf = w->xfer_staging_buf;
    VkDeviceMemory xfer_mem = VK_NULL_HANDLE;
    uint8_t *xfer_ptr = w->xfer_staging_ptr;
    uint64_t slab_bytes = w->slot_staging_bytes;
    bool owned_tmp = false;
    if (top_bpr > slab_bytes) {
      uint64_t alloc_sz = align_up(top_bpr, 4096u);
      void *mapped = NULL;
      if (alloc_sz == 0u || !alloc_host_visible_vk_buffer(w, alloc_sz, &xfer_buf, &xfer_mem, &mapped)) {
        return false;
      }
      xfer_ptr = (uint8_t *)mapped;
      slab_bytes = alloc_sz;
      owned_tmp = true;
    } else {
      memset(xfer_ptr, 0, (size_t)slab_bytes);
    }

    bool ok = true;
    vkResetCommandBuffer(cb, 0);
    VkCommandBufferBeginInfo cbbi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    if (vkBeginCommandBuffer(cb, &cbbi) != VK_SUCCESS) ok = false;
    if (ok) {
      cmd_transition_image(w, cb, bk, 0u, bk->mip_levels, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
      for (uint32_t m = 0; m < bk->mip_levels && ok; m++) {
        uint32_t mw = bk->width >> m; if (!mw) mw = 1u;
        uint32_t mh = bk->height >> m; if (!mh) mh = 1u;
        uint32_t md = (img_type == VK_IMAGE_TYPE_3D) ? (bk->depth >> m) : 1u; if (!md) md = 1u;
        uint64_t bw = ((uint64_t)mw + pf->block_w - 1ULL) / pf->block_w;
        uint64_t bh = ((uint64_t)mh + pf->block_h - 1ULL) / pf->block_h;
        uint64_t bpr = bw * pf->block_bytes;
        uint64_t max_brows = slab_bytes / bpr;
        if (max_brows == 0u) max_brows = 1u;
        for (uint32_t lay = 0; lay < bk->array_layers && ok; lay++) {
          for (uint32_t z = 0; z < md && ok; z++) {
            for (uint64_t brow = 0; brow < bh; ) {
              uint64_t cbr = bh - brow;
              if (cbr > max_brows) cbr = max_brows;
              uint32_t y_off = (uint32_t)(brow * pf->block_h);
              uint64_t y_end = (brow + cbr) * pf->block_h;
              if (y_end > mh) y_end = mh;
              VkBufferImageCopy reg = {
                  .bufferOffset = 0,
                  .bufferRowLength = 0,
                  .bufferImageHeight = 0,
                  .imageSubresource = {
                      .aspectMask = bk->aspect_mask,
                      .mipLevel = m,
                      .baseArrayLayer = lay,
                      .layerCount = 1u,
                  },
                  .imageOffset = {0, (int32_t)y_off, (int32_t)z},
                  .imageExtent = {mw, (uint32_t)(y_end - y_off), 1u},
              };
              vkCmdCopyBufferToImage(cb, xfer_buf, bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
              brow += cbr;
            }
          }
        }
      }
      ok = submit_oneshot_sync_cmd(w, cb, fence);
    }
    if (owned_tmp && (!w->aux_gpu_fault || vkDeviceWaitIdle(w->device) == VK_SUCCESS)) {
      vkUnmapMemory(w->device, xfer_mem);
      vkDestroyBuffer(w->device, xfer_buf, NULL);
      vkFreeMemory(w->device, xfer_mem, NULL);
    }
    return ok;
  }

  /* Fallback for MSAA or non-transfer-dst renderable attachments via dynamic rendering CLEAR. */
  bool is_ds = pf->is_depth || pf->is_stencil;
  bool can_att = w->has_dynamic_rendering && w->pfn_cmd_begin_rendering && w->pfn_cmd_end_rendering &&
                 img_type != VK_IMAGE_TYPE_3D &&
                 (is_ds ? ((vk_usage & VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT) != 0)
                        : ((vk_usage & VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT) != 0));
  if (!can_att) return false;

  VkImageLayout att_layout = is_ds ? VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL
                                   : VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
  for (uint32_t m = 0; m < bk->mip_levels; m++) {
    uint32_t mw = bk->width >> m; if (!mw) mw = 1u;
    uint32_t mh = bk->height >> m; if (!mh) mh = 1u;
    for (uint32_t lay = 0; lay < bk->array_layers; lay++) {
      VkImageViewCreateInfo ivci = {
          .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
          .image = bk->image,
          .viewType = (img_type == VK_IMAGE_TYPE_1D) ? VK_IMAGE_VIEW_TYPE_1D : VK_IMAGE_VIEW_TYPE_2D,
          .format = bk->vk_format,
          .subresourceRange = {
              .aspectMask = bk->aspect_mask,
              .baseMipLevel = m,
              .levelCount = 1u,
              .baseArrayLayer = lay,
              .layerCount = 1u,
          },
      };
      VkImageView view = VK_NULL_HANDLE;
      if (vkCreateImageView(w->device, &ivci, NULL, &view) != VK_SUCCESS) return false;
      vkResetCommandBuffer(cb, 0);
      VkCommandBufferBeginInfo cbbi = {
          .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
          .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
      };
      bool ok = (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS);
      if (ok) {
        if (lay == 0u) cmd_transition_image(w, cb, bk, m, 1u, att_layout);
        VkRenderingAttachmentInfo att = {
            .sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO,
            .imageView = view,
            .imageLayout = att_layout,
            .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR,
            .storeOp = VK_ATTACHMENT_STORE_OP_STORE,
        };
        VkRenderingInfo ri = {
            .sType = VK_STRUCTURE_TYPE_RENDERING_INFO,
            .renderArea = {{0, 0}, {mw, mh}},
            .layerCount = 1u,
            .colorAttachmentCount = is_ds ? 0u : 1u,
            .pColorAttachments = is_ds ? NULL : &att,
            .pDepthAttachment = pf->is_depth ? &att : NULL,
            .pStencilAttachment = pf->is_stencil ? &att : NULL,
        };
        w->pfn_cmd_begin_rendering(cb, &ri);
        w->pfn_cmd_end_rendering(cb);
        ok = submit_oneshot_sync_cmd(w, cb, fence);
      }
      if (ok || !w->aux_gpu_fault || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
        vkDestroyImageView(w->device, view, NULL);
      }
      if (!ok) return false;
    }
  }
  return true;
}

static bool create_ycbcr_plane1_backing(worker_t *w,
                                        vk_image_backing_t *plane0_bk,
                                        const kido_vk_pixfmt_t *pf,
                                        uint32_t width,
                                        uint32_t height,
                                        int32_t *err_code_out,
                                        const char **err_msg_out,
                                        bool *fatal_out) {
  *fatal_out = false;
  uint32_t p1_w = (width + 1u) / 2u;
  uint32_t p1_h = (height + 1u) / 2u;
  VkImageCreateInfo p1_ici = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
      .imageType = VK_IMAGE_TYPE_2D,
      .format = pf->plane1_vk_format,
      .extent = {p1_w, p1_h, 1u},
      .mipLevels = 1u,
      .arrayLayers = 1u,
      .samples = VK_SAMPLE_COUNT_1_BIT,
      .tiling = VK_IMAGE_TILING_OPTIMAL,
      .usage = VK_IMAGE_USAGE_TRANSFER_SRC_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT |
               VK_IMAGE_USAGE_SAMPLED_BIT,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
      .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
  };
  VkImage p1_img = VK_NULL_HANDLE;
  if (vkCreateImage(w->device, &p1_ici, NULL, &p1_img) != VK_SUCCESS) {
    *err_code_out = KMTL_ERR_NOMEM;
    *err_msg_out = "vkCreateImage(YCbCr plane 1) failed";
    return false;
  }
  VkMemoryRequirements p1_mr;
  vkGetImageMemoryRequirements(w->device, p1_img, &p1_mr);
  if (!vram_budget_allows(w, p1_mr.size)) {
    vkDestroyImage(w->device, p1_img, NULL);
    *err_code_out = KMTL_ERR_NOMEM;
    *err_msg_out = "GPU VRAM quota exhausted for YCbCr plane 1";
    return false;
  }
  int p1_mt = find_memory_type(&w->mem_props, p1_mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (p1_mt < 0) p1_mt = find_memory_type(&w->mem_props, p1_mr.memoryTypeBits, 0);
  VkDeviceMemory p1_mem = VK_NULL_HANDLE;
  VkMemoryAllocateInfo p1_mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = p1_mr.size,
      .memoryTypeIndex = (uint32_t)(p1_mt >= 0 ? p1_mt : 0),
  };
  if (p1_mt < 0 || vkAllocateMemory(w->device, &p1_mai, NULL, &p1_mem) != VK_SUCCESS ||
      vkBindImageMemory(w->device, p1_img, p1_mem, 0) != VK_SUCCESS) {
    if (p1_mem) vkFreeMemory(w->device, p1_mem, NULL);
    vkDestroyImage(w->device, p1_img, NULL);
    *err_code_out = KMTL_ERR_NOMEM;
    *err_msg_out = "failed allocating YCbCr plane 1 memory";
    return false;
  }
  vk_image_backing_t *p1_bk = calloc(1, sizeof(*p1_bk));
  if (!p1_bk) {
    vkFreeMemory(w->device, p1_mem, NULL);
    vkDestroyImage(w->device, p1_img, NULL);
    *err_code_out = KMTL_ERR_NOMEM;
    *err_msg_out = "host OOM";
    return false;
  }
  p1_bk->ref_count = 1u;
  p1_bk->image = p1_img;
  p1_bk->memory = p1_mem;
  p1_bk->vk_format = pf->plane1_vk_format;
  p1_bk->aspect_mask = VK_IMAGE_ASPECT_COLOR_BIT;
  p1_bk->width = p1_w;
  p1_bk->height = p1_h;
  p1_bk->depth = 1u;
  p1_bk->mip_levels = 1u;
  p1_bk->array_layers = 1u;
  p1_bk->sample_count = 1u;
  p1_bk->allocated_bytes = p1_mr.size;
  for (uint32_t m = 0; m < 16u; m++) p1_bk->mip_layouts[m] = VK_IMAGE_LAYOUT_UNDEFINED;
  w->tex_vram_bytes += p1_mr.size;
  plane0_bk->plane1_backing = p1_bk;
  kido_vk_pixfmt_t p1_pf = *pf;
  p1_pf.vk_format = pf->plane1_vk_format;
  p1_pf.block_bytes = pf->plane1_block_bytes;
  if (!zero_clear_image_backing(w, p1_bk, &p1_pf, VK_IMAGE_TYPE_2D, p1_ici.usage)) {
    *fatal_out = w->aux_gpu_fault;
    *err_code_out = *fatal_out ? KMTL_ERR_GPU : KMTL_ERR_INVAL;
    *err_msg_out = "failed zero-initializing YCbCr plane 1";
    return false;
  }
  return true;
}

static bool handle_create_texture(worker_t *w,
                                  const struct kmtl_req_hdr *req,
                                  const uint8_t *in_payload,
                                  uint32_t in_len,
                                  uint32_t out_cap) {
  if (!has_client(w, req->client_id)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  }
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  if (w->max_textures_per_client > 0) {
    if (count_client_textures(w, req->client_id) >= w->max_textures_per_client && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (count_client_textures(w, req->client_id) >= w->max_textures_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "texture limit reached", out_cap);
    }
  }
  if (in_len != sizeof(struct kmtl_texture_desc)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid texture descriptor size", out_cap);
  }
  struct kmtl_texture_desc td;
  memcpy(&td, in_payload, sizeof(td));

  vk_image_backing_t *bk = NULL;
  kido_vk_pixfmt_t pf;
  VkImageType img_type = VK_IMAGE_TYPE_2D;
  VkImageViewType view_type = VK_IMAGE_VIEW_TYPE_2D;
  uint32_t width = 1, height = 1, depth = 1;
  uint32_t mip_levels = 1, array_length = 1, total_slices = 1, sample_count = 1;
  uint32_t storage_mode = td.storage_mode;
  uint32_t usage = td.usage;
  uint32_t base_level = 0, base_slice = 0;
  uint32_t mtl_pixel_format = td.pixel_format;
  uint32_t mtl_tex_type = td.texture_type;
  uint32_t sw_bc_mtl_fmt = 0u;
  bool is_view = (td.flags & KMTL_TEX_DESC_FLAG_VIEW) != 0;
  bool can_linear_blit = false;
  VkComponentMapping parent_swizzle = {
      .r = VK_COMPONENT_SWIZZLE_IDENTITY,
      .g = VK_COMPONENT_SWIZZLE_IDENTITY,
      .b = VK_COMPONENT_SWIZZLE_IDENTITY,
      .a = VK_COMPONENT_SWIZZLE_IDENTITY,
  };

  if (is_view) {
    vk_texture_t *parent = find_texture(w, td.parent_handle, req->client_id);
    if (!parent || !parent->backing) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown parent texture handle", out_cap);
    }
    parent_swizzle = parent->swizzle;
    if (parent->pixfmt.is_ycbcr_2p) {
      /* Per-plane view of a 2-plane YCbCr texture: base_slice 0 = Y plane, base_slice 1 = CbCr plane. */
      if (td.base_slice > 1u || td.slice_count != 1u || td.base_level != 0u || td.level_count != 1u ||
          mtl_tex_type != 2u) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid YCbCr plane texture view range", out_cap);
      }
      bool is_p10 = (parent->mtl_pixel_format == MTL_FMT_YCBCR10_420_2P);
      uint32_t expected_fmt =
          (td.base_slice == 0u) ? (is_p10 ? MTL_FMT_R16_UNORM : MTL_FMT_R8_UNORM)
                                : (is_p10 ? MTL_FMT_RG16_UNORM : MTL_FMT_RG8_UNORM);
      if (mtl_pixel_format == 0u) mtl_pixel_format = expected_fmt;
      if (mtl_pixel_format != expected_fmt ||
          !worker_resolve_tex_pixfmt(w, mtl_pixel_format, false, &pf, &sw_bc_mtl_fmt) ||
          !kido_vk_map_texture_type(mtl_tex_type, &img_type, &view_type)) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "incompatible YCbCr plane view format", out_cap);
      }
      vk_image_backing_t *plane_bk =
          (td.base_slice == 0u) ? parent->backing : parent->backing->plane1_backing;
      if (!plane_bk || plane_bk->ref_count == UINT32_MAX) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "YCbCr plane backing unavailable", out_cap);
      }
      plane_bk->ref_count++;
      bk = plane_bk;
      base_level = 0u;
      base_slice = 0u;
      mip_levels = 1u;
      total_slices = 1u;
      array_length = 1u;
      width = plane_bk->width;
      height = plane_bk->height;
      depth = 1u;
      sample_count = 1u;
      storage_mode = parent->storage_mode;
      usage = parent->usage;
      can_linear_blit = parent->can_linear_blit;
    } else {
    if (mtl_pixel_format == 0) mtl_pixel_format = parent->mtl_pixel_format;
    if (!worker_resolve_tex_pixfmt(w, mtl_pixel_format, parent->sw_bc_mtl_fmt != 0u, &pf, &sw_bc_mtl_fmt) ||
        !kido_vk_map_texture_type(mtl_tex_type, &img_type, &view_type)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported texture view format or type", out_cap);
    }
    VkImageType par_img_type = VK_IMAGE_TYPE_2D;
    VkImageViewType par_view_type = VK_IMAGE_VIEW_TYPE_2D;
    if (!kido_vk_map_texture_type(parent->mtl_texture_type, &par_img_type, &par_view_type) ||
        img_type != par_img_type) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "incompatible texture view image type", out_cap);
    }
    if (parent->sw_bc_mtl_fmt != 0u || sw_bc_mtl_fmt != 0u) {
      kido_vk_pixfmt_t log_par_pf, log_view_pf;
      if (parent->sw_bc_mtl_fmt == 0u || sw_bc_mtl_fmt == 0u ||
          !kido_vk_map_pixel_format(parent->mtl_pixel_format, w->fallback_d32s8, &log_par_pf) ||
          !kido_vk_map_pixel_format(mtl_pixel_format, w->fallback_d32s8, &log_view_pf) ||
          (log_view_pf.vk_format != log_par_pf.vk_format &&
           ((parent->usage & 0x10u) == 0u ||
            !kido_vk_formats_view_compatible(&log_par_pf, &log_view_pf))) ||
          (pf.vk_format != parent->pixfmt.vk_format &&
           !kido_vk_formats_view_compatible(&parent->pixfmt, &pf))) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "incompatible texture view pixel format", out_cap);
      }
    } else if (pf.vk_format != parent->pixfmt.vk_format &&
        ((parent->usage & 0x10u) == 0u ||
         !kido_vk_formats_view_compatible(&parent->pixfmt, &pf))) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "incompatible texture view pixel format", out_cap);
    }
    if (td.level_count == 0 || td.slice_count == 0 ||
        (uint64_t)td.base_level + td.level_count > parent->mip_levels ||
        (uint64_t)td.base_slice + td.slice_count > parent->total_slices) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid texture view range", out_cap);
    }
    if (view_type == VK_IMAGE_VIEW_TYPE_CUBE &&
        (td.slice_count != 6u || !parent->backing->is_cube_compatible ||
         parent->width != parent->height || parent->sample_count != 1u)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "cube texture view requires cube-compatible 6-slice parent", out_cap);
    }
    if (view_type == VK_IMAGE_VIEW_TYPE_CUBE_ARRAY &&
        (!w->has_image_cube_array || (td.slice_count % 6u) != 0 ||
         !parent->backing->is_cube_compatible || parent->width != parent->height ||
         parent->sample_count != 1u)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid cube array texture view", out_cap);
    }
    bk = parent->backing;
    if (bk->ref_count == UINT32_MAX) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "texture backing reference limit reached", out_cap);
    }
    bk->ref_count++;
    base_level = parent->base_level + td.base_level;
    base_slice = parent->base_slice + td.base_slice;
    mip_levels = td.level_count;
    total_slices = td.slice_count;
    array_length = (mtl_tex_type == 5u || mtl_tex_type == 6u) ? (total_slices / 6u) : total_slices;
    width = parent->width >> td.base_level;
    height = parent->height >> td.base_level;
    depth = parent->depth >> td.base_level;
    if (width == 0) width = 1;
    if (height == 0) height = 1;
    if (depth == 0) depth = 1;
    sample_count = parent->sample_count;
    storage_mode = parent->storage_mode;
    usage = parent->usage;
    can_linear_blit = parent->can_linear_blit;
    }
  } else {
    if (!worker_resolve_tex_pixfmt(w, mtl_pixel_format, false, &pf, &sw_bc_mtl_fmt) ||
        !kido_vk_map_texture_type(mtl_tex_type, &img_type, &view_type)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported texture format or type", out_cap);
    }
    if (sw_bc_mtl_fmt != 0u && td.sample_count > 1u) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "MSAA unsupported on compressed BC textures", out_cap);
    }
    if (td.width == 0 || td.width > 16384u ||
        td.height == 0 || td.height > 16384u ||
        td.depth == 0 || td.depth > 2048u ||
        td.array_length == 0 || td.array_length > 2048u ||
        td.mipmap_level_count == 0 || td.mipmap_level_count > 16u ||
        td.sample_count == 0 || td.sample_count > 16u ||
        td.storage_mode > KMTL_STORAGE_MODE_MEMORYLESS) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid texture dimensions or storageMode", out_cap);
    }
    VkSampleCountFlagBits vk_samples = VK_SAMPLE_COUNT_1_BIT;
    if (!kido_vk_map_sample_count(td.sample_count, &vk_samples)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported texture sampleCount", out_cap);
    }
    if (td.sample_count > 1u) {
      VkSampleCountFlags allowed = (pf.is_depth || pf.is_stencil)
                                       ? w->props.limits.framebufferDepthSampleCounts
                                       : w->props.limits.framebufferColorSampleCounts;
      if ((allowed & vk_samples) == 0 || td.mipmap_level_count != 1u) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported MSAA sampleCount or mipmap count", out_cap);
      }
    }
    if (mtl_tex_type == 6u && !w->has_image_cube_array) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "cube array textures unsupported on this GPU", out_cap);
    }

    width = td.width;
    height = (mtl_tex_type == 0u || mtl_tex_type == 1u) ? 1u : td.height;
    depth = (mtl_tex_type == 7u) ? td.depth : 1u;
    mip_levels = td.mipmap_level_count;
    sample_count = td.sample_count;
    array_length = td.array_length;
    total_slices = (mtl_tex_type == 5u || mtl_tex_type == 6u) ? (td.array_length * 6u) : td.array_length;
    if (mtl_tex_type == 7u) total_slices = 1u;
    if (mip_levels > max_mip_levels_for_extent(width, height, depth)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "mipmapLevelCount exceeds texture dimensions", out_cap);
    }
    if ((mtl_tex_type == 5u || mtl_tex_type == 6u) && (width != height || sample_count != 1u)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "cube texture must be square and single-sample", out_cap);
    }
    if (img_type == VK_IMAGE_TYPE_1D && width > w->props.limits.maxImageDimension1D) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "1D texture exceeds device limit", out_cap);
    }
    if (img_type == VK_IMAGE_TYPE_2D &&
        (width > w->props.limits.maxImageDimension2D || height > w->props.limits.maxImageDimension2D)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "2D texture exceeds device limit", out_cap);
    }
    if ((mtl_tex_type == 5u || mtl_tex_type == 6u) && width > w->props.limits.maxImageDimensionCube) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "cube texture exceeds device limit", out_cap);
    }
    if (img_type == VK_IMAGE_TYPE_3D &&
        (width > w->props.limits.maxImageDimension3D || height > w->props.limits.maxImageDimension3D ||
         depth > w->props.limits.maxImageDimension3D || sample_count != 1u)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "3D texture exceeds device limit", out_cap);
    }
    if (total_slices > w->props.limits.maxImageArrayLayers) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "texture arrayLayers exceeds device limit", out_cap);
    }
    if (usage == 0u) {
      usage = (storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) ? 0x4u : 0x1u;
    }

    VkFormatProperties fp;
    vkGetPhysicalDeviceFormatProperties(w->phys_dev, pf.vk_format, &fp);
    VkFormatFeatureFlags feats = fp.optimalTilingFeatures;
    if (feats == 0) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "pixel format unsupported on Vulkan GPU", out_cap);
    }

    VkImageUsageFlags vk_usage = 0;
    if (feats & VK_FORMAT_FEATURE_TRANSFER_SRC_BIT) vk_usage |= VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    if (feats & VK_FORMAT_FEATURE_TRANSFER_DST_BIT) vk_usage |= VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    if (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT) vk_usage |= VK_IMAGE_USAGE_SAMPLED_BIT;
    if (sw_bc_mtl_fmt != 0u) {
      if ((feats & VK_FORMAT_FEATURE_TRANSFER_DST_BIT) == 0u) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "decoded BC backing format lacks transfer dst support", out_cap);
      }
      vk_usage |= VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    } else if (pf.is_depth || pf.is_stencil) {
      if (feats & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) {
        vk_usage |= VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT;
      } else if (usage & 0x4u) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "depth-stencil format unsupported as attachment", out_cap);
      }
    } else if (!pf.is_compressed) {
      if ((feats & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT) &&
          (usage == 0u || (usage & 0x4u) || sample_count > 1u)) {
        vk_usage |= VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_INPUT_ATTACHMENT_BIT;
      }
    }
    if (sw_bc_mtl_fmt == 0u && (usage & 0x2u) && sample_count == 1u &&
        (feats & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT)) {
      vk_usage |= VK_IMAGE_USAGE_STORAGE_BIT;
    }
    if (vk_usage == 0) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "no supported Vulkan image usage for texture", out_cap);
    }
    can_linear_blit = (feats & VK_FORMAT_FEATURE_BLIT_SRC_BIT) &&
                      (feats & VK_FORMAT_FEATURE_BLIT_DST_BIT) &&
                      (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT);

    VkImageCreateFlags create_flags = 0;
    if (mtl_tex_type == 5u || mtl_tex_type == 6u) create_flags |= VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT;
    if (mtl_tex_type == 7u) create_flags |= VK_IMAGE_CREATE_2D_ARRAY_COMPATIBLE_BIT;
    if (usage & 0x10u) create_flags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;

    VkImageCreateInfo ici = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
        .flags = create_flags,
        .imageType = img_type,
        .format = pf.vk_format,
        .extent = {width, height, depth},
        .mipLevels = mip_levels,
        .arrayLayers = total_slices,
        .samples = vk_samples,
        .tiling = VK_IMAGE_TILING_OPTIMAL,
        .usage = vk_usage,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
        .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
    };
    VkImage img = VK_NULL_HANDLE;
    if (vkCreateImage(w->device, &ici, NULL, &img) != VK_SUCCESS) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "vkCreateImage failed", out_cap);
    }
    VkMemoryRequirements mr;
    vkGetImageMemoryRequirements(w->device, img, &mr);
    if (!vram_budget_allows(w, mr.size) && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        vkDestroyImage(w->device, img, NULL);
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (!vram_budget_allows(w, mr.size)) {
      vkDestroyImage(w->device, img, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU VRAM memory quota exhausted", out_cap);
    }
    int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    if (mtype < 0) mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, 0);
    if (mtype < 0) {
      vkDestroyImage(w->device, img, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "no suitable Vulkan memory type for image", out_cap);
    }
    VkMemoryAllocateInfo mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = mr.size,
        .memoryTypeIndex = (uint32_t)mtype,
    };
    VkDeviceMemory mem = VK_NULL_HANDLE;
    if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
      vkDestroyImage(w->device, img, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "vkAllocateMemory for texture failed", out_cap);
    }
    if (vkBindImageMemory(w->device, img, mem, 0) != VK_SUCCESS) {
      vkFreeMemory(w->device, mem, NULL);
      vkDestroyImage(w->device, img, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "vkBindImageMemory failed", out_cap);
    }

    bk = calloc(1, sizeof(*bk));
    if (!bk) {
      vkFreeMemory(w->device, mem, NULL);
      vkDestroyImage(w->device, img, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    bk->ref_count = 1u;
    bk->image = img;
    bk->memory = mem;
    bk->vk_format = pf.vk_format;
    bk->is_cube_compatible = (create_flags & VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT) != 0;
    bk->aspect_mask = pf.aspect_mask;
    bk->width = width;
    bk->height = height;
    bk->depth = depth;
    bk->mip_levels = mip_levels;
    bk->array_layers = total_slices;
    bk->sample_count = sample_count;
    bk->allocated_bytes = mr.size;
    bk->sw_bc_mtl_fmt = sw_bc_mtl_fmt;
    bk->create_desc = td;
    for (uint32_t m = 0; m < 16u; m++) bk->mip_layouts[m] = VK_IMAGE_LAYOUT_UNDEFINED;
    w->tex_vram_bytes += mr.size;
    /* Zero-clear newly allocated DEVICE_LOCAL image memory before exposing to guest. */
    if (!zero_clear_image_backing(w, bk, &pf, img_type, vk_usage)) {
      bool fatal = w->aux_gpu_fault;
      if (!fatal || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
        backing_release(w, bk);
      }
      send_err(w->sock_fd, fatal ? KMTL_ERR_GPU : KMTL_ERR_INVAL,
               "failed zero-initializing texture memory", out_cap);
      return !fatal;
    }

    if (pf.is_ycbcr_2p) {
      if (mtl_tex_type != 2u || sample_count != 1u || mip_levels != 1u) {
        backing_release(w, bk);
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "2-plane YCbCr requires 2D single-sample 1-mip texture", out_cap);
      }
      int32_t p1_err = KMTL_ERR_NOMEM;
      const char *p1_msg = "failed creating YCbCr plane 1";
      bool p1_fatal = false;
      if (!create_ycbcr_plane1_backing(w, bk, &pf, width, height, &p1_err, &p1_msg, &p1_fatal)) {
        if (!p1_fatal || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
          backing_release(w, bk);
        }
        send_err(w->sock_fd, p1_err, p1_msg, out_cap);
        return !p1_fatal;
      }
    }
  }

  VkComponentMapping swizzle = {
      .r = VK_COMPONENT_SWIZZLE_IDENTITY,
      .g = VK_COMPONENT_SWIZZLE_IDENTITY,
      .b = VK_COMPONENT_SWIZZLE_IDENTITY,
      .a = VK_COMPONENT_SWIZZLE_IDENTITY,
  };
  if (td.flags & KMTL_TEX_DESC_FLAG_SWIZZLE) {
    VkComponentMapping req_sw = {
        .r = kido_vk_map_swizzle(td.swizzle[0]),
        .g = kido_vk_map_swizzle(td.swizzle[1]),
        .b = kido_vk_map_swizzle(td.swizzle[2]),
        .a = kido_vk_map_swizzle(td.swizzle[3]),
    };
    swizzle = is_view ? kido_vk_compose_swizzle(parent_swizzle, req_sw) : req_sw;
  } else if (is_view) {
    swizzle = parent_swizzle;
  } else if (pf.is_a8_swizzle) {
    swizzle.r = VK_COMPONENT_SWIZZLE_ZERO;
    swizzle.g = VK_COMPONENT_SWIZZLE_ZERO;
    swizzle.b = VK_COMPONENT_SWIZZLE_ZERO;
    swizzle.a = VK_COMPONENT_SWIZZLE_R;
  }

  /* Sampled image views on combined depth-stencil must select a single aspect (DEPTH). */
  VkImageAspectFlags sample_aspect = pf.is_depth     ? VK_IMAGE_ASPECT_DEPTH_BIT
                                     : pf.is_stencil ? VK_IMAGE_ASPECT_STENCIL_BIT
                                                     : VK_IMAGE_ASPECT_COLOR_BIT;
  VkImageViewCreateInfo svci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
      .image = bk->image,
      .viewType = view_type,
      .format = pf.vk_format,
      .components = swizzle,
      .subresourceRange = {
          .aspectMask = sample_aspect,
          .baseMipLevel = base_level,
          .levelCount = mip_levels,
          .baseArrayLayer = base_slice,
          .layerCount = (mtl_tex_type == 7u) ? 1u : total_slices,
      },
  };
  VkImageView sample_view = VK_NULL_HANDLE;
  if (vkCreateImageView(w->device, &svci, NULL, &sample_view) != VK_SUCCESS) {
    backing_release(w, bk);
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "vkCreateImageView failed", out_cap);
  }

  VkImageView attach_view = VK_NULL_HANDLE;
  if (mip_levels == 1u && total_slices == 1u && depth == 1u && view_type == VK_IMAGE_VIEW_TYPE_2D) {
    if (pf.aspect_mask == sample_aspect && kido_vk_swizzle_is_identity(swizzle)) {
      attach_view = sample_view;
    } else {
      VkImageViewCreateInfo avci = svci;
      avci.components = (VkComponentMapping){
          VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
          VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
      };
      avci.subresourceRange.aspectMask = pf.aspect_mask;
      if (vkCreateImageView(w->device, &avci, NULL, &attach_view) != VK_SUCCESS) {
        vkDestroyImageView(w->device, sample_view, NULL);
        backing_release(w, bk);
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "vkCreateImageView(attach) failed", out_cap);
      }
    }
  }

  size_t idx = w->textures_cap;
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (!w->textures[i].active) { idx = i; break; }
  }
  if (idx == w->textures_cap) {
    size_t ncap = 0u;
    vk_texture_t *nt = (vk_texture_t *)safe_grow_array(w->textures, w->textures_cap, 64u, sizeof(*nt), &ncap, true);
    if (!nt) {
      if (attach_view && attach_view != sample_view) vkDestroyImageView(w->device, attach_view, NULL);
      vkDestroyImageView(w->device, sample_view, NULL);
      backing_release(w, bk);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    w->textures = nt;
    w->textures_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    if (attach_view && attach_view != sample_view) vkDestroyImageView(w->device, attach_view, NULL);
    vkDestroyImageView(w->device, sample_view, NULL);
    backing_release(w, bk);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "texture handle space exhausted", out_cap);
  }
  vk_texture_t *t = &w->textures[idx];
  memset(t, 0, sizeof(*t));
  t->active = true;
  t->handle = handle;
  t->client_id = req->client_id;
  t->backing = bk;
  t->sample_view = sample_view;
  t->attach_view = attach_view;
  t->mtl_texture_type = mtl_tex_type;
  t->mtl_pixel_format = mtl_pixel_format;
  t->sw_bc_mtl_fmt = sw_bc_mtl_fmt;
  t->pixfmt = pf;
  t->width = width;
  t->height = height;
  t->depth = depth;
  t->mip_levels = mip_levels;
  t->array_length = array_length;
  t->total_slices = total_slices;
  t->sample_count = sample_count;
  t->storage_mode = storage_mode;
  t->usage = usage;
  t->base_level = base_level;
  t->base_slice = base_slice;
  t->view_type = view_type;
  t->swizzle = swizzle;
  t->is_view = is_view;
  t->can_linear_blit = can_linear_blit;
  t->desc = td;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  resp.arg0 = bk->allocated_bytes;
  resp.arg1 = ((uint64_t)mip_levels & 0xFFFFFFFFULL) | (((uint64_t)sample_count & 0xFFFFFFFFULL) << 32);
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

static bool handle_destroy_texture(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_texture_t *t = find_texture(w, req->handle, req->client_id);
  if (!t) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown texture handle", out_cap);
  destroy_texture_slot(w, t);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

static bool handle_texture_transfer(worker_t *w,
                                    const struct kmtl_req_hdr *req,
                                    const uint8_t *in_payload,
                                    uint32_t in_len,
                                    uint32_t out_cap,
                                    bool is_upload) {
  vk_texture_t *t = find_texture(w, req->handle, req->client_id);
  if (!t || !t->backing) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown texture handle", out_cap);
  }
  if (t->storage_mode == KMTL_STORAGE_MODE_PRIVATE || t->storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL,
                    "texture CPU transfer is not permitted on private or memoryless textures", out_cap);
  }
  if (t->sample_count > 1u) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "texture CPU transfer not supported on MSAA textures", out_cap);
  }
  if (is_upload) {
    if (in_len < sizeof(struct kmtl_tex_region_req) || in_len > KMTL_MAX_IN_PAYLOAD) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid replaceRegion payload size", out_cap);
    }
  } else {
    if (in_len != sizeof(struct kmtl_tex_region_req)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid getBytes request size", out_cap);
    }
  }
  struct kmtl_tex_region_req rr;
  memcpy(&rr, in_payload, sizeof(rr));

  if (t->sw_bc_mtl_fmt != 0u) {
    if (!is_upload) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP,
                      "getBytes is not supported on software-decoded BC textures", out_cap);
    }
    kido_vk_pixfmt_t bc_pf;
    if (!kido_vk_map_pixel_format(t->sw_bc_mtl_fmt, false, &bc_pf)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid software BC format", out_cap);
    }
    uint64_t bc_min_row = 0ULL;
    uint64_t avail = (uint64_t)in_len - sizeof(rr);
    if (rr.data_len > avail ||
        !kido_vk_validate_tex_region(t->width, t->height, t->depth, t->mip_levels, t->total_slices,
                                     &bc_pf, &rr, rr.data_len, &bc_min_row)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "replaceRegion bounds exceed BC texture or payload", out_cap);
    }
    if (w->slots_in_flight > 0 && !drain_all_inflight(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    t = find_texture(w, req->handle, req->client_id);
    if (!t || !t->backing) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown texture handle", out_cap);
    }
    uint32_t dec_px_b = kido_bc_decoded_pixel_bytes(t->sw_bc_mtl_fmt);
    if (dec_px_b == 0u || (uint64_t)rr.width > UINT64_MAX / dec_px_b) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "software BC decoded row overflow", out_cap);
    }
    uint64_t dec_row = (uint64_t)rr.width * dec_px_b;
    if (dec_row > UINT64_MAX / 4ULL || (uint64_t)rr.height > UINT64_MAX / dec_row) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "software BC decoded image overflow", out_cap);
    }
    uint64_t dec_img = dec_row * (uint64_t)rr.height;
    if ((uint64_t)rr.depth > UINT64_MAX / dec_img) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "software BC decoded volume overflow", out_cap);
    }
    uint64_t dec_total = dec_img * (uint64_t)rr.depth;
    uint64_t dec_brow_bytes = dec_row * 4ULL;
    uint64_t bc_bh = ((uint64_t)rr.height + 3ULL) / 4ULL;
    uint64_t bc_bpr = rr.bytes_per_row ? rr.bytes_per_row : bc_min_row;
    uint64_t bc_bpi = rr.bytes_per_image ? rr.bytes_per_image : (bc_bpr * bc_bh);
    const uint8_t *bc_src = in_payload + sizeof(rr);

    VkBuffer xfer_buf = w->xfer_staging_buf;
    VkDeviceMemory xfer_mem = VK_NULL_HANDLE;
    uint8_t *xfer_ptr = w->xfer_staging_ptr;
    uint64_t slab_cap = w->slot_staging_bytes;
    bool owned_tmp = false;
    if (dec_brow_bytes > slab_cap) {
      uint64_t tmp_alloc = align_up(dec_brow_bytes, 4096u);
      if (tmp_alloc == 0ULL || !vram_budget_allows(w, tmp_alloc)) {
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "software BC staging buffer exceeds VRAM quota", out_cap);
      }
      void *mapped = NULL;
      if (!alloc_host_visible_vk_buffer(w, tmp_alloc, &xfer_buf, &xfer_mem, &mapped)) {
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to allocate software BC staging buffer", out_cap);
      }
      xfer_ptr = (uint8_t *)mapped;
      slab_cap = tmp_alloc;
      owned_tmp = true;
    }

    uint32_t abs_mip = t->base_level + rr.mipmap_level;
    uint32_t abs_slice = (t->mtl_texture_type == 7u) ? 0u : (t->base_slice + rr.slice);
    VkCommandBuffer cb = w->aux_cmd_buf;
    VkFence fence = w->aux_fence;
    uint64_t max_touched = 0ULL;
    bool ok = true;

    if (dec_total <= slab_cap) {
      if (!kido_bc_decode_region(t->sw_bc_mtl_fmt, bc_src, (size_t)rr.data_len, bc_bpr, bc_bpi,
                                 xfer_ptr, (size_t)dec_total, dec_row, dec_img,
                                 rr.width, rr.height, rr.depth)) {
        if (owned_tmp) {
          vkUnmapMemory(w->device, xfer_mem);
          vkDestroyBuffer(w->device, xfer_buf, NULL);
          vkFreeMemory(w->device, xfer_mem, NULL);
        }
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "software BC decode failed", out_cap);
      }
      max_touched = dec_total;
      vkResetCommandBuffer(cb, 0);
      VkCommandBufferBeginInfo cbbi = {
          .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
          .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
      };
      ok = (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS);
      if (ok) {
        cmd_transition_image(w, cb, t->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
        VkBufferImageCopy reg = {
            .bufferOffset = 0,
            .bufferRowLength = 0,
            .bufferImageHeight = 0,
            .imageSubresource = {
                .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
                .mipLevel = abs_mip,
                .baseArrayLayer = abs_slice,
                .layerCount = 1u,
            },
            .imageOffset = {(int32_t)rr.x, (int32_t)rr.y, (int32_t)rr.z},
            .imageExtent = {rr.width, rr.height, rr.depth},
        };
        vkCmdCopyBufferToImage(cb, xfer_buf, t->backing->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
        cmd_transition_image(w, cb, t->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
        ok = submit_oneshot_sync_cmd(w, cb, fence);
      }
    } else {
      uint64_t max_brows = slab_cap / dec_brow_bytes;
      if (max_brows == 0ULL) max_brows = 1ULL;
      for (uint32_t z = 0u; z < rr.depth && ok; z++) {
        uint64_t z_off = (uint64_t)z * bc_bpi;
        for (uint64_t brow = 0ULL; brow < bc_bh && ok; ) {
          uint64_t cbr = bc_bh - brow;
          if (cbr > max_brows) cbr = max_brows;
          uint32_t y_off = (uint32_t)(brow * 4ULL);
          uint64_t y_end = (brow + cbr) * 4ULL;
          if (y_end > (uint64_t)rr.height) y_end = (uint64_t)rr.height;
          uint32_t y_ext = (uint32_t)(y_end - y_off);
          uint64_t slab_bytes = (uint64_t)y_ext * dec_row;
          uint64_t src_off = z_off + brow * bc_bpr;
          if (src_off > rr.data_len ||
              !kido_bc_decode_region(t->sw_bc_mtl_fmt, bc_src + src_off, (size_t)(rr.data_len - src_off),
                                     bc_bpr, 0ULL, xfer_ptr, (size_t)slab_bytes, dec_row, 0ULL,
                                     rr.width, y_ext, 1u)) {
            ok = false;
            break;
          }
          if (slab_bytes > max_touched) max_touched = slab_bytes;
          vkResetCommandBuffer(cb, 0);
          VkCommandBufferBeginInfo cbbi = {
              .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
              .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
          };
          ok = (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS);
          if (ok) {
            cmd_transition_image(w, cb, t->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
            VkBufferImageCopy reg = {
                .bufferOffset = 0,
                .bufferRowLength = 0,
                .bufferImageHeight = 0,
                .imageSubresource = {
                    .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
                    .mipLevel = abs_mip,
                    .baseArrayLayer = abs_slice,
                    .layerCount = 1u,
                },
                .imageOffset = {(int32_t)rr.x, (int32_t)(rr.y + y_off), (int32_t)(rr.z + z)},
                .imageExtent = {rr.width, y_ext, 1u},
            };
            vkCmdCopyBufferToImage(cb, xfer_buf, t->backing->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
            if (z + 1u == rr.depth && brow + cbr == bc_bh) {
              cmd_transition_image(w, cb, t->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
            }
            ok = submit_oneshot_sync_cmd(w, cb, fence);
          }
          brow += cbr;
        }
      }
    }

    bool gpu_idle = (!w->aux_gpu_fault || vkDeviceWaitIdle(w->device) == VK_SUCCESS);
    if (gpu_idle) {
      if (max_touched > 0ULL) memset(xfer_ptr, 0, (size_t)max_touched);
      if (owned_tmp) {
        vkUnmapMemory(w->device, xfer_mem);
        vkDestroyBuffer(w->device, xfer_buf, NULL);
        vkFreeMemory(w->device, xfer_mem, NULL);
      }
    }
    if (!ok) {
      send_err(w->sock_fd, w->aux_gpu_fault ? KMTL_ERR_GPU : KMTL_ERR_INVAL,
               "software BC texture upload failed", out_cap);
      return !w->aux_gpu_fault;
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  VkImageAspectFlags copy_aspect = t->pixfmt.aspect_mask;
  if (t->pixfmt.is_depth && t->pixfmt.is_stencil) {
    copy_aspect = (rr.flags & 2u) ? VK_IMAGE_ASPECT_STENCIL_BIT : VK_IMAGE_ASPECT_DEPTH_BIT;
  }
  kido_vk_pixfmt_t eff_pf = t->pixfmt;
  vk_image_backing_t *xfer_bk = t->backing;
  uint32_t xfer_tex_w = t->width;
  uint32_t xfer_tex_h = t->height;
  uint32_t xfer_total_slices = t->total_slices;
  struct kmtl_tex_region_req eff_rr = rr;
  if (t->pixfmt.is_ycbcr_2p) {
    if (rr.slice > 1u || rr.mipmap_level != 0u || rr.depth != 1u) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid YCbCr 2-plane transfer plane/slice", out_cap);
    }
    if (rr.slice == 1u) {
      if (!t->backing->plane1_backing) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "missing YCbCr plane 1 backing", out_cap);
      }
      xfer_bk = t->backing->plane1_backing;
      xfer_tex_w = xfer_bk->width;
      xfer_tex_h = xfer_bk->height;
      eff_pf.vk_format = t->pixfmt.plane1_vk_format;
      eff_pf.block_bytes = t->pixfmt.plane1_block_bytes;
    }
    xfer_total_slices = 1u;
    eff_rr.slice = 0u;
  } else {
    eff_pf.block_bytes = kido_vk_aspect_block_bytes(&t->pixfmt, copy_aspect);
  }
  if (eff_pf.block_bytes == 0u) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid texture transfer aspect format", out_cap);
  }

  uint64_t min_row = 0;
  if (is_upload) {
    uint64_t avail = (uint64_t)in_len - sizeof(rr);
    if (rr.data_len > avail ||
        !kido_vk_validate_tex_region(xfer_tex_w, xfer_tex_h, t->depth, t->mip_levels, xfer_total_slices,
                                     &eff_pf, &eff_rr, rr.data_len, &min_row)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "replaceRegion bounds exceed texture or payload", out_cap);
    }
  } else {
    uint32_t max_out = (out_cap < KMTL_MAX_OUT_PAYLOAD) ? out_cap : KMTL_MAX_OUT_PAYLOAD;
    if (rr.data_len == 0 || rr.data_len > max_out ||
        !kido_vk_validate_tex_region(xfer_tex_w, xfer_tex_h, t->depth, t->mip_levels, xfer_total_slices,
                                     &eff_pf, &eff_rr, rr.data_len, &min_row)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "getBytes region or output buffer invalid", out_cap);
    }
  }

  /* Drain all in-flight GPU work before reusing slot 0 for synchronous transfer. */
  if (w->slots_in_flight > 0 && !drain_all_inflight(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  /* Re-lookup texture pointer after drain. */
  t = find_texture(w, req->handle, req->client_id);
  if (!t || !t->backing) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown texture handle", out_cap);
  }
  xfer_bk = (t->pixfmt.is_ycbcr_2p && rr.slice == 1u) ? t->backing->plane1_backing : t->backing;
  if (!xfer_bk) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "missing texture backing", out_cap);
  }

  uint64_t blocks_h = ((uint64_t)rr.height + t->pixfmt.block_h - 1ULL) / t->pixfmt.block_h;
  uint64_t stage_row = t->pixfmt.is_xr10 ? ((uint64_t)rr.width * 8ULL) : min_row;
  if (stage_row > UINT64_MAX / blocks_h || stage_row * blocks_h > UINT64_MAX / rr.depth) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "texture transfer size overflow", out_cap);
  }
  uint64_t packed_bytes = stage_row * blocks_h * rr.depth;
  if (packed_bytes == 0 || packed_bytes > KMTL_MAX_IN_PAYLOAD) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid texture transfer size", out_cap);
  }

  VkBuffer xfer_buf = w->xfer_staging_buf;
  VkDeviceMemory xfer_mem = VK_NULL_HANDLE;
  uint8_t *xfer_ptr = w->xfer_staging_ptr;
  bool owned_tmp = false;
  if (packed_bytes > w->slot_staging_bytes) {
    uint64_t tmp_alloc = align_up(packed_bytes, 4096u);
    if (tmp_alloc == 0ULL || !vram_budget_allows(w, tmp_alloc)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "texture staging buffer exceeds VRAM quota", out_cap);
    }
    void *mapped = NULL;
    if (!alloc_host_visible_vk_buffer(w, tmp_alloc, &xfer_buf, &xfer_mem, &mapped)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to allocate texture staging buffer", out_cap);
    }
    xfer_ptr = (uint8_t *)mapped;
    owned_tmp = true;
  }

  /* Zero-clear shared staging slice prior to transfer to prevent stale cross-call residue. */
  if (!owned_tmp) {
    memset(xfer_ptr, 0, (size_t)packed_bytes);
  }
  if (is_upload) {
    const uint8_t *src = in_payload + sizeof(rr);
    uint64_t bpr = rr.bytes_per_row ? rr.bytes_per_row : min_row;
    uint64_t bpi = rr.bytes_per_image ? rr.bytes_per_image : (bpr * blocks_h);
    uint8_t *dst = xfer_ptr;
    for (uint32_t z = 0; z < rr.depth; z++) {
      const uint8_t *slice_src = src + (uint64_t)z * bpi;
      for (uint64_t row = 0; row < blocks_h; row++) {
        if (t->pixfmt.is_xr10) {
          kido_vk_xr10_to_rgba16f(t->mtl_pixel_format, slice_src + row * bpr,
                                  (uint16_t *)dst, rr.width);
          dst += stage_row;
        } else {
          memcpy(dst, slice_src + row * bpr, (size_t)min_row);
          dst += min_row;
        }
      }
    }
  }

  uint32_t abs_mip = t->pixfmt.is_ycbcr_2p ? 0u : (t->base_level + rr.mipmap_level);
  uint32_t abs_slice = (t->mtl_texture_type == 7u || t->pixfmt.is_ycbcr_2p)
                           ? 0u
                           : (t->base_slice + rr.slice);

  VkCommandBuffer cb = w->aux_cmd_buf;
  VkFence fence = w->aux_fence;
  vkResetCommandBuffer(cb, 0);
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  bool ok = (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS);
  if (ok) {
    cmd_transition_image(w, cb, xfer_bk, abs_mip, 1u,
                         is_upload ? VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL
                                   : VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
    VkBufferImageCopy reg = {
        .bufferOffset = 0,
        .bufferRowLength = 0,
        .bufferImageHeight = 0,
        .imageSubresource = {
            .aspectMask = copy_aspect,
            .mipLevel = abs_mip,
            .baseArrayLayer = abs_slice,
            .layerCount = 1,
        },
        .imageOffset = {(int32_t)rr.x, (int32_t)rr.y, (int32_t)rr.z},
        .imageExtent = {rr.width, rr.height, rr.depth},
    };
    if (is_upload) {
      vkCmdCopyBufferToImage(cb, xfer_buf, xfer_bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &reg);
    } else {
      vkCmdCopyImageToBuffer(cb, xfer_bk->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, xfer_buf, 1, &reg);
    }
    cmd_transition_image(w, cb, xfer_bk, abs_mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
    ok = submit_oneshot_sync_cmd(w, cb, fence);
  }

  if (!ok) {
    bool gpu_idle = (!w->aux_gpu_fault || vkDeviceWaitIdle(w->device) == VK_SUCCESS);
    if (gpu_idle) {
      memset(xfer_ptr, 0, (size_t)packed_bytes);
      if (owned_tmp) {
        vkUnmapMemory(w->device, xfer_mem);
        vkDestroyBuffer(w->device, xfer_buf, NULL);
        vkFreeMemory(w->device, xfer_mem, NULL);
      }
    }
    send_err(w->sock_fd, KMTL_ERR_GPU, "texture transfer GPU command failed", out_cap);
    return false;
  }

  bool sent = true;
  if (is_upload) {
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    sent = send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  } else {
    uint8_t *out_buf = calloc(1, (size_t)rr.data_len);
    if (!out_buf) {
      memset(xfer_ptr, 0, (size_t)packed_bytes);
      if (owned_tmp) {
        vkUnmapMemory(w->device, xfer_mem);
        vkDestroyBuffer(w->device, xfer_buf, NULL);
        vkFreeMemory(w->device, xfer_mem, NULL);
      }
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    uint64_t bpr = rr.bytes_per_row ? rr.bytes_per_row : min_row;
    uint64_t bpi = rr.bytes_per_image ? rr.bytes_per_image : (bpr * blocks_h);
    const uint8_t *src = xfer_ptr;
    bool mask_d24_top = (xfer_bk->vk_format == VK_FORMAT_D24_UNORM_S8_UINT &&
                         copy_aspect == VK_IMAGE_ASPECT_DEPTH_BIT);
    for (uint32_t z = 0; z < rr.depth; z++) {
      uint8_t *slice_dst = out_buf + (uint64_t)z * bpi;
      for (uint64_t row = 0; row < blocks_h; row++) {
        uint8_t *rdst = slice_dst + row * bpr;
        if (t->pixfmt.is_xr10) {
          kido_vk_rgba16f_to_xr10(t->mtl_pixel_format, (const uint16_t *)src, rdst, rr.width);
          src += stage_row;
        } else {
          memcpy(rdst, src, (size_t)min_row);
          if (mask_d24_top) {
            for (uint64_t off = 0u; off + 4ULL <= min_row; off += 4ULL) {
              uint32_t px = 0u;
              memcpy(&px, rdst + off, 4u);
              px &= 0x00FFFFFFu;
              memcpy(rdst + off, &px, 4u);
            }
          }
          src += min_row;
        }
      }
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    sent = send_resp(w->sock_fd, resp, out_buf, (uint32_t)rr.data_len, out_cap);
    free(out_buf);
  }

  memset(xfer_ptr, 0, (size_t)packed_bytes);
  if (owned_tmp) {
    vkUnmapMemory(w->device, xfer_mem);
    vkDestroyBuffer(w->device, xfer_buf, NULL);
    vkFreeMemory(w->device, xfer_mem, NULL);
  }
  return sent;
}

static bool handle_create_sampler(worker_t *w,
                                  const struct kmtl_req_hdr *req,
                                  const uint8_t *in_payload,
                                  uint32_t in_len,
                                  uint32_t out_cap) {
  if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  if (w->max_samplers_per_client > 0 && count_client_samplers(w, req->client_id) >= w->max_samplers_per_client) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "sampler limit reached", out_cap);
  }
  if (in_len != sizeof(struct kmtl_sampler_desc)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid sampler descriptor size", out_cap);
  }
  struct kmtl_sampler_desc sd;
  memcpy(&sd, in_payload, sizeof(sd));

  VkSamplerAddressMode am_u, am_v, am_w;
  VkBorderColor border;
  VkCompareOp cmp_op;
  if (sd.min_filter > 1u || sd.mag_filter > 1u || sd.mip_filter > 2u ||
      sd.max_anisotropy == 0 || sd.max_anisotropy > 16u ||
      !kido_vk_map_address_mode(sd.s_address_mode, w->has_mirror_clamp, &am_u) ||
      !kido_vk_map_address_mode(sd.t_address_mode, w->has_mirror_clamp, &am_v) ||
      !kido_vk_map_address_mode(sd.r_address_mode, w->has_mirror_clamp, &am_w) ||
      !kido_vk_map_border_color(sd.border_color, &border) ||
      !kido_vk_map_compare_op(sd.compare_function, &cmp_op)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid sampler descriptor fields", out_cap);
  }
  if (sd.s_address_mode == 4u || sd.t_address_mode == 4u || sd.r_address_mode == 4u) {
    border = VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK;
  }

  bool unnorm = (sd.normalized_coordinates == 0u);
  VkFilter min_f = (sd.min_filter == 1u) ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
  VkFilter mag_f = (sd.mag_filter == 1u) ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
  VkSamplerMipmapMode mip_m = (sd.mip_filter == 2u) ? VK_SAMPLER_MIPMAP_MODE_LINEAR : VK_SAMPLER_MIPMAP_MODE_NEAREST;
  float min_lod = isnan(sd.lod_min_clamp) ? 0.0f : sd.lod_min_clamp;
  float max_lod = (sd.mip_filter == 0u) ? 0.0f : (isnan(sd.lod_max_clamp) ? VK_LOD_CLAMP_NONE : sd.lod_max_clamp);
  if (sd.mip_filter == 0u) min_lod = 0.0f;
  if (max_lod < min_lod) max_lod = min_lod;

  bool aniso = !unnorm && w->has_anisotropy && sd.max_anisotropy > 1u;
  float max_aniso = (float)sd.max_anisotropy;
  if (max_aniso > w->props.limits.maxSamplerAnisotropy) max_aniso = w->props.limits.maxSamplerAnisotropy;
  bool cmp_en = !unnorm && (sd.compare_function != 0u);

  if (unnorm) {
    mag_f = min_f;
    mip_m = VK_SAMPLER_MIPMAP_MODE_NEAREST;
    min_lod = 0.0f;
    max_lod = 0.0f;
    if (am_u != VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE && am_u != VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_BORDER)
      am_u = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
    if (am_v != VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE && am_v != VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_BORDER)
      am_v = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
  }

  VkSamplerCreateInfo sci = {
      .sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO,
      .magFilter = mag_f,
      .minFilter = min_f,
      .mipmapMode = mip_m,
      .addressModeU = am_u,
      .addressModeV = am_v,
      .addressModeW = am_w,
      .mipLodBias = 0.0f,
      .anisotropyEnable = aniso ? VK_TRUE : VK_FALSE,
      .maxAnisotropy = aniso ? max_aniso : 1.0f,
      .compareEnable = cmp_en ? VK_TRUE : VK_FALSE,
      .compareOp = cmp_en ? cmp_op : VK_COMPARE_OP_NEVER,
      .minLod = min_lod,
      .maxLod = max_lod,
      .borderColor = border,
      .unnormalizedCoordinates = unnorm ? VK_TRUE : VK_FALSE,
  };
  VkSampler samp = VK_NULL_HANDLE;
  if (vkCreateSampler(w->device, &sci, NULL, &samp) != VK_SUCCESS) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "vkCreateSampler failed", out_cap);
  }

  size_t idx = w->samplers_cap;
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (!w->samplers[i].active) { idx = i; break; }
  }
  if (idx == w->samplers_cap) {
    size_t ncap = 0u;
    vk_sampler_t *ns = (vk_sampler_t *)safe_grow_array(w->samplers, w->samplers_cap, 32u, sizeof(*ns), &ncap, true);
    if (!ns) {
      vkDestroySampler(w->device, samp, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    w->samplers = ns;
    w->samplers_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    vkDestroySampler(w->device, samp, NULL);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "sampler handle space exhausted", out_cap);
  }
  vk_sampler_t *s = &w->samplers[idx];
  memset(s, 0, sizeof(*s));
  s->active = true;
  s->handle = handle;
  s->client_id = req->client_id;
  s->sampler = samp;
  s->desc = sd;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

static bool handle_destroy_sampler(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_sampler_t *s = find_sampler(w, req->handle, req->client_id);
  if (!s) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown sampler handle", out_cap);
  destroy_sampler_slot(w, s);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

static bool map_stencil_desc(const struct kmtl_stencil_desc *in, VkStencilOpState *out) {
  VkCompareOp cmp;
  VkStencilOp sfail, dfail, pass;
  if (!kido_vk_map_compare_op(in->stencil_compare_function, &cmp) ||
      !kido_vk_map_stencil_op(in->stencil_failure_operation, &sfail) ||
      !kido_vk_map_stencil_op(in->depth_failure_operation, &dfail) ||
      !kido_vk_map_stencil_op(in->depth_stencil_pass_operation, &pass)) {
    return false;
  }
  *out = (VkStencilOpState){
      .failOp = sfail,
      .passOp = pass,
      .depthFailOp = dfail,
      .compareOp = cmp,
      .compareMask = in->read_mask,
      .writeMask = in->write_mask,
      .reference = 0,
  };
  return true;
}

static bool handle_create_depth_stencil(worker_t *w,
                                        const struct kmtl_req_hdr *req,
                                        const uint8_t *in_payload,
                                        uint32_t in_len,
                                        uint32_t out_cap) {
  if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if (w->max_ds_per_client > 0 && count_client_depth_stencils(w, req->client_id) >= w->max_ds_per_client) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "depth-stencil state limit reached", out_cap);
  }
  if (in_len != sizeof(struct kmtl_depth_stencil_desc)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid depth-stencil descriptor size", out_cap);
  }
  struct kmtl_depth_stencil_desc dsd;
  memcpy(&dsd, in_payload, sizeof(dsd));

  VkCompareOp dcmp;
  if (!kido_vk_map_compare_op(dsd.depth_compare_function, &dcmp)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid depth compare function", out_cap);
  }
  VkStencilOpState front = {
      .failOp = VK_STENCIL_OP_KEEP,
      .passOp = VK_STENCIL_OP_KEEP,
      .depthFailOp = VK_STENCIL_OP_KEEP,
      .compareOp = VK_COMPARE_OP_ALWAYS,
      .compareMask = 0xFFFFFFFFu,
      .writeMask = 0xFFFFFFFFu,
  };
  VkStencilOpState back = front;
  if (dsd.has_front_stencil && !map_stencil_desc(&dsd.front_stencil, &front)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid front stencil descriptor", out_cap);
  }
  if (dsd.has_back_stencil && !map_stencil_desc(&dsd.back_stencil, &back)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid back stencil descriptor", out_cap);
  }

  size_t idx = w->depth_stencils_cap;
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (!w->depth_stencils[i].active) { idx = i; break; }
  }
  if (idx == w->depth_stencils_cap) {
    size_t ncap = 0u;
    vk_depth_stencil_t *nd = (vk_depth_stencil_t *)safe_grow_array(
        w->depth_stencils, w->depth_stencils_cap, 32u, sizeof(*nd), &ncap, true);
    if (!nd) return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    w->depth_stencils = nd;
    w->depth_stencils_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "depth-stencil handle space exhausted", out_cap);
  }
  vk_depth_stencil_t *d = &w->depth_stencils[idx];
  memset(d, 0, sizeof(*d));
  d->active = true;
  d->handle = handle;
  d->client_id = req->client_id;
  d->depth_compare = dcmp;
  d->depth_write = (dsd.depth_write_enabled != 0u);
  d->depth_test = d->depth_write || (dcmp != VK_COMPARE_OP_ALWAYS);
  d->stencil_test = (dsd.has_front_stencil != 0u) || (dsd.has_back_stencil != 0u);
  d->front = front;
  d->back = back;
  d->desc = dsd;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

static bool handle_destroy_depth_stencil(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_depth_stencil_t *d = find_depth_stencil(w, req->handle, req->client_id);
  if (!d) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown depth-stencil handle", out_cap);
  destroy_depth_stencil_slot(d);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

static bool create_stage_dsl(worker_t *w,
                             const kido_spv_info_t *spv,
                             uint32_t target_set,
                             VkShaderStageFlags stage_flags,
                             VkDescriptorSetLayout *out_dsl) {
  VkDescriptorSetLayoutBinding bindings[KMTL_VK_MAX_SPV_BINDINGS];
  uint32_t nb = 0;
  if (spv) {
    for (uint32_t i = 0; i < spv->num_bindings && nb < KMTL_VK_MAX_SPV_BINDINGS; i++) {
      if (spv->bindings[i].set != target_set) continue;
      /* Deduplicate identical binding indices cleanly. */
      bool dup = false;
      for (uint32_t j = 0; j < nb; j++) {
        if (bindings[j].binding == spv->bindings[i].binding) { dup = true; break; }
      }
      if (dup) continue;
      bindings[nb++] = (VkDescriptorSetLayoutBinding){
          .binding = spv->bindings[i].binding,
          .descriptorType = spv->bindings[i].desc_type,
          .descriptorCount = 1,
          .stageFlags = stage_flags,
      };
    }
  }
  VkDescriptorSetLayoutCreateInfo dslci = {
      .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
      .bindingCount = nb,
      .pBindings = nb ? bindings : NULL,
  };
  return vkCreateDescriptorSetLayout(w->device, &dslci, NULL, out_dsl) == VK_SUCCESS;
}

static bool handle_create_render_pipeline(worker_t *w,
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

  if (!create_stage_dsl(w, &tmp.vtx_spv, 0u, VK_SHADER_STAGE_VERTEX_BIT, &tmp.ds_layouts[0]) ||
      !create_stage_dsl(w, tmp.has_frag ? &tmp.frag_spv : NULL, 1u, VK_SHADER_STAGE_FRAGMENT_BIT, &tmp.ds_layouts[1])) {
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

static bool handle_destroy_render_pipeline(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_render_pipeline_t *rp = find_render_pipeline(w, req->handle, req->client_id);
  if (!rp) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown render pipeline handle", out_cap);
  destroy_render_pipeline_slot(w, rp);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

static bool alloc_swapchain_texture(worker_t *w,
                                    uint32_t client_id,
                                    uint32_t width,
                                    uint32_t height,
                                    uint32_t mtl_pf,
                                    bool framebuffer_only,
                                    uint64_t *out_handle) {
  if (!w || !out_handle) return false;
  kido_vk_pixfmt_t pf;
  if (!kido_vk_map_pixel_format(mtl_pf, w->fallback_d32s8, &pf) || pf.is_depth || pf.is_stencil ||
      pf.is_compressed || pf.is_ycbcr_2p) {
    return false;
  }
  VkFormatProperties fp;
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, pf.vk_format, &fp);
  VkFormatFeatureFlags feats = fp.optimalTilingFeatures;
  if ((feats & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT) == 0u ||
      (feats & VK_FORMAT_FEATURE_TRANSFER_SRC_BIT) == 0u) {
    return false;
  }
  VkImageUsageFlags vk_usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT |
                               VK_IMAGE_USAGE_TRANSFER_DST_BIT;
  if (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT) vk_usage |= VK_IMAGE_USAGE_SAMPLED_BIT;
  if (!framebuffer_only && (feats & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT)) {
    vk_usage |= VK_IMAGE_USAGE_STORAGE_BIT;
  }
  VkImageCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
      .imageType = VK_IMAGE_TYPE_2D,
      .format = pf.vk_format,
      .extent = {width, height, 1u},
      .mipLevels = 1u,
      .arrayLayers = 1u,
      .samples = VK_SAMPLE_COUNT_1_BIT,
      .tiling = VK_IMAGE_TILING_OPTIMAL,
      .usage = vk_usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
      .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
  };
  VkImage img = VK_NULL_HANDLE;
  if (vkCreateImage(w->device, &ici, NULL, &img) != VK_SUCCESS) return false;
  VkMemoryRequirements mr;
  vkGetImageMemoryRequirements(w->device, img, &mr);
  if (!vram_budget_allows(w, mr.size)) {
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
  int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mtype < 0) mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, 0);
  if (mtype < 0) {
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
  if (vkBindImageMemory(w->device, img, mem, 0) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
  vk_image_backing_t *bk = calloc(1, sizeof(*bk));
  if (!bk) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
  bk->ref_count = 1u;
  bk->image = img;
  bk->memory = mem;
  bk->vk_format = pf.vk_format;
  bk->aspect_mask = VK_IMAGE_ASPECT_COLOR_BIT;
  bk->width = width;
  bk->height = height;
  bk->depth = 1u;
  bk->mip_levels = 1u;
  bk->array_layers = 1u;
  bk->sample_count = 1u;
  bk->allocated_bytes = mr.size;
  for (uint32_t m = 0; m < 16u; m++) bk->mip_layouts[m] = VK_IMAGE_LAYOUT_UNDEFINED;
  w->tex_vram_bytes += mr.size;
  if (!zero_clear_image_backing(w, bk, &pf, VK_IMAGE_TYPE_2D, vk_usage)) {
    backing_release(w, bk);
    return false;
  }

  VkImageViewCreateInfo ivci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
      .image = bk->image,
      .viewType = VK_IMAGE_VIEW_TYPE_2D,
      .format = pf.vk_format,
      .components = {VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
                     VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY},
      .subresourceRange = {
          .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
          .baseMipLevel = 0u,
          .levelCount = 1u,
          .baseArrayLayer = 0u,
          .layerCount = 1u,
      },
  };
  VkImageView view = VK_NULL_HANDLE;
  if (vkCreateImageView(w->device, &ivci, NULL, &view) != VK_SUCCESS) {
    backing_release(w, bk);
    return false;
  }

  size_t idx = w->textures_cap;
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (!w->textures[i].active) { idx = i; break; }
  }
  if (idx == w->textures_cap) {
    size_t ncap = 0u;
    vk_texture_t *nt = (vk_texture_t *)safe_grow_array(w->textures, w->textures_cap, 64u, sizeof(*nt), &ncap, true);
    if (!nt) {
      vkDestroyImageView(w->device, view, NULL);
      backing_release(w, bk);
      return false;
    }
    w->textures = nt;
    w->textures_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    vkDestroyImageView(w->device, view, NULL);
    backing_release(w, bk);
    return false;
  }
  vk_texture_t *t = &w->textures[idx];
  memset(t, 0, sizeof(*t));
  t->active = true;
  t->handle = handle;
  t->client_id = client_id;
  t->backing = bk;
  t->sample_view = view;
  t->attach_view = view;
  t->mtl_texture_type = 2u; /* MTLTextureType2D */
  t->mtl_pixel_format = mtl_pf;
  t->pixfmt = pf;
  t->width = width;
  t->height = height;
  t->depth = 1u;
  t->mip_levels = 1u;
  t->array_length = 1u;
  t->total_slices = 1u;
  t->sample_count = 1u;
  t->storage_mode = framebuffer_only ? KMTL_STORAGE_MODE_PRIVATE : KMTL_STORAGE_MODE_SHARED;
  t->usage = framebuffer_only ? 0x5u : 0x7u;
  t->view_type = VK_IMAGE_VIEW_TYPE_2D;
  t->swizzle = ivci.components;
  t->can_linear_blit = (feats & VK_FORMAT_FEATURE_BLIT_SRC_BIT) &&
                       (feats & VK_FORMAT_FEATURE_BLIT_DST_BIT) &&
                       (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT);
  t->desc.texture_type = 2u;
  t->desc.pixel_format = mtl_pf;
  t->desc.width = width;
  t->desc.height = height;
  t->desc.depth = 1u;
  t->desc.mipmap_level_count = 1u;
  t->desc.sample_count = 1u;
  t->desc.array_length = 1u;
  t->desc.storage_mode = t->storage_mode;
  t->desc.usage = t->usage;
  *out_handle = handle;
  return true;
}

static bool alloc_swapchain_textures(worker_t *w,
                                     uint32_t client_id,
                                     uint32_t width,
                                     uint32_t height,
                                     uint32_t mtl_pf,
                                     uint32_t count,
                                     bool framebuffer_only,
                                     uint64_t *handles_out) {
  uint32_t created = 0u;
  for (uint32_t i = 0; i < count; i++) {
    if (!alloc_swapchain_texture(w, client_id, width, height, mtl_pf, framebuffer_only, &handles_out[i])) {
      for (uint32_t j = 0; j < created; j++) {
        surface_drop_tex_cb(handles_out[j], w);
        handles_out[j] = 0u;
      }
      return false;
    }
    created++;
  }
  return true;
}

static void fill_surface_info(const worker_t *w, const kmtl_surface_t *s, struct kmtl_surface_info *out) {
  memset(out, 0, sizeof(*out));
  out->width = s ? s->width : w->display.default_width;
  out->height = s ? s->height : w->display.default_height;
  out->window_width = w->display.default_width;
  out->window_height = w->display.default_height;
  out->scale_milli = 1000u;
  out->pixel_format = s ? s->pixel_format : MTL_FMT_BGRA8_UNORM;
  out->drawable_count = s ? s->drawable_count : KMTL_SURFACE_DEFAULT_DRAWABLES;
  out->state_flags = 0u;
}

static bool handle_display_rpc(worker_t *w,
                               const struct kmtl_req_hdr *req,
                               const uint8_t *in_payload,
                               uint32_t in_len,
                               uint32_t out_cap) {
  if (!w->display.enabled || !w->has_graphics) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "display presentation not supported on worker", out_cap);
  }
  if (!has_client(w, req->client_id)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  }
  if (!w->surfaces_init) {
    if (!kmtl_surface_table_init(&w->surfaces, NULL)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "surface table init failed", out_cap);
    }
    kmtl_surface_table_set_quota(&w->surfaces, KMTL_MAX_SURFACES_PER_CLIENT);
    w->surfaces_init = true;
  }
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }

  switch (req->opcode) {
  case KMTL_OP_CREATE_SURFACE: {
    if (in_len != sizeof(struct kmtl_surface_desc)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid surface descriptor size", out_cap);
    }
    struct kmtl_surface_desc sd;
    memcpy(&sd, in_payload, sizeof(sd));
    uint32_t sw = sd.width ? sd.width : w->display.default_width;
    uint32_t sh = sd.height ? sd.height : w->display.default_height;
    uint32_t pf = sd.pixel_format ? sd.pixel_format : MTL_FMT_BGRA8_UNORM;
    uint32_t dc = kmtl_surface_clamp_drawable_count(sd.drawable_count);
    bool fb_only = (sd.flags & KMTL_SURFACE_FLAG_FRAMEBUFFER_ONLY) != 0u;
    bool disp_sync = (sd.flags & KMTL_SURFACE_FLAG_DISPLAY_SYNC) != 0u;
    if (sw == 0u || sh == 0u || sw > KMTL_SURFACE_MAX_DIM || sh > KMTL_SURFACE_MAX_DIM ||
        !kmtl_surface_valid_pixel_format(pf)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid surface parameters", out_cap);
    }
    if (kmtl_surface_count_client(&w->surfaces, req->client_id) >= KMTL_MAX_SURFACES_PER_CLIENT) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "surface limit reached", out_cap);
    }
    uint64_t shandle = 0u;
    if (!alloc_handle(w, false, &shandle)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "surface handle space exhausted", out_cap);
    }
    uint64_t tex_handles[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
    if (!alloc_swapchain_textures(w, req->client_id, sw, sh, pf, dc, fb_only, tex_handles)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed creating swapchain textures", out_cap);
    }
    kmtl_surface_t *s = kmtl_surface_create(&w->surfaces, shandle, req->client_id, sw, sh, pf, dc,
                                            fb_only, disp_sync, tex_handles);
    if (!s) {
      for (uint32_t i = 0; i < dc; i++) surface_drop_tex_cb(tex_handles[i], w);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed registering display surface", out_cap);
    }
    struct kmtl_surface_info info;
    fill_surface_info(w, s, &info);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = shandle;
    resp.arg0 = ((uint64_t)sw & 0xFFFFFFFFULL) | (((uint64_t)sh & 0xFFFFFFFFULL) << 32);
    resp.arg1 = dc;
    return send_resp(w->sock_fd, resp, &info, (uint32_t)sizeof(info), out_cap);
  }

  case KMTL_OP_DESTROY_SURFACE: {
    uint64_t old_tex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
    uint32_t old_cnt = 0u;
    if (!kmtl_surface_destroy(&w->surfaces, req->handle, req->client_id, old_tex, &old_cnt)) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown surface handle", out_cap);
    }
    for (uint32_t i = 0; i < old_cnt; i++) surface_drop_tex_cb(old_tex[i], w);
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0u, out_cap);
  }

  case KMTL_OP_CONFIGURE_SURFACE: {
    kmtl_surface_t *s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    if (!s) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown surface handle", out_cap);
    if (in_len != sizeof(struct kmtl_surface_desc)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid surface descriptor size", out_cap);
    }
    struct kmtl_surface_desc sd;
    memcpy(&sd, in_payload, sizeof(sd));
    if ((sd.flags & KMTL_SURFACE_FLAG_QUERY_ONLY) == 0u) {
      uint32_t nw = sd.width ? sd.width : s->width;
      uint32_t nh = sd.height ? sd.height : s->height;
      uint32_t npf = sd.pixel_format ? sd.pixel_format : s->pixel_format;
      uint32_t ndc = sd.drawable_count ? kmtl_surface_clamp_drawable_count(sd.drawable_count) : s->drawable_count;
      bool nfb = (sd.flags & KMTL_SURFACE_FLAG_FRAMEBUFFER_ONLY) != 0u;
      bool nsync = (sd.flags & KMTL_SURFACE_FLAG_DISPLAY_SYNC) != 0u;
      bool rebuild = (nw != s->width || nh != s->height || npf != s->pixel_format ||
                      ndc != s->drawable_count || nfb != s->framebuffer_only);
      if (rebuild) {
        uint64_t new_tex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
        uint64_t old_tex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
        uint32_t old_cnt = 0u;
        if (!alloc_swapchain_textures(w, req->client_id, nw, nh, npf, ndc, nfb, new_tex)) {
          return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed rebuilding swapchain textures", out_cap);
        }
        if (!kmtl_surface_reconfigure(s, nw, nh, npf, ndc, nfb, nsync, new_tex, old_tex, &old_cnt)) {
          for (uint32_t i = 0; i < ndc; i++) surface_drop_tex_cb(new_tex[i], w);
          return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid surface reconfigure", out_cap);
        }
        for (uint32_t i = 0; i < old_cnt; i++) surface_drop_tex_cb(old_tex[i], w);
      } else {
        (void)kmtl_surface_reconfigure(s, nw, nh, npf, ndc, nfb, nsync, NULL, NULL, NULL);
      }
    }
    struct kmtl_surface_info info;
    fill_surface_info(w, s, &info);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = s->handle;
    return send_resp(w->sock_fd, resp, &info, (uint32_t)sizeof(info), out_cap);
  }

  case KMTL_OP_ACQUIRE_DRAWABLE: {
    kmtl_surface_t *s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    if (!s) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown surface handle", out_cap);
    uint32_t sidx = 0u;
    uint64_t did = 0u;
    uint64_t tex_h = 0u;
    if (!kmtl_surface_acquire(s, &sidx, &did, &tex_h)) {
      if (w->slots_in_flight > 0 && kmtl_surface_has_presenting(s)) {
        if (!retire_oldest_slot(w, NULL)) {
          send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
          return false;
        }
        s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
        if (!s || !kmtl_surface_acquire(s, &sidx, &did, &tex_h)) {
          return send_err(w->sock_fd, KMTL_ERR_BUSY, "no free swapchain drawable available", out_cap);
        }
      } else {
        return send_err(w->sock_fd, KMTL_ERR_BUSY, "no free swapchain drawable available", out_cap);
      }
    }
    struct kmtl_drawable_info dinfo = {
        .drawable_id = did,
        .texture_handle = tex_h,
        .width = s->width,
        .height = s->height,
        .pixel_format = s->pixel_format,
        .state_flags = 0u,
    };
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = did;
    resp.arg0 = tex_h;
    resp.arg1 = ((uint64_t)s->width & 0xFFFFFFFFULL) | (((uint64_t)s->height & 0xFFFFFFFFULL) << 32);
    return send_resp(w->sock_fd, resp, &dinfo, (uint32_t)sizeof(dinfo), out_cap);
  }

  case KMTL_OP_PRESENT_DRAWABLE: {
    kmtl_surface_t *s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    if (!s) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown surface handle", out_cap);
    if (in_len != sizeof(struct kmtl_present_req)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid present request size", out_cap);
    }
    struct kmtl_present_req pr;
    memcpy(&pr, in_payload, sizeof(pr));
    if ((pr.flags & KMTL_PRESENT_FLAG_DISCARD) != 0u) {
      if (!kmtl_surface_discard(s, pr.drawable_id)) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid drawable_id for discard", out_cap);
      }
      struct kmtl_resp_hdr resp = {0};
      return send_resp(w->sock_fd, resp, NULL, 0u, out_cap);
    }
    uint32_t sidx = 0u;
    uint32_t sgen = 0u;
    uint64_t tex_h = 0u;
    if (!kmtl_surface_begin_present(s, pr.drawable_id, &sidx, &tex_h, &sgen)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid drawable_id for present", out_cap);
    }
    if (w->slots_in_flight > 0 && !drain_all_inflight(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    vk_texture_t *tx = find_texture(w, tex_h, req->client_id);
    if (tx && tx->backing && w->display.map_base && tx->width > 0u && tx->height > 0u &&
        tx->pixfmt.block_bytes > 0u) {
      uint64_t stage_bpp = tx->pixfmt.is_xr10 ? 8ULL : (uint64_t)tx->pixfmt.block_bytes;
      uint32_t wire_pf = tx->pixfmt.is_xr10 ? MTL_FMT_RGBA16_FLOAT : tx->mtl_pixel_format;
      uint64_t row_bytes = (uint64_t)tx->width * stage_bpp;
      uint64_t total_bytes = row_bytes * (uint64_t)tx->height;
      if (total_bytes > 0ULL && total_bytes <= (uint64_t)w->display.max_slot_bytes) {
        VkBuffer xbuf = w->xfer_staging_buf;
        VkDeviceMemory xmem = VK_NULL_HANDLE;
        uint8_t *xptr = w->xfer_staging_ptr;
        bool owned = false;
        if (total_bytes > w->slot_staging_bytes) {
          uint64_t tmp_alloc = align_up(total_bytes, 4096u);
          void *mapped = NULL;
          if (tmp_alloc > 0ULL && alloc_host_visible_vk_buffer(w, tmp_alloc, &xbuf, &xmem, &mapped)) {
            xptr = (uint8_t *)mapped;
            owned = true;
          } else {
            xptr = NULL;
          }
        }
        if (xptr) {
          VkCommandBuffer cb = w->aux_cmd_buf;
          vkResetCommandBuffer(cb, 0);
          VkCommandBufferBeginInfo cbbi = {
              .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
              .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
          };
          if (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS) {
            cmd_transition_image(w, cb, tx->backing, 0u, 1u, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
            VkBufferImageCopy reg = {
                .imageSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
                .imageExtent = {tx->width, tx->height, 1u},
            };
            vkCmdCopyImageToBuffer(cb, tx->backing->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, xbuf, 1u, &reg);
            cmd_transition_image(w, cb, tx->backing, 0u, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
            if (submit_oneshot_sync_cmd(w, cb, w->aux_fence)) {
              (void)kido_vk_display_publish(&w->display, tx->width, tx->height, wire_pf,
                                            (uint32_t)row_bytes, xptr, (size_t)total_bytes,
                                            monotonic_ns() / 1000ULL);
            }
          }
          if (owned) {
            vkUnmapMemory(w->device, xmem);
            vkDestroyBuffer(w->device, xbuf, NULL);
            vkFreeMemory(w->device, xmem, NULL);
          }
        }
      }
    }
    if (s) {
      (void)kmtl_surface_finish_present(s, sidx, sgen);
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0u, out_cap);
  }

  default:
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "unsupported display opcode", out_cap);
  }
}

#include "vk_checkpoint_impl.h"

static bool handle_rpc(worker_t *w,
                       uint8_t frame_kind,
                       const struct kmtl_req_hdr *req,
                       const uint8_t *in_payload,
                       uint32_t in_len,
                       uint32_t out_cap,
                       int *passed_fd) {
  w->cur_rpc_client_id = (frame_kind == KMTL_FRAME_GUEST_RPC) ? req->client_id : 0u;
  if (frame_kind == KMTL_FRAME_VMM_RESET) {
    if (!reset_all(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "GPU reset failed", out_cap);
      return false;
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }
  if (frame_kind == KMTL_FRAME_CHECKPOINT) {
    return handle_vmm_checkpoint(w, req, out_cap);
  }
  if (frame_kind == KMTL_FRAME_RESTORE) {
    return handle_vmm_restore(w, req, in_payload, in_len, out_cap);
  }
  if (frame_kind == KMTL_FRAME_CHECKPOINT_FD) {
    return handle_vmm_checkpoint_fd(w, req, out_cap, passed_fd);
  }
  if (frame_kind == KMTL_FRAME_RESTORE_FD) {
    return handle_vmm_restore_fd(w, req, out_cap, passed_fd);
  }
  if (frame_kind != KMTL_FRAME_GUEST_RPC && frame_kind != KMTL_FRAME_GUEST_RPC_PREFLUSHED) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "unknown frame kind", out_cap);
  }
  if (req->magic != KMTL_MAGIC || req->version != KMTL_PROTO_VERSION) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "bad magic or protocol version", out_cap);
  }
  if (frame_kind == KMTL_FRAME_GUEST_RPC_PREFLUSHED && req->opcode != KMTL_OP_COMMIT_COMMAND_BUFFER) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "preflushed frame only valid for commit", out_cap);
  }

  switch (req->opcode) {
  case KMTL_OP_GET_DEVICE_INFO: {
    struct kmtl_device_info info;
    memset(&info, 0, sizeof(info));
    snprintf(info.name, sizeof(info.name), "%.116s (Vulkan)", w->props.deviceName);
    info.registry_id = ((uint64_t)w->props.vendorID << 32) | (uint64_t)w->props.deviceID;
    uint64_t max_buf = w->props.limits.maxStorageBufferRange;
    if (max_buf == 0 || max_buf > w->shm_size) max_buf = w->shm_size;
    info.max_buffer_length = max_buf;
    info.recommended_max_working_set_size = w->shm_size;
    info.shm_aperture_bytes = w->shm_size;
    uint32_t sg_req = (1u << 0) | (1u << 2) | (1u << 4); /* basic + arithmetic + shuffle */
    info.gpu_family_mask = KMTL_FAM_COMMON1 | KMTL_FAM_COMMON2 | KMTL_FAM_COMMON3;
    if ((w->subgroup_ops & sg_req) == sg_req) {
      info.gpu_family_mask |= KMTL_FAM_METAL3;
    }
    info.max_threads_per_threadgroup[0] = w->props.limits.maxComputeWorkGroupSize[0];
    info.max_threads_per_threadgroup[1] = w->props.limits.maxComputeWorkGroupSize[1];
    info.max_threads_per_threadgroup[2] = w->props.limits.maxComputeWorkGroupSize[2];
    info.max_threadgroup_memory_length = w->props.limits.maxComputeSharedMemorySize;
    info.host_page_size = w->host_page_size;
    bool has_air2 = kido_air2_available();
    info.flags = KMTL_FEAT_UNIFIED_MEMORY
                 | (has_air2 ? KMTL_FEAT_NATIVE_METALLIB : 0u)
                 | ((has_air2 && (w->has_coop_matrix_fp16_8x8 || w->has_coop_matrix_fp32_8x8))
                        ? KMTL_FEAT_SIMDGROUP_MATRIX
                        : 0u)
                 | (w->has_bf16 ? KMTL_FEAT_BFLOAT16 : 0u)
                 | (w->vmm_dma_coherent ? KMTL_FEAT_DMA_COHERENT : 0u)
                 | (w->has_graphics ? KMTL_FEAT_GRAPHICS : 0u)
                 | ((w->display.enabled && w->has_graphics) ? KMTL_FEAT_DISPLAY : 0u)
                 | ((has_air2 && w->has_raytracing) ? KMTL_FEAT_RAYTRACING : 0u)
                 | ((w->shm_base && w->shm_size >= KMTL_DARWIN_PAGE_SIZE)
                        ? KMTL_FEAT_COMPLETION_PAGE
                        : 0u);
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, &info, (uint32_t)sizeof(info), out_cap);
  }

  case KMTL_OP_GET_COMPLETION_PAGE: {
    vk_client_t *c = find_client(w, req->client_id);
    if (!c) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    if (!w->shm_base) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "shared memory unavailable", out_cap);
    if (c->comp_len > 0) {
      struct kmtl_resp_hdr resp = {0};
      resp.status = KMTL_OK;
      resp.handle = c->comp_slot_count;
      resp.arg0 = c->comp_shm_off;
      resp.arg1 = c->comp_len;
      return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
    }
    uint64_t page_len = align_up(w->host_page_size, KMTL_DARWIN_PAGE_SIZE);
    uint32_t max_by_len = (uint32_t)(page_len / sizeof(struct kmtl_queue_completion));
    uint32_t slot_count = max_by_len < KMTL_MAX_COMPLETION_SLOTS ? max_by_len : KMTL_MAX_COMPLETION_SLOTS;
    if (page_len == 0 || slot_count == 0 || page_len > w->shm_size) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "invalid completion page size", out_cap);
    }
    if ((w->used_bytes > w->shm_size - page_len || !vram_budget_allows(w, page_len)) &&
        w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (w->used_bytes > w->shm_size - page_len || !vram_budget_allows(w, page_len)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU memory quota exhausted", out_cap);
    }
    uint64_t comp_off = 0;
    if (!kmtl_shm_alloc(&w->shm_alloc, page_len, &comp_off)) {
      if (w->slots_in_flight > 0 && !drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
      if (!kmtl_shm_alloc(&w->shm_alloc, page_len, &comp_off)) {
        return send_err(w->sock_fd, KMTL_ERR_NOSPC, "GPU SHM aperture full", out_cap);
      }
    }
    memset(w->shm_base + comp_off, 0, (size_t)page_len);
    w->used_bytes += page_len;
    c->comp_shm_off = comp_off;
    c->comp_len = page_len;
    c->comp_slot_count = slot_count;
    c->comp_used_mask = 0;
    memset(c->comp_slot_gen, 0, sizeof(c->comp_slot_gen));

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = slot_count;
    resp.arg0 = comp_off;
    resp.arg1 = page_len;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CLIENT_OPEN: {
    if (req->client_id == 0) return send_err(w->sock_fd, KMTL_ERR_INVAL, "client_id must be non-zero", out_cap);
    if (has_client(w, req->client_id)) {
      if (!close_client(w, req->client_id, false)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    bool quota_hit = false;
    vk_client_t *slot = alloc_client_slot(w, req->client_id, &quota_hit);
    if (!slot) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM,
                      quota_hit ? "client limit reached" : "host OOM allocating client slot", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CLIENT_CLOSE: {
    if (!close_client(w, req->client_id, false)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CREATE_BUFFER: {
    if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    if (!poll_retire_completed(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    if (w->max_buffers_per_client > 0) {
      if (count_client_buffers(w, req->client_id) >= w->max_buffers_per_client && w->slots_in_flight > 0) {
        if (!drain_all_inflight(w)) {
          send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
          return false;
        }
      }
      if (count_client_buffers(w, req->client_id) >= w->max_buffers_per_client) {
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "buffer handle limit reached", out_cap);
      }
    }
    uint64_t req_len = req->arg0 ? req->arg0 : 1;
    uint64_t aligned_len = align_up(req_len, w->host_page_size);
    if (aligned_len == 0 || aligned_len > w->shm_size || aligned_len > w->props.limits.maxStorageBufferRange) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "buffer exceeds GPU memory limit", out_cap);
    }
    uint64_t buf_align = w->host_page_size;
    if (w->buf_tier == KMTL_BUF_TIER_HOST_PTR) {
      uint64_t hp_a = host_ptr_eff_align(w);
      if (hp_a > buf_align) buf_align = hp_a;
    }
    uint64_t shm_len = align_up(aligned_len, buf_align);
    if (shm_len == 0 || shm_len > w->shm_size) shm_len = aligned_len;
    bool can_zero_copy = (w->buf_tier != KMTL_BUF_TIER_STAGING);
    if (w->buf_extra_pad > 0 && can_zero_copy && w->buf_extra_pad < w->shm_size &&
        aligned_len <= w->shm_size - w->buf_extra_pad) {
      uint64_t padded = align_up(aligned_len + w->buf_extra_pad, buf_align);
      if (padded != 0 && padded <= w->shm_size) {
        shm_len = padded;
      }
    }
    if ((w->used_bytes > w->shm_size - shm_len || !vram_budget_allows(w, shm_len)) &&
        w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (w->used_bytes > w->shm_size - shm_len || !vram_budget_allows(w, shm_len)) {
      if (shm_len > aligned_len && w->used_bytes <= w->shm_size - aligned_len &&
          vram_budget_allows(w, aligned_len)) {
        shm_len = aligned_len;
      } else {
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU memory quota exhausted", out_cap);
      }
    }
    uint64_t shm_off = 0;
    bool alloc_ok = kmtl_shm_alloc(&w->shm_alloc, shm_len, &shm_off);
    if (!alloc_ok && w->slots_in_flight > 0) {
      /* Reclaim SHM pinned by pending-destroy buffers from in-flight command buffers. */
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
      alloc_ok = kmtl_shm_alloc(&w->shm_alloc, shm_len, &shm_off);
    }
    if (!alloc_ok) {
      if (shm_len > aligned_len && w->used_bytes <= w->shm_size - aligned_len &&
          kmtl_shm_alloc(&w->shm_alloc, aligned_len, &shm_off)) {
        shm_len = aligned_len;
      } else {
        return send_err(w->sock_fd, KMTL_ERR_NOSPC, "GPU SHM aperture full or fragmented", out_cap);
      }
    }

    if (w->shm_base) memset(w->shm_base + shm_off, 0, (size_t)shm_len);

    VkBuffer buf = VK_NULL_HANDLE;
    VkDeviceMemory mem = VK_NULL_HANDLE;
    void *mapped = NULL;
    int dmabuf_fd = -1;
    /* Strictly honor the probed w->buf_tier; never upgrade to an unprobed zero-copy path. */
    bool is_dmabuf = false;
    bool is_host_ptr = false;
    if (w->buf_tier == KMTL_BUF_TIER_DMABUF) {
      uint64_t need_shm_len = 0;
      is_dmabuf = try_alloc_dmabuf_vk_buffer(w, shm_off, aligned_len, shm_len, &buf, &mem,
                                             &dmabuf_fd, &need_shm_len);
      if (!is_dmabuf && need_shm_len > shm_len) {
        /* Driver required more tail padding than pre-probed (e.g. Broadcom v3dv +256B TMU pad).
           First try re-allocating a contiguous padded SHM range; if SHM is tight, fall back to
           UDMABUF_CREATE_LIST with an isolated zero guard memfd so exact page multiples stay zero-copy. */
        if (need_shm_len <= w->shm_size && w->used_bytes <= w->shm_size - need_shm_len &&
            vram_budget_allows(w, need_shm_len)) {
          kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
          uint64_t retry_off = 0;
          if (kmtl_shm_alloc(&w->shm_alloc, need_shm_len, &retry_off)) {
            shm_off = retry_off;
            shm_len = need_shm_len;
            if (w->shm_base) memset(w->shm_base + shm_off, 0, (size_t)shm_len);
          } else {
            /* Reclaim original slice if padded re-alloc fragmented. */
            if (!kmtl_shm_alloc(&w->shm_alloc, shm_len, &shm_off)) {
              return send_err(w->sock_fd, KMTL_ERR_NOSPC, "GPU SHM aperture fragmented", out_cap);
            }
          }
        }
        is_dmabuf = try_alloc_dmabuf_vk_buffer(w, shm_off, aligned_len, shm_len, &buf, &mem,
                                               &dmabuf_fd, NULL);
      }
    } else if (w->buf_tier == KMTL_BUF_TIER_HOST_PTR) {
      is_host_ptr = try_alloc_host_ptr_vk_buffer(w, shm_off, aligned_len, shm_len, &buf, &mem);
    }
    if (!is_dmabuf && !is_host_ptr) {
      if (!alloc_host_visible_vk_buffer(w, aligned_len, &buf, &mem, &mapped)) {
        kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "Vulkan buffer allocation failed", out_cap);
      }
    }
#if defined(__aarch64__)
    else if (!w->dma_coherent && w->shm_base) {
      /* Host memset(0) does not mark KVM Stage-2 dirty pages; publish zeroed pages to PoC once. */
      arm64_flush_poc_parallel(w, w->shm_base + shm_off, (size_t)shm_len, true);
    }
#endif
    if (!w->logged_buf_mode) {
      w->logged_buf_mode = true;
      fprintf(stderr, "kido-vk-worker: buffer mode = %s (dma_coherent=%d)\n",
              is_dmabuf      ? "ZERO-COPY udmabuf + VK_EXT_external_memory_dma_buf"
              : is_host_ptr  ? "ZERO-COPY VK_EXT_external_memory_host"
                             : "HOST_VISIBLE | HOST_COHERENT sync",
              w->dma_coherent ? 1 : 0);
    }

    size_t idx = w->buffers_cap;
    for (size_t i = 0; i < w->buffers_cap; i++) {
      if (!w->buffers[i].active) { idx = i; break; }
    }
    if (idx == w->buffers_cap) {
      size_t ncap = 0u;
      vk_buffer_t *nb = (vk_buffer_t *)safe_grow_array(w->buffers, w->buffers_cap, 64u, sizeof(*nb), &ncap, true);
      if (!nb) {
        if (mapped) vkUnmapMemory(w->device, mem);
        vkDestroyBuffer(w->device, buf, NULL);
        vkFreeMemory(w->device, mem, NULL);
        if (dmabuf_fd >= 0) close(dmabuf_fd);
        kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
      }
      for (size_t k = w->buffers_cap; k < ncap; k++) nb[k].dmabuf_fd = -1;
      w->buffers = nb;
      w->buffers_cap = ncap;
    }

    uint64_t handle = 0u;
    if (!alloc_handle(w, true, &handle)) {
      if (mapped) vkUnmapMemory(w->device, mem);
      vkDestroyBuffer(w->device, buf, NULL);
      vkFreeMemory(w->device, mem, NULL);
      if (dmabuf_fd >= 0) close(dmabuf_fd);
      kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "buffer handle space exhausted", out_cap);
    }
    vk_buffer_t *slot = &w->buffers[idx];
    slot->active = true;
    slot->pending_destroy = false;
    slot->handle = handle;
    slot->client_id = req->client_id;
    slot->resource_options = req->arg1;
    slot->shm_offset = shm_off;
    slot->shm_len = shm_len;
    slot->aligned_len = aligned_len;
    slot->requested_len = req_len;
    slot->is_dmabuf = is_dmabuf;
    slot->is_host_ptr = is_host_ptr;
    slot->dmabuf_fd = dmabuf_fd;
    slot->inflight_refs = 0;
    slot->inflight_write_refs = 0;
    slot->buffer = buf;
    slot->memory = mem;
    slot->mapped = mapped;
    w->used_bytes += shm_len;

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = handle;
    resp.arg0 = shm_off;
    resp.arg1 = aligned_len;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_DESTROY_BUFFER: {
    vk_buffer_t *b = find_buffer(w, req->handle, req->client_id);
    if (!b) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown buffer handle", out_cap);
    destroy_buffer_slot(w, b);
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CREATE_LIBRARY_SOURCE: {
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

  case KMTL_OP_CREATE_LIBRARY_DATA: {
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

  case KMTL_OP_DESTROY_LIBRARY: {
    vk_library_t *l = find_library(w, req->handle, req->client_id);
    if (!l) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown library handle", out_cap);
    destroy_library_slot(w, l);
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CREATE_FUNCTION: {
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

  case KMTL_OP_DESTROY_FUNCTION: {
    vk_function_t *f = find_function(w, req->handle, req->client_id);
    if (!f) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown function handle", out_cap);
    destroy_function_slot(w, f);
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CREATE_COMPUTE_PIPELINE: {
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

  case KMTL_OP_DESTROY_PIPELINE: {
    vk_pipeline_t *p = find_pipeline(w, req->handle, req->client_id);
    if (!p) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown pipeline handle", out_cap);
    destroy_pipeline_slot(w, p);
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CREATE_QUEUE: {
    vk_client_t *c = find_client(w, req->client_id);
    if (!c) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    if (w->max_queues_per_client > 0 && count_client_queues(w, req->client_id) >= w->max_queues_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "queue limit reached", out_cap);
    }
    size_t idx = w->queues_cap;
    for (size_t i = 0; i < w->queues_cap; i++) {
      if (!w->queues[i].active) { idx = i; break; }
    }
    if (idx == w->queues_cap) {
      size_t ncap = 0u;
      vk_queue_t *nq = (vk_queue_t *)safe_grow_array(w->queues, w->queues_cap, 32u, sizeof(*nq), &ncap, true);
      if (!nq) return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
      w->queues = nq;
      w->queues_cap = ncap;
    }
    uint64_t handle = 0u;
    if (!alloc_handle(w, false, &handle)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "queue handle space exhausted", out_cap);
    }
    vk_queue_t *q = &w->queues[idx];
    memset(q, 0, sizeof(*q));
    q->active = true;
    q->handle = handle;
    q->client_id = req->client_id;

    uint32_t comp_slot_idx = 0;
    uint32_t comp_gen = 0;
    if (c->comp_len > 0 && c->comp_slot_count > 0 && w->shm_base) {
      uint64_t free_mask = ~c->comp_used_mask;
      if (free_mask != 0) {
        uint32_t sidx = (uint32_t)__builtin_ctzll(free_mask);
        if (sidx < c->comp_slot_count && sidx < KMTL_MAX_COMPLETION_SLOTS) {
          c->comp_used_mask |= (1ULL << sidx);
          uint32_t gen = ++c->comp_slot_gen[sidx];
          if (gen == 0) gen = ++c->comp_slot_gen[sidx];
          struct kmtl_queue_completion *cslot =
              ((struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off)) + sidx;
          __atomic_store_n(&cslot->generation, 0u, __ATOMIC_RELEASE);
          __atomic_store_n(&cslot->completed_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->scheduled_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->last_error, KMTL_OK, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->gpu_start_ns, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->gpu_end_ns, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->error_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->generation, gen, __ATOMIC_RELEASE);
          comp_slot_idx = sidx + 1u;
          comp_gen = gen;
          q->comp_slot_idx = comp_slot_idx;
          q->comp_gen = comp_gen;
        }
      }
    }

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = handle;
    resp.arg0 = comp_slot_idx;
    resp.arg1 = comp_gen;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_DESTROY_QUEUE: {
    vk_queue_t *q = find_queue(w, req->handle, req->client_id);
    if (!q) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown queue handle", out_cap);
    if (q->completed_seq < q->submitted_seq || (w->deferred_flush_count > 0 && w->slots_in_flight > 0)) {
      if (!retire_up_to_queue_seq(w, q, q->submitted_seq)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "GPU command buffer failed while destroying queue", out_cap);
        return false;
      }
    }
    release_queue_comp_slot(w, q, KMTL_ERR_IO);
    memset(q, 0, sizeof(*q));
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_COMMIT_COMMAND_BUFFER:
    return handle_commit(w, req, in_payload, in_len, out_cap, frame_kind == KMTL_FRAME_GUEST_RPC_PREFLUSHED);

  case KMTL_OP_WAIT_QUEUE: {
    vk_queue_t *q = find_queue(w, req->handle, req->client_id);
    if (!has_client(w, req->client_id) || !q) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown queue handle", out_cap);
    }
    uint64_t target = req->arg0 ? req->arg0 : q->submitted_seq;
    if (target > q->submitted_seq) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "wait sequence exceeds submitted command buffers", out_cap);
    }
    if ((target > 0 && q->completed_seq < target) || (w->deferred_flush_count > 0 && w->slots_in_flight > 0)) {
      if (!retire_up_to_queue_seq(w, q, target)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "vkWaitForFences failed or timed out", out_cap);
        return false;
      }
    }
    if (!flush_gpu_dirty_buffers(w, req->client_id)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "vkWaitForFences failed or timed out", out_cap);
      return false;
    }
    publish_all_pending_completions(w);
    if (q->last_error != 0) {
      int32_t err = q->last_error;
      q->last_error = 0;
      return send_err(w->sock_fd, err, "asynchronous command buffer execution failed", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    vk_seq_timing_t t = q->timings[target & 63u];
    if (target > 0 && t.seq == target) {
      resp.arg0 = t.gpu_start_ns;
      resp.arg1 = t.gpu_end_ns;
    } else {
      resp.arg0 = q->last_start_ns;
      resp.arg1 = q->last_end_ns;
    }
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CREATE_TEXTURE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_texture(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_TEXTURE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_texture(w, req, out_cap);

  case KMTL_OP_TEXTURE_REPLACE_REGION:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_texture_transfer(w, req, in_payload, in_len, out_cap, true);

  case KMTL_OP_TEXTURE_GET_BYTES:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_texture_transfer(w, req, in_payload, in_len, out_cap, false);

  case KMTL_OP_CREATE_SAMPLER:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_sampler(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_SAMPLER:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_sampler(w, req, out_cap);

  case KMTL_OP_CREATE_DEPTH_STENCIL:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_depth_stencil(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_DEPTH_STENCIL:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_depth_stencil(w, req, out_cap);

  case KMTL_OP_CREATE_RENDER_PIPELINE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_render_pipeline(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_RENDER_PIPELINE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_render_pipeline(w, req, out_cap);

  case KMTL_OP_CREATE_SURFACE:
  case KMTL_OP_DESTROY_SURFACE:
  case KMTL_OP_CONFIGURE_SURFACE:
  case KMTL_OP_ACQUIRE_DRAWABLE:
  case KMTL_OP_PRESENT_DRAWABLE:
    return handle_display_rpc(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_GET_ACCEL_BUILD_SIZES: {
    if (!find_client(w, req->client_id)) {
      return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    }
    if (!w->has_raytracing) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "hardware raytracing unsupported on this GPU", out_cap);
    }
    if (!in_payload || in_len < sizeof(struct kmtl_accel_build_desc)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated accel build size request", out_cap);
    }
    struct kmtl_accel_build_desc desc;
    memcpy(&desc, in_payload, sizeof(desc));
    const struct kmtl_accel_tri_geom *geoms = NULL;
    struct kmtl_accel_tri_geom geom_copy[KMTL_MAX_AS_GEOMETRIES];
    if (desc.kind == KMTL_AS_KIND_BOTTOM) {
      if (desc.geometry_count == 0u || desc.geometry_count > KMTL_MAX_AS_GEOMETRIES ||
          in_len - sizeof(desc) < (size_t)desc.geometry_count * sizeof(struct kmtl_accel_tri_geom)) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid BLAS geometry array", out_cap);
      }
      memcpy(geom_copy, in_payload + sizeof(desc),
             (size_t)desc.geometry_count * sizeof(struct kmtl_accel_tri_geom));
      geoms = geom_copy;
    }
    struct kmtl_accel_sizes out_sizes;
    if (!vk_rt_get_build_sizes(w->device, &w->rt_fn, &w->rt_limits, &desc, geoms, &out_sizes)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "failed to compute accel struct build sizes", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, &out_sizes, (uint32_t)sizeof(out_sizes), out_cap);
  }

  case KMTL_OP_CREATE_ACCEL_STRUCT: {
    if (!find_client(w, req->client_id)) {
      return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    }
    if (!w->has_raytracing) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "hardware raytracing unsupported on this GPU", out_cap);
    }
    if (!poll_retire_completed(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    if (count_client_accel_structs(w, req->client_id) >= KMTL_MAX_ACCEL_STRUCTS_PER_CLIENT) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "acceleration structure limit reached", out_cap);
    }
    uint64_t req_size = req->arg0;
    uint32_t kind = (uint32_t)req->arg1;
    if (req_size == 0u || kind > KMTL_AS_KIND_GENERIC) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid accel struct size or kind", out_cap);
    }
    if (!vram_budget_allows(w, req_size)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU VRAM budget exhausted", out_cap);
    }
    vk_accel_struct_t as_tmp;
    if (!vk_rt_create_accel_struct(w->device, &w->mem_props, &w->rt_fn, req_size, kind, &as_tmp)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to allocate acceleration structure", out_cap);
    }
    uint64_t handle = 0u;
    if (!alloc_handle(w, false, &handle)) {
      vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &as_tmp);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "handle space exhausted", out_cap);
    }
    as_tmp.handle = handle;
    as_tmp.client_id = req->client_id;

    size_t idx = w->accel_structs_cap;
    for (size_t i = 0; i < w->accel_structs_cap; i++) {
      if (!w->accel_structs[i].active) { idx = i; break; }
    }
    if (idx == w->accel_structs_cap) {
      size_t ncap = 0u;
      vk_accel_struct_t *na = (vk_accel_struct_t *)safe_grow_array(
          w->accel_structs, w->accel_structs_cap, 32u, sizeof(*na), &ncap, true);
      if (!na) {
        vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &as_tmp);
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
      }
      w->accel_structs = na;
      w->accel_structs_cap = ncap;
    }
    w->accel_structs[idx] = as_tmp;
    struct kmtl_resp_hdr resp = {0};
    resp.handle = handle;
    resp.arg0 = as_tmp.dev_addr;
    resp.arg1 = as_tmp.size;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_DESTROY_ACCEL_STRUCT: {
    if (!find_client(w, req->client_id)) {
      return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    }
    if (!w->has_raytracing) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "hardware raytracing unsupported on this GPU", out_cap);
    }
    ptrdiff_t idx = find_accel_struct_idx(w, req->handle, req->client_id);
    if (idx < 0) {
      return send_err(w->sock_fd, KMTL_ERR_INVALID_HANDLE, "unknown acceleration structure handle", out_cap);
    }
    if (w->accel_structs[idx].inflight_refs > 0u) {
      w->accel_structs[idx].pending_destroy = true;
    } else {
      vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &w->accel_structs[idx]);
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  default:
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "unsupported opcode", out_cap);
  }
}

static uint8_t *mmap_aligned_shm(int fd, uint64_t bytes, uint64_t align) {
  if (align > 4096u && (align & (align - 1u)) == 0 && bytes <= SIZE_MAX - align) {
    size_t reserve = (size_t)bytes + (size_t)align;
    void *raw = mmap(NULL, reserve, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw != MAP_FAILED) {
      uintptr_t base = ((uintptr_t)raw + (uintptr_t)(align - 1u)) & ~(uintptr_t)(align - 1u);
      void *mapped = mmap((void *)base, (size_t)bytes, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_FIXED, fd, 0);
      if (mapped != MAP_FAILED) {
        size_t head = (size_t)(base - (uintptr_t)raw);
        if (head > 0) munmap(raw, head);
        size_t tail = reserve - head - (size_t)bytes;
        if (tail > 0) munmap((uint8_t *)mapped + bytes, tail);
        (void)madvise(mapped, (size_t)bytes, MADV_NOHUGEPAGE);
        return (uint8_t *)mapped;
      }
      munmap(raw, reserve);
    }
  }
  void *p = mmap(NULL, (size_t)bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (p == MAP_FAILED) return NULL;
  (void)madvise(p, (size_t)bytes, MADV_NOHUGEPAGE);
  return (uint8_t *)p;
}

static bool selftest_gpu_heuristics(void) {
  VkPhysicalDeviceProperties p;
  VkPhysicalDeviceMemoryProperties mp;

  /* Integrated Apple Silicon UMA GPU (15 GiB UMA, 256 max inv) */
  memset(&p, 0, sizeof(p));
  memset(&mp, 0, sizeof(mp));
  p.vendorID = PCI_VID_APPLE;
  p.deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
  p.limits.maxComputeWorkGroupInvocations = 256u;
  mp.memoryHeapCount = 1;
  mp.memoryHeaps[0].size = 15ULL << 30;
  mp.memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  if (vk_is_small_gpu(&p, &mp)) return false;

  /* Desktop-class integrated GPU (non-Apple, 8 GiB VRAM, 256 max inv) */
  p.vendorID = 0x1002u;
  mp.memoryHeaps[0].size = 8ULL << 30;
  if (vk_is_small_gpu(&p, &mp)) return false;

  /* Broadcom V3D 7.1.10.2 (embedded UMA): must remain small_gpu=true */
  p.vendorID = PCI_VID_BROADCOM;
  p.limits.maxComputeWorkGroupInvocations = 256u;
  mp.memoryHeaps[0].size = 4ULL << 30;
  if (!vk_is_small_gpu(&p, &mp)) return false;

  /* Tiny embedded SBC GPU (< 4 GiB VRAM, 256 max inv): must remain small_gpu=true */
  p.vendorID = 0x13b5u;
  mp.memoryHeaps[0].size = 1ULL << 30;
  if (!vk_is_small_gpu(&p, &mp)) return false;

  /* Discrete GPU with 256 max inv: small_gpu=false */
  p.deviceType = VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU;
  if (vk_is_small_gpu(&p, &mp)) return false;

  /* UMA DMA coherency probe gating */
  const VkMemoryPropertyFlags uma_coh =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  const VkMemoryPropertyFlags v3d_wc =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  if (!vk_should_probe_dma_coherency(FW_DMA_COH_UNKNOWN, uma_coh, NULL, true)) return false;
  if (vk_should_probe_dma_coherency(FW_DMA_COH_UNKNOWN, v3d_wc, NULL, true)) return false;
  if (vk_should_probe_dma_coherency(FW_DMA_COH_NO, uma_coh, NULL, true)) return false;
  if (!vk_should_probe_dma_coherency(FW_DMA_COH_YES, v3d_wc, NULL, true)) return false;
  if (vk_should_probe_dma_coherency(FW_DMA_COH_YES, uma_coh, "0", true)) return false;
  if (!vk_should_probe_dma_coherency(FW_DMA_COH_NO, v3d_wc, "1", true)) return false;

  /* VK_EXT_external_memory_host memory type selection (ARM64 HOST_CACHED fallback) */
  VkPhysicalDeviceMemoryProperties hmp;
  memset(&hmp, 0, sizeof(hmp));
  hmp.memoryTypeCount = 3;
  hmp.memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
  hmp.memoryTypes[1].propertyFlags =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  hmp.memoryTypes[2].propertyFlags =
      VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  /* Mali-G720 style mask exposing only memType[1] (no HOST_COHERENT): accepted on ARM64, rejected otherwise. */
  if (select_host_ptr_memory_type(&hmp, (1u << 1), true) != 1) return false;
  if (select_host_ptr_memory_type(&hmp, (1u << 1), false) != -1) return false;
  /* When HOST_COHERENT is available, prefer it over HOST_CACHED fallback. */
  if (select_host_ptr_memory_type(&hmp, (1u << 1) | (1u << 2), true) != 2) return false;
  /* Non-visible / non-cached type is always rejected. */
  if (select_host_ptr_memory_type(&hmp, (1u << 0), true) != -1) return false;
  return true;
}

static bool selftest_uncapped_structures(void) {
  if (KMTL_MAX_SHM_BYTES != (16ULL << 40)) return false;

  /* 1. Dynamic client table > 256 clients + configurable quota enforcement. */
  worker_t tw;
  memset(&tw, 0, sizeof(tw));
  for (uint32_t i = 1; i <= 320u; i++) {
    bool qhit = false;
    if (!alloc_client_slot(&tw, i, &qhit) || qhit) {
      free(tw.clients);
      return false;
    }
  }
  if (tw.active_clients != 320u || tw.clients_cap < 320u) {
    free(tw.clients);
    return false;
  }
  for (uint32_t i = 1; i <= 320u; i++) {
    if (!find_client(&tw, i)) {
      free(tw.clients);
      return false;
    }
  }
  tw.max_clients = 320u;
  bool qhit = false;
  if (alloc_client_slot(&tw, 321u, &qhit) != NULL || !qhit) {
    free(tw.clients);
    return false;
  }
  free(tw.clients);
  tw.clients = NULL;

  /* 2. Dynamic touched_bufs (>256), used_* (>256), deferred_pipes (>256), deferred_views (>128). */
  vk_cmd_slot_t ts;
  memset(&ts, 0, sizeof(ts));
  for (size_t i = 0; i < 512u; i++) {
    size_t pos = 0;
    if (!slot_push_touched_buf(&ts, i, (i & 1u) != 0, &pos) || pos != i) return false;
    if (!slot_push_size(&ts.used_pso_idx, &ts.n_used_psos, &ts.cap_used_psos, i)) return false;
    if (!slot_push_size(&ts.used_tex_idx, &ts.n_used_texs, &ts.cap_used_texs, i)) return false;
    if (!slot_push_size(&ts.used_samp_idx, &ts.n_used_samps, &ts.cap_used_samps, i)) return false;
    if (!slot_push_size(&ts.used_rpso_idx, &ts.n_used_rpsos, &ts.cap_used_rpsos, i)) return false;
  }
  for (size_t i = 0; i < 300u; i++) {
    if (!slot_push_deferred_pipe(&ts, VK_NULL_HANDLE)) return false;
    if (!slot_push_deferred_view(&ts, VK_NULL_HANDLE)) return false;
  }
  if (ts.n_touched != 512u || ts.n_used_psos != 512u || ts.n_deferred_pipes != 300u ||
      ts.n_deferred_views != 300u) {
    return false;
  }
  free(ts.touched_idx);
  free(ts.touched_written);
  free(ts.used_pso_idx);
  free(ts.used_tex_idx);
  free(ts.used_samp_idx);
  free(ts.used_rpso_idx);
  free(ts.deferred_pipes);
  free(ts.deferred_views);

  /* 3. Dynamic PSO specs (>16) and RPSO variants (>16). */
  vk_pipeline_t tp;
  memset(&tp, 0, sizeof(tp));
  for (uint32_t i = 1; i <= 40u; i++) {
    if (!pso_push_spec(&tp, i, 1u, 1u, VK_NULL_HANDLE)) { free(tp.specs); return false; }
  }
  bool pso_ok = (tp.num_specs == 40u && tp.specs[39].tx == 40u);
  free(tp.specs);
  if (!pso_ok) return false;

  vk_render_pipeline_t trp;
  memset(&trp, 0, sizeof(trp));
  for (uint32_t i = 0; i < 32u; i++) {
    if (!rpso_push_variant(&trp, i, i & 1u, (i >> 1) & 1u, false, VK_NULL_HANDLE)) {
      free(trp.variants);
      return false;
    }
  }
  bool rpso_ok = (trp.num_variants == 32u && trp.variants[31].topo_class == 31u);
  free(trp.variants);
  if (!rpso_ok) return false;

  /* 4. Dynamic inflight ring wrap-around & growth > 4. */
  memset(&tw, 0, sizeof(tw));
  vk_cmd_slot_t dummy[32];
  memset(dummy, 0, sizeof(dummy));
  if (!inflight_reserve(&tw, 4u)) return false;
  for (size_t i = 0; i < 4u; i++) inflight_push(&tw, &dummy[i]);
  if (inflight_pop(&tw) != &dummy[0] || inflight_pop(&tw) != &dummy[1]) {
    free(tw.inflight);
    return false;
  }
  for (size_t i = 4u; i < 20u; i++) {
    if (!inflight_reserve(&tw, tw.slots_in_flight + 1u)) { free(tw.inflight); return false; }
    inflight_push(&tw, &dummy[i]);
  }
  bool ring_ok = (tw.slots_in_flight == 18u);
  for (size_t i = 2u; i < 20u && ring_ok; i++) {
    if (inflight_pop(&tw) != &dummy[i]) ring_ok = false;
  }
  free(tw.inflight);
  return ring_ok && tw.slots_in_flight == 0u;
}

static void init_worker_default_quotas(worker_t *w) {
  w->max_inflight_cmds = KMTL_DEF_MAX_INFLIGHT_CMDS;
  w->max_clients = KMTL_DEF_MAX_CLIENTS;
  w->max_buffers_per_client = KMTL_DEF_MAX_BUFFERS_PER_CLIENT;
  w->max_libs_per_client = KMTL_DEF_MAX_LIBS_PER_CLIENT;
  w->max_fns_per_client = KMTL_DEF_MAX_FNS_PER_CLIENT;
  w->max_psos_per_client = KMTL_DEF_MAX_PSOS_PER_CLIENT;
  w->max_queues_per_client = KMTL_DEF_MAX_QUEUES_PER_CLIENT;
  w->max_textures_per_client = KMTL_DEF_MAX_TEXTURES_PER_CLIENT;
  w->max_samplers_per_client = KMTL_DEF_MAX_SAMPLERS_PER_CLIENT;
  w->max_ds_per_client = KMTL_DEF_MAX_DS_PER_CLIENT;
  w->max_rpsos_per_client = KMTL_DEF_MAX_RPSOS_PER_CLIENT;
  w->max_pso_specs = KMTL_DEF_MAX_PSO_SPECS;
  w->max_rpc_bytes = KMTL_DEF_MAX_RPC_BYTES;
  w->max_shm_bytes = KMTL_DEF_MAX_SHM_BYTES;
  w->max_vram_bytes = KMTL_DEF_MAX_VRAM_BYTES;
  w->drain_timeout_ms = KMTL_DEF_DRAIN_MS;
  w->fence_timeout_ms = KMTL_DEF_FENCE_MS;
  w->compile_timeout_ms = KMTL_DEF_COMPILE_MS;
}

static int run_selftest(void) {
  if (!selftest_gpu_heuristics()) {
    fprintf(stderr, "selftest: UMA coherency / small_gpu heuristics failed\n");
    return 1;
  }
  printf("selftest: UMA coherency + small_gpu heuristics PASS\n");
  if (!selftest_uncapped_structures()) {
    fprintf(stderr, "selftest: uncapped dynamic data structures failed\n");
    return 1;
  }
  printf("selftest: uncapped dynamic vectors/clients/specs/ring PASS\n");
  worker_t w;
  memset(&w, 0, sizeof(w));
  w.sock_fd = -1;
  w.udmabuf_fd = -1;
  init_worker_default_quotas(&w);
  w.host_page_size = KMTL_DARWIN_PAGE_SIZE;
  w.shm_size = 16u * 1024u * 1024u;
  w.shm_fd = memfd_create("kido-vk-selftest", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (w.shm_fd < 0 || ftruncate(w.shm_fd, (off_t)w.shm_size) != 0) {
    perror("memfd_create");
    return 1;
  }
  fcntl(w.shm_fd, F_ADD_SEALS, F_SEAL_SHRINK);
  w.shm_base = mmap_aligned_shm(w.shm_fd, w.shm_size, 65536u);
  if (!w.shm_base) {
    perror("mmap");
    return 1;
  }
  if (!vk_init(&w)) return 1;

  const char *zc_str = (w.buf_tier == KMTL_BUF_TIER_DMABUF)     ? "YES (dmabuf)"
                       : (w.buf_tier == KMTL_BUF_TIER_HOST_PTR) ? "YES (host_ptr)"
                                                                : "NO (staging)";
  printf("selftest: GPU=%s zero_copy=%s dma_coherent=%s timestamps=%s init_slots=%zu small_gpu=%d chunk_disp=%u pad=%llu\n",
         w.props.deviceName, zc_str,
         w.dma_coherent ? "YES" : "NO",
         w.has_timestamps ? "YES" : "NO",
         w.all_slots_len,
         w.small_gpu ? 1 : 0,
         w.max_chunk_dispatches,
         (unsigned long long)w.buf_extra_pad);

  /* Verify dynamic command slot growth (> 8 initial / > 4 old cap) and chained VkDescriptorPool (> 2048 sets). */
  {
    vk_cmd_slot_t *held[12] = {0};
    for (size_t i = 0; i < 12u; i++) {
      held[i] = cmd_slot_acquire(&w);
      if (!held[i]) {
        fprintf(stderr, "selftest: dynamic cmd_slot_acquire failed at %zu\n", i);
        return 1;
      }
    }
    if (w.all_slots_len < 12u) {
      fprintf(stderr, "selftest: expected >=12 dynamic slots, got %zu\n", w.all_slots_len);
      return 1;
    }
    VkDescriptorSetLayoutBinding bnd = {
        .binding = 0,
        .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .descriptorCount = 1,
        .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    };
    VkDescriptorSetLayoutCreateInfo dslci = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
        .bindingCount = 1,
        .pBindings = &bnd,
    };
    VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
    if (vkCreateDescriptorSetLayout(w.device, &dslci, NULL, &dsl) != VK_SUCCESS) {
      fprintf(stderr, "selftest: vkCreateDescriptorSetLayout failed\n");
      return 1;
    }
    for (uint32_t i = 0; i < VK_POOL_MAX_SETS + 128u; i++) {
      VkDescriptorSet ds = VK_NULL_HANDLE;
      if (!slot_alloc_desc_set(&w, held[0], dsl, &ds)) {
        fprintf(stderr, "selftest: chained descriptor pool alloc failed at %u\n", i);
        vkDestroyDescriptorSetLayout(w.device, dsl, NULL);
        return 1;
      }
    }
    if (held[0]->n_desc_pools < 2u) {
      fprintf(stderr, "selftest: expected >=2 chained desc pools, got %zu\n", held[0]->n_desc_pools);
      vkDestroyDescriptorSetLayout(w.device, dsl, NULL);
      return 1;
    }
    slot_reset_desc_pools(&w, held[0]);
    vkDestroyDescriptorSetLayout(w.device, dsl, NULL);
    for (size_t i = 0; i < 12u; i++) cmd_slot_release_idle(&w, held[i]);
    cmd_slot_trim_idle(&w, KMTL_INIT_CMD_SLOTS);
    printf("selftest: dynamic >4 cmd slots (12) + chained VkDescriptorPool (%u sets) PASS\n",
           VK_POOL_MAX_SETS + 128u);
  }

  if (w.buf_tier == KMTL_BUF_TIER_DMABUF) {
    /* Verify exact page-multiple buffers (64 KiB and 1 MiB) stay 100% zero-copy udmabuf
       even when shm_len == buf_len (exercises UDMABUF_CREATE_LIST guard tail on v3dv). */
    const uint64_t test_lens[2] = {65536u, 1048576u};
    for (size_t i = 0; i < 2; i++) {
      VkBuffer tb = VK_NULL_HANDLE;
      VkDeviceMemory tm = VK_NULL_HANDLE;
      int tfd = -1;
      if (!try_alloc_dmabuf_vk_buffer(&w, 0, test_lens[i], test_lens[i], &tb, &tm, &tfd, NULL)) {
        fprintf(stderr, "selftest: exact-page zero-copy udmabuf failed for %llu B\n",
                (unsigned long long)test_lens[i]);
        return 1;
      }
      vkDestroyBuffer(w.device, tb, NULL);
      vkFreeMemory(w.device, tm, NULL);
      close(tfd);
    }
    printf("selftest: exact-page udmabuf zero-copy PASS (64 KiB, 1 MiB)\n");
  }

  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "kernel void vadd(device const float *a [[buffer(0)]], device const float *b [[buffer(1)]],\n"
      "                 device float *c [[buffer(2)]], uint id [[thread_position_in_grid]]) {\n"
      "  c[id] = a[id] + b[id];\n"
      "}\n";
  kido_air2_glsl_t tr;
  char err[512];
  if (!kido_air2_available()) {
    printf("selftest: libair2 unavailable; skipping MSL -> SPIR-V test\n");
    vk_destroy_device_objects(&w);
    munmap(w.shm_base, w.shm_size);
    close(w.shm_fd);
    if (w.udmabuf_fd >= 0) close(w.udmabuf_fd);
    return 0;
  }
  air2_target_caps_t caps;
  if (!build_worker_air2_caps(&w, &caps)) {
    fprintf(stderr, "selftest: air2 caps init failed\n");
    return 1;
  }
  kido_air2_session_t sess;
  if (!kido_air2_session_init(&sess)) {
    fprintf(stderr, "selftest: air2 session init failed\n");
    return 1;
  }
  if (!kido_air2_compile_msl_glsl(&sess, msl, strlen(msl), NULL, 0, "vadd", false, &caps, &tr,
                                  err, sizeof(err))) {
    fprintf(stderr, "selftest translate failed: %s\n", err);
    kido_air2_session_destroy(&sess);
    return 1;
  }
  uint32_t *spv = NULL;
  size_t spv_len = 0;
  resolve_executable_in_path("glslangValidator", w.glslang_path, sizeof(w.glslang_path));
  if (!compile_glsl_to_spirv(w.glslang_path, tr.glsl, tr.bytes, KMTL_FN_TYPE_KERNEL, w.compile_timeout_ms,
                             &spv, &spv_len, err, sizeof(err))) {
    fprintf(stderr, "selftest spirv failed: %s\n", err);
    kido_air2_glsl_free(&tr);
    kido_air2_session_destroy(&sess);
    return 1;
  }
  printf("selftest: MSL -> air2 GLSL -> SPIR-V compiled (%zu bytes)\n", spv_len);
  free(spv);
  kido_air2_glsl_free(&tr);
  kido_air2_session_destroy(&sess);
  vk_destroy_device_objects(&w);
  munmap(w.shm_base, w.shm_size);
  close(w.shm_fd);
  if (w.udmabuf_fd >= 0) close(w.udmabuf_fd);
  return 0;
}

static int run_probe(void) {
  VkApplicationInfo app = {
      .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
      .pApplicationName = "kido-vk-worker",
      .applicationVersion = VK_MAKE_VERSION(0, 1, 0),
      .pEngineName = "kido",
      .engineVersion = VK_MAKE_VERSION(0, 1, 0),
      .apiVersion = VK_API_VERSION_1_3,
  };
  VkInstanceCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
      .pApplicationInfo = &app,
  };
  VkInstance instance = VK_NULL_HANDLE;
  if (vkCreateInstance(&ici, NULL, &instance) != VK_SUCCESS || instance == VK_NULL_HANDLE) {
    return 1;
  }

  uint32_t dev_count = 0;
  VkResult vr = vkEnumeratePhysicalDevices(instance, &dev_count, NULL);
  if ((vr != VK_SUCCESS && vr != VK_INCOMPLETE) || dev_count == 0) {
    vkDestroyInstance(instance, NULL);
    return 1;
  }

  VkPhysicalDevice *devs = calloc(dev_count, sizeof(*devs));
  if (!devs) {
    vkDestroyInstance(instance, NULL);
    return 1;
  }

  bool found_compute = false;
  vr = vkEnumeratePhysicalDevices(instance, &dev_count, devs);
  if (vr == VK_SUCCESS || vr == VK_INCOMPLETE) {
    for (uint32_t i = 0; i < dev_count && !found_compute; i++) {
      uint32_t qcount = 0;
      vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qcount, NULL);
      if (qcount == 0) continue;
      VkQueueFamilyProperties *qprops = calloc(qcount, sizeof(*qprops));
      if (!qprops) continue;
      vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qcount, qprops);
      for (uint32_t q = 0; q < qcount; q++) {
        if (qprops[q].queueFlags & VK_QUEUE_COMPUTE_BIT) {
          found_compute = true;
          break;
        }
      }
      free(qprops);
    }
  }

  free(devs);
  vkDestroyInstance(instance, NULL);
  return found_compute ? 0 : 1;
}

static bool wait_for_rpc_or_retire(worker_t *w) {
  while (w->slots_in_flight > 0) {
    if (!poll_retire_completed(w)) return false;
    if (w->slots_in_flight == 0) break;

    struct pollfd pfd = {.fd = w->sock_fd, .events = POLLIN, .revents = 0};
    uint64_t now = monotonic_ns();
    uint64_t age_ns = (now >= w->last_submit_ns) ? (now - w->last_submit_ns) : 0;
    struct timespec ts;
    if (age_ns < 500000ULL) {
      ts.tv_sec = 0;
      ts.tv_nsec = 5000L; /* 5 us tight poll for lockless completion-page wakeup */
    } else if (age_ns < 5000000ULL) {
      ts.tv_sec = 0;
      ts.tv_nsec = 25000L; /* 25 us */
    } else if (age_ns < 25000000ULL) {
      ts.tv_sec = 0;
      ts.tv_nsec = 100000L; /* 100 us */
    } else {
      ts.tv_sec = 0;
      ts.tv_nsec = 1000000L; /* 1 ms */
    }
    int pr = ppoll(&pfd, 1, &ts, NULL);
    if (pr > 0) break;
    if (pr < 0 && errno != EINTR) break;
  }
  return true;
}

static bool match_flag_val(int argc, char **argv, int *idx, const char *flag, const char **out_val) {
  const char *arg = argv[*idx];
  size_t flen = strlen(flag);
  if (strcmp(arg, flag) == 0) {
    if (*idx + 1 >= argc) return false;
    *out_val = argv[++(*idx)];
    return true;
  }
  if (strncmp(arg, flag, flen) == 0 && arg[flen] == '=') {
    *out_val = arg + flen + 1;
    return true;
  }
  return false;
}

static bool parse_u64_arg(const char *s, uint64_t *out) {
  if (!s || s[0] < '0' || s[0] > '9') return false;
  errno = 0;
  char *end = NULL;
  unsigned long long v = strtoull(s, &end, 10);
  if (errno != 0 || !end || *end != '\0') return false;
  *out = (uint64_t)v;
  return true;
}

static bool parse_u32_arg(const char *s, uint32_t *out) {
  uint64_t v = 0;
  if (!parse_u64_arg(s, &v) || v > UINT32_MAX) return false;
  *out = (uint32_t)v;
  return true;
}

static bool parse_fd_arg(const char *s, int *out) {
  if (!s || s[0] < '0' || s[0] > '9') return false;
  errno = 0;
  char *end = NULL;
  long v = strtol(s, &end, 10);
  if (errno != 0 || !end || *end != '\0' || v < 0 || v > INT_MAX) return false;
  *out = (int)v;
  return true;
}

static void print_usage(void) {
  fprintf(stderr,
          "usage: kido-vk-worker --sock-fd FD --shm-fd FD --shm-bytes N [options] | --probe | --selftest\n"
          "options (bounded non-zero defaults; explicit positive overrides capped safely):\n"
          "  --max-inflight-cmds N        --max-clients N             --max-shm-bytes N\n"
          "  --max-vram-bytes N           --max-rpc-bytes N           --max-pso-specs N\n"
          "  --max-buffers-per-client N   --max-libs-per-client N     --max-fns-per-client N\n"
          "  --max-psos-per-client N      --max-queues-per-client N   --max-textures-per-client N\n"
          "  --max-samplers-per-client N  --max-ds-per-client N       --max-rpsos-per-client N\n"
          "  --max-chunk-dispatches N     --max-chunk-workgroups N\n"
          "  --gpu-drain-timeout MS (default 30000 ms)\n"
          "  --gpu-fence-timeout MS (default 10000 ms)\n"
          "  --gpu-compile-timeout MS (default 15000 ms)\n"
          "  --kmst-hmac-key-fd FD (32-byte shared HMAC-SHA256 key for KMST SPIR-V cache)\n"
          "  --headless-display           --display-size WxH\n"
          "  --display-frame-fd FD        --display-notify-fd FD\n"
          "  --unsafe-no-robust-buffer-access (dev-only escape hatch when GPU lacks robustBufferAccess)\n"
          "  --unsafe-trust-unkeyed-kmst-spirv (dev-only: allow unkeyed KMST SPIR-V cache entries)\n");
}

static int parse_hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

static bool init_worker_kmst_hmac_key(worker_t *w, int key_fd) {
  if (key_fd >= 0) {
    uint8_t kbuf[KMST_SHA256_LEN];
    uint8_t extra = 0u;
    bool ok = pread_full(key_fd, kbuf, sizeof(kbuf), 0ULL);
    if (ok) {
      ssize_t tail;
      do {
        tail = pread(key_fd, &extra, 1u, (off_t)sizeof(kbuf));
      } while (tail < 0 && errno == EINTR);
      if (tail != 0) ok = false;
    }
    close(key_fd);
    if (!ok) {
      volatile uint8_t *vp = (volatile uint8_t *)kbuf;
      for (size_t i = 0; i < sizeof(kbuf); i++) vp[i] = 0u;
      return false;
    }
    memcpy(w->kmst_hmac_key, kbuf, sizeof(kbuf));
    volatile uint8_t *vp = (volatile uint8_t *)kbuf;
    for (size_t i = 0; i < sizeof(kbuf); i++) vp[i] = 0u;
    w->kmst_hmac_key_external = true;
    unsetenv("KIDO_KMST_HMAC_KEY");
    return true;
  }
  const char *env_hex = getenv("KIDO_KMST_HMAC_KEY");
  if (env_hex && env_hex[0] != '\0') {
    if (strlen(env_hex) != KMST_SHA256_LEN * 2u) {
      unsetenv("KIDO_KMST_HMAC_KEY");
      return false;
    }
    uint8_t kbuf[KMST_SHA256_LEN];
    for (size_t i = 0; i < KMST_SHA256_LEN; i++) {
      int hi = parse_hex_nibble(env_hex[i * 2u]);
      int lo = parse_hex_nibble(env_hex[i * 2u + 1u]);
      if (hi < 0 || lo < 0) {
        volatile uint8_t *vp = (volatile uint8_t *)kbuf;
        for (size_t j = 0; j < sizeof(kbuf); j++) vp[j] = 0u;
        unsetenv("KIDO_KMST_HMAC_KEY");
        return false;
      }
      kbuf[i] = (uint8_t)((hi << 4) | lo);
    }
    memcpy(w->kmst_hmac_key, kbuf, sizeof(kbuf));
    volatile uint8_t *vp = (volatile uint8_t *)kbuf;
    for (size_t i = 0; i < sizeof(kbuf); i++) vp[i] = 0u;
    w->kmst_hmac_key_external = true;
    /* Scrub key from environment before any sandbox subprocess can be forked. */
    unsetenv("KIDO_KMST_HMAC_KEY");
    return true;
  }
  /* Generate fresh per-process ephemeral 256-bit key so foreign unkeyed caches are never trusted. */
  for (size_t i = 0; i < KMST_SHA256_LEN; i += 8u) {
    uint64_t r = kido_vk_random_u64();
    memcpy(w->kmst_hmac_key + i, &r, 8u);
  }
  w->kmst_hmac_key_external = false;
  return true;
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--air-sandbox") == 0) {
      int sb_fd = -1;
      for (int j = 1; j < argc; j++) {
        if (strcmp(argv[j], "--sandbox-fd") == 0 && j + 1 < argc) {
          if (!parse_fd_arg(argv[++j], &sb_fd)) return 2;
        }
      }
      return run_air_sandbox(sb_fd);
    }
  }

  worker_t w;
  memset(&w, 0, sizeof(w));
  w.sock_fd = -1;
  w.shm_fd = -1;
  w.udmabuf_fd = -1;
  w.air_sb_fd = -1;
  w.air_sb_pid = -1;
  init_worker_default_quotas(&w);

  int sock_fd = -1;
  int shm_fd = -1;
  int kmst_key_fd = -1;
  bool headless_display = false;
  uint32_t display_w = KMTL_DISP_DEF_W;
  uint32_t display_h = KMTL_DISP_DEF_H;
  int display_frame_fd = -1;
  int display_notify_fd = -1;
  uint64_t shm_bytes = 0;
  for (int i = 1; i < argc; i++) {
    const char *val = NULL;
    if (strcmp(argv[i], "--probe") == 0) return run_probe();
    if (strcmp(argv[i], "--selftest") == 0) return run_selftest();
    if (strcmp(argv[i], "--unsafe-no-robust-buffer-access") == 0) {
      w.unsafe_allow_no_robust_buffer_access = true;
    } else if (match_flag_val(argc, argv, &i, "--sock-fd", &val)) {
      if (!parse_fd_arg(val, &sock_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--shm-fd", &val)) {
      if (!parse_fd_arg(val, &shm_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--shm-bytes", &val)) {
      if (!parse_u64_arg(val, &shm_bytes)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-inflight-cmds", &val)) {
      if (!parse_u32_arg(val, &w.max_inflight_cmds) || w.max_inflight_cmds == 0u ||
          w.max_inflight_cmds > KMTL_CAP_MAX_INFLIGHT_CMDS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-clients", &val)) {
      if (!parse_u32_arg(val, &w.max_clients) || w.max_clients == 0u ||
          w.max_clients > KMTL_CAP_MAX_CLIENTS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-buffers-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_buffers_per_client) || w.max_buffers_per_client == 0u ||
          w.max_buffers_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-libs-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_libs_per_client) || w.max_libs_per_client == 0u ||
          w.max_libs_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-fns-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_fns_per_client) || w.max_fns_per_client == 0u ||
          w.max_fns_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-psos-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_psos_per_client) || w.max_psos_per_client == 0u ||
          w.max_psos_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-queues-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_queues_per_client) || w.max_queues_per_client == 0u ||
          w.max_queues_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-textures-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_textures_per_client) || w.max_textures_per_client == 0u ||
          w.max_textures_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-samplers-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_samplers_per_client) || w.max_samplers_per_client == 0u ||
          w.max_samplers_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-ds-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_ds_per_client) || w.max_ds_per_client == 0u ||
          w.max_ds_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-rpsos-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_rpsos_per_client) || w.max_rpsos_per_client == 0u ||
          w.max_rpsos_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-pso-specs", &val)) {
      if (!parse_u32_arg(val, &w.max_pso_specs) || w.max_pso_specs == 0u ||
          w.max_pso_specs > KMTL_CAP_MAX_PSO_SPECS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-rpc-bytes", &val)) {
      if (!parse_u32_arg(val, &w.max_rpc_bytes) || w.max_rpc_bytes == 0u ||
          w.max_rpc_bytes > KMTL_MAX_IN_PAYLOAD) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-chunk-dispatches", &val)) {
      if (!parse_u32_arg(val, &w.cfg_chunk_dispatches)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-chunk-workgroups", &val)) {
      if (!parse_u64_arg(val, &w.cfg_chunk_workgroups)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-shm-bytes", &val)) {
      if (!parse_u64_arg(val, &w.max_shm_bytes) || w.max_shm_bytes == 0ULL ||
          w.max_shm_bytes > KMTL_MAX_SHM_BYTES) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-vram-bytes", &val)) {
      if (!parse_u64_arg(val, &w.max_vram_bytes) || w.max_vram_bytes == 0ULL ||
          w.max_vram_bytes > KMTL_CAP_MAX_VRAM_BYTES) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--gpu-drain-timeout", &val)) {
      if (!parse_u64_arg(val, &w.drain_timeout_ms) || w.drain_timeout_ms == 0ULL ||
          w.drain_timeout_ms > KMTL_CAP_TIMEOUT_MS) { print_usage(); return 2; }
      w.drain_timeout_explicit = true;
    } else if (match_flag_val(argc, argv, &i, "--gpu-fence-timeout", &val)) {
      if (!parse_u64_arg(val, &w.fence_timeout_ms) || w.fence_timeout_ms == 0ULL ||
          w.fence_timeout_ms > KMTL_CAP_TIMEOUT_MS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--gpu-compile-timeout", &val)) {
      if (!parse_u64_arg(val, &w.compile_timeout_ms) || w.compile_timeout_ms == 0ULL ||
          w.compile_timeout_ms > KMTL_CAP_TIMEOUT_MS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--kmst-hmac-key-fd", &val)) {
      if (kmst_key_fd >= 0 || !parse_fd_arg(val, &kmst_key_fd)) { print_usage(); return 2; }
    } else if (strcmp(argv[i], "--headless-display") == 0) {
      headless_display = true;
    } else if (match_flag_val(argc, argv, &i, "--display-size", &val)) {
      if (!kmtl_display_parse_size(val, &display_w, &display_h)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--display-frame-fd", &val)) {
      if (display_frame_fd >= 0 || !parse_fd_arg(val, &display_frame_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--display-notify-fd", &val)) {
      if (display_notify_fd >= 0 || !parse_fd_arg(val, &display_notify_fd)) { print_usage(); return 2; }
    } else if (strcmp(argv[i], "--unsafe-trust-unkeyed-kmst-spirv") == 0) {
      w.unsafe_trust_unkeyed_kmst_spirv = true;
    } else {
      print_usage();
      return 2;
    }
  }
  uint64_t eff_max_shm = KMTL_MAX_SHM_BYTES;
  if (w.max_shm_bytes > 0 && w.max_shm_bytes < eff_max_shm) eff_max_shm = w.max_shm_bytes;
  if (eff_max_shm > (uint64_t)SIZE_MAX) eff_max_shm = (uint64_t)SIZE_MAX;
  if (sock_fd < 0 || shm_fd < 0 || shm_bytes < (64ULL << 20) ||
      shm_bytes > eff_max_shm || (shm_bytes & (KMTL_DARWIN_PAGE_SIZE - 1)) != 0) {
    print_usage();
    return 2;
  }

  /* Ensure sock_fd and shm_fd are never inherited by glslangValidator or AIR sandbox children. */
  fcntl(sock_fd, F_SETFD, FD_CLOEXEC);
  fcntl(shm_fd, F_SETFD, FD_CLOEXEC);
  /* Tighten timer slack so adaptive ppoll retires fences within microseconds. */
  prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0);

  struct stat shm_st;
  if (fstat(shm_fd, &shm_st) != 0 || shm_st.st_size < 0 || (uint64_t)shm_st.st_size < shm_bytes) {
    fprintf(stderr, "kido-vk-worker: shm fd size mismatch\n");
    return 1;
  }

  w.sock_fd = sock_fd;
  w.shm_fd = shm_fd;
  w.shm_size = shm_bytes;
  w.display.frame_fd = -1;
  w.display.notify_fd = -1;
  if (headless_display) {
    if (!kido_vk_display_init(&w.display, display_w, display_h, display_frame_fd, display_notify_fd)) {
      fprintf(stderr, "kido-vk-worker: headless display init failed\n");
      return 2;
    }
  } else {
    if (display_frame_fd >= 0) close(display_frame_fd);
    if (display_notify_fd >= 0) close(display_notify_fd);
  }
  w.host_page_size = (uint32_t)getpagesize();
  if (w.host_page_size < KMTL_DARWIN_PAGE_SIZE) w.host_page_size = KMTL_DARWIN_PAGE_SIZE;
  if (!init_worker_kmst_hmac_key(&w, kmst_key_fd)) {
    fprintf(stderr, "kido-vk-worker: invalid KMST HMAC key\n");
    return 2;
  }
  w.next_handle = 1;
  w.next_buf_handle = 1;
  resolve_self_exe(w.self_exe, sizeof(w.self_exe));
  resolve_executable_in_path("glslangValidator", w.glslang_path, sizeof(w.glslang_path));

  w.shm_base = mmap_aligned_shm(shm_fd, shm_bytes, 65536u);
  if (!w.shm_base) {
    fprintf(stderr, "kido-vk-worker: mmap shm failed: %s\n", strerror(errno));
    return 1;
  }
  if (!kmtl_shm_init(&w.shm_alloc, shm_bytes)) {
    fprintf(stderr, "kido-vk-worker: shm allocator init failed\n");
    return 1;
  }
  if (!vk_init(&w)) {
    return 1;
  }

  for (;;) {
    if (w.slots_in_flight > 0 && !wait_for_rpc_or_retire(&w)) break;
    uint8_t frame_hdr[1 + sizeof(struct kmtl_req_hdr) + 8];
    int passed_fd = -1;
    if (!recv_frame_header(sock_fd, frame_hdr, sizeof(frame_hdr), &passed_fd)) break;
    uint8_t frame_kind = frame_hdr[0];
    if (frame_kind != KMTL_FRAME_CHECKPOINT_FD && frame_kind != KMTL_FRAME_RESTORE_FD && passed_fd >= 0) {
      close(passed_fd);
      passed_fd = -1;
    }
    struct kmtl_req_hdr req;
    uint32_t in_len = 0, out_cap = 0;
    memcpy(&req, frame_hdr + 1, sizeof(req));
    memcpy(&in_len, frame_hdr + 1 + sizeof(req), 4);
    memcpy(&out_cap, frame_hdr + 1 + sizeof(req) + 4, 4);
    uint32_t max_in = (w.max_rpc_bytes > 0u && w.max_rpc_bytes < KMTL_MAX_IN_PAYLOAD)
                          ? w.max_rpc_bytes
                          : KMTL_MAX_IN_PAYLOAD;
    if (in_len > max_in) {
      if (passed_fd >= 0) close(passed_fd);
      fprintf(stderr, "kido-vk-worker: oversized in_len %u (limit %u)\n", in_len, max_in);
      break;
    }
    uint8_t *in_buf = NULL;
    if (in_len > 0) {
      if (!read_full_incremental(sock_fd, in_len, w.drain_timeout_ms, &in_buf)) {
        if (passed_fd >= 0) close(passed_fd);
        break;
      }
    }
    bool ok = handle_rpc(&w, frame_kind, &req, in_buf, in_len, out_cap, &passed_fd);
    free(in_buf);
    if (passed_fd >= 0) close(passed_fd);
    if (!ok) break;
  }

  bool clean_reset = reset_all(&w);
  air_sandbox_kill(&w);
  kido_air2_session_destroy(&w.air_sess);
#if defined(__aarch64__)
  flush_pool_destroy(&w);
#endif
  if (clean_reset) {
    vk_destroy_device_objects(&w);
  }
  if (w.surfaces_init) {
    kmtl_surface_table_destroy(&w.surfaces);
    w.surfaces_init = false;
  }
  kido_vk_display_destroy(&w.display);
  free(w.clients);
  free(w.buffers);
  free(w.libraries);
  free(w.functions);
  free(w.pipelines);
  free(w.queues);
  free(w.textures);
  free(w.samplers);
  free(w.depth_stencils);
  free(w.render_pipelines);
  free(w.accel_structs);
  kmtl_shm_destroy(&w.shm_alloc);
  munmap(w.shm_base, (size_t)w.shm_size);
  if (w.udmabuf_fd >= 0) close(w.udmabuf_fd);
  volatile uint8_t *kp = w.kmst_hmac_key;
  for (size_t i = 0; i < sizeof(w.kmst_hmac_key); i++) kp[i] = 0u;
  close(shm_fd);
  close(sock_fd);
  return 0;
}
