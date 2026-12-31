/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#elif defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "vk_common_gfx_util.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif

#define SPV_MAGIC 0x07230203u
#define SPV_OP_EXTENSION 10u
#define SPV_OP_EXT_INST_IMPORT 11u
#define SPV_OP_MEMORY_MODEL 14u
#define SPV_OP_ENTRY_POINT 15u
#define SPV_OP_CAPABILITY 17u
#define SPV_OP_TYPE_IMAGE 25u
#define SPV_OP_TYPE_SAMPLER 26u
#define SPV_OP_TYPE_SAMPLED_IMAGE 27u
#define SPV_OP_TYPE_STRUCT 30u
#define SPV_OP_TYPE_POINTER 32u
#define SPV_OP_TYPE_FORWARD_POINTER 39u
#define SPV_OP_VARIABLE 59u
#define SPV_OP_DECORATE 71u
#define SPV_OP_MEMBER_DECORATE 72u
#define SPV_OP_DECORATION_GROUP 73u
#define SPV_OP_GROUP_DECORATE 74u
#define SPV_OP_GROUP_MEMBER_DECORATE 75u

#define SPV_EXEC_VERTEX 0u
#define SPV_EXEC_FRAGMENT 4u
#define SPV_EXEC_GLCOMPUTE 5u

#define SPV_ADDR_LOGICAL 0u
#define SPV_MEM_GLSL450 1u
#define SPV_MEM_VULKAN 3u

#define SPV_SC_UNIFORM_CONSTANT 0u
#define SPV_SC_INPUT 1u
#define SPV_SC_UNIFORM 2u
#define SPV_SC_OUTPUT 3u
#define SPV_SC_WORKGROUP 4u
#define SPV_SC_PRIVATE 6u
#define SPV_SC_FUNCTION 7u
#define SPV_SC_PUSH_CONSTANT 9u
#define SPV_SC_IMAGE 11u
#define SPV_SC_STORAGE_BUFFER 12u

#define SPV_DEC_BLOCK 2u
#define SPV_DEC_BUFFER_BLOCK 3u
#define SPV_DEC_NON_WRITABLE 24u
#define SPV_DEC_NON_READABLE 25u
#define SPV_DEC_BINDING 33u
#define SPV_DEC_DESCRIPTOR_SET 34u
#define SPV_DEC_INPUT_ATT_INDEX 43u

#define SPV_CAP_SHADER 1u
#define SPV_CAP_CLIP_DISTANCE 32u
#define SPV_CAP_SAMPLE_RATE_SHADING 35u
#define SPV_CAP_INPUT_ATTACHMENT 40u
#define SPV_CAP_SHADER_LAYER 69u
#define SPV_CAP_STENCIL_EXPORT_EXT 5013u

#define SPV_MAX_TRACKED_IDS 131072u
#define SPV_MAX_PROBE_LEN 1024u


#define SPV_CAP_RAY_QUERY_KHR 4472u
#define SPV_OP_TYPE_ACCEL_STRUCT_KHR 5341u

typedef enum {
  SPV_ID_NONE = 0,
  SPV_ID_EXT_INST,
  SPV_ID_STRUCT,
  SPV_ID_IMAGE,
  SPV_ID_SAMPLER,
  SPV_ID_SAMPLED_IMAGE,
  SPV_ID_ACCEL_STRUCT,
  SPV_ID_POINTER,
  SPV_ID_VARIABLE,
} spv_id_kind_t;

typedef struct {
  uint32_t id;             /* 0 = empty hash slot */
  spv_id_kind_t kind;
  uint32_t type_id;        /* pointee for POINTER, image for SAMPLED_IMAGE, ptr_type for VARIABLE */
  uint32_t storage_class;
  uint32_t dim;            /* for OpTypeImage */
  uint32_t sampled;        /* for OpTypeImage */
  uint32_t member_count;   /* for OpTypeStruct */
  uint64_t member_nw_mask; /* bit i = member i decorated NonWritable (i < 64) */
  bool is_block;
  bool is_buffer_block;
  bool non_writable;
  bool non_readable;
  bool has_set;
  bool has_binding;
  bool has_input_att_idx;
  uint32_t set;
  uint32_t binding;
  uint32_t input_att_idx;
} spv_id_meta_t;

typedef struct {
  spv_id_meta_t *slots;
  size_t cap;   /* power of 2 */
  size_t count;
  uint64_t seed;
} spv_id_map_t;

static inline size_t spv_hash_id(uint64_t seed, uint32_t id) {
  uint64_t x = (uint64_t)id ^ seed;
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  x ^= (x >> 31);
  return (size_t)x;
}

static bool spv_map_grow(spv_id_map_t *m) {
  size_t ncap = m->cap ? m->cap * 2u : 64u;
  if (ncap > SPV_MAX_TRACKED_IDS * 2u || ncap > SIZE_MAX / sizeof(*m->slots)) {
    return false;
  }
  spv_id_meta_t *ns = (spv_id_meta_t *)calloc(ncap, sizeof(*ns));
  if (!ns) return false;
  size_t mask = ncap - 1u;
  for (size_t i = 0; i < m->cap; i++) {
    if (m->slots[i].id == 0u) continue;
    size_t pos = spv_hash_id(m->seed, m->slots[i].id) & mask;
    size_t probes = 0u;
    while (ns[pos].id != 0u) {
      if (++probes > SPV_MAX_PROBE_LEN) {
        free(ns);
        return false;
      }
      pos = (pos + 1u) & mask;
    }
    ns[pos] = m->slots[i];
  }
  free(m->slots);
  m->slots = ns;
  m->cap = ncap;
  return true;
}

static spv_id_meta_t *spv_map_get_or_insert(spv_id_map_t *m, uint32_t id) {
  if (id == 0u) return NULL;
  if (m->cap == 0u || (m->count + 1u) * 2u > m->cap) {
    if (m->count >= SPV_MAX_TRACKED_IDS || !spv_map_grow(m)) return NULL;
  }
  size_t mask = m->cap - 1u;
  size_t pos = spv_hash_id(m->seed, id) & mask;
  size_t probes = 0u;
  while (m->slots[pos].id != 0u) {
    if (m->slots[pos].id == id) return &m->slots[pos];
    if (++probes > SPV_MAX_PROBE_LEN) return NULL;
    pos = (pos + 1u) & mask;
  }
  m->slots[pos].id = id;
  m->count++;
  return &m->slots[pos];
}

static const spv_id_meta_t *spv_map_find(const spv_id_map_t *m, uint32_t id) {
  if (id == 0u || m->cap == 0u) return NULL;
  size_t mask = m->cap - 1u;
  size_t pos = spv_hash_id(m->seed, id) & mask;
  size_t probes = 0u;
  while (m->slots[pos].id != 0u) {
    if (m->slots[pos].id == id) return &m->slots[pos];
    if (++probes > SPV_MAX_PROBE_LEN) return NULL;
    pos = (pos + 1u) & mask;
  }
  return NULL;
}

/* Strict capability allowlist matching features enabled in Vulkan device init. */
static bool spv_is_allowed_capability(uint32_t cap) {
  switch (cap) {
  case 0u:    /* Matrix */
  case 1u:    /* Shader */
  case 9u:    /* Float16 */
  case 11u:   /* Int64 */
  case 22u:   /* Int16 */
  case 25u:   /* ImageGatherExtended */
  case 32u:   /* ClipDistance */
  case 33u:   /* CullDistance */
  case 34u:   /* ImageCubeArray */
  case 35u:   /* SampleRateShading */
  case 36u:   /* ImageRect */
  case 37u:   /* SampledRect */
  case 39u:   /* Int8 */
  case SPV_CAP_INPUT_ATTACHMENT: /* InputAttachment */
  case 42u:   /* MinLod */
  case 43u:   /* Sampled1D */
  case 44u:   /* Image1D */
  case 45u:   /* SampledCubeArray */
  case 48u:   /* ImageMSArray */
  case 49u:   /* StorageImageExtendedFormats */
  case 50u:   /* ImageQuery */
  case 51u:   /* DerivativeControl */
  case 55u:   /* StorageImageReadWithoutFormat */
  case 56u:   /* StorageImageWriteWithoutFormat */
  case 57u:   /* MultiViewport */
  case 61u:   /* GroupNonUniform */
  case 62u:   /* GroupNonUniformVote */
  case 63u:   /* GroupNonUniformArithmetic */
  case 64u:   /* GroupNonUniformBallot */
  case 65u:   /* GroupNonUniformShuffle */
  case 66u:   /* GroupNonUniformShuffleRelative */
  case 67u:   /* GroupNonUniformClustered */
  case 68u:   /* GroupNonUniformQuad */
  case 69u:   /* ShaderLayer */
  case 70u:   /* ShaderViewportIndex */
  case 4427u: /* DrawParameters */
  case 4433u: /* StorageBuffer16BitAccess */
  case 4434u: /* StorageUniform16 */
  case 4435u: /* StoragePushConstant16 */
  case 4436u: /* StorageInputOutput16 */
  case 4448u: /* StorageBuffer8BitAccess */
  case 4449u: /* UniformAndStorageBuffer8BitAccess */
  case 4450u: /* StoragePushConstant8 */
  case 4464u: /* DenormPreserve */
  case 4465u: /* DenormFlushToZero */
  case 4466u: /* SignedZeroInfNanPreserve */
  case SPV_CAP_RAY_QUERY_KHR: /* RayQueryKHR */
  case SPV_CAP_STENCIL_EXPORT_EXT: /* StencilExportEXT */
  case 5116u: /* BFloat16TypeKHR */
  case 5117u: /* BFloat16DotProductKHR */
  case 5118u: /* BFloat16CooperativeMatrixKHR */
  case 5345u: /* VulkanMemoryModel */
  case 5346u: /* VulkanMemoryModelDeviceScope */
  case 5379u: /* DemoteToHelperInvocation */
  case 6019u: /* DotProduct */
  case 6022u: /* CooperativeMatrixKHR */
  case 6025u: /* BitInstructions */
    return true;
  default:
    return false;
  }
}

static bool spv_is_allowed_extension(const char *ext) {
  static const char *const k_allowed[] = {
      "SPV_KHR_storage_buffer_storage_class",
      "SPV_KHR_16bit_storage",
      "SPV_KHR_8bit_storage",
      "SPV_KHR_shader_draw_parameters",
      "SPV_KHR_float_controls",
      "SPV_KHR_vulkan_memory_model",
      "SPV_KHR_cooperative_matrix",
      "SPV_KHR_bfloat16",
      "SPV_KHR_integer_dot_product",
      "SPV_KHR_bit_instructions",
      "SPV_KHR_no_integer_wrap_decoration",
      "SPV_KHR_subgroup_vote",
      "SPV_KHR_subgroup_ballot",
      "SPV_KHR_ray_query",
      "SPV_EXT_demote_to_helper_invocation",
      "SPV_EXT_shader_stencil_export",
  };
  for (size_t i = 0; i < sizeof(k_allowed) / sizeof(k_allowed[0]); i++) {
    if (strcmp(ext, k_allowed[i]) == 0) return true;
  }
  return false;
}

static bool spv_is_allowed_storage_class(uint32_t sc) {
  switch (sc) {
  case SPV_SC_UNIFORM_CONSTANT:
  case SPV_SC_INPUT:
  case SPV_SC_UNIFORM:
  case SPV_SC_OUTPUT:
  case SPV_SC_WORKGROUP:
  case SPV_SC_PRIVATE:
  case SPV_SC_FUNCTION:
  case SPV_SC_PUSH_CONSTANT:
  case SPV_SC_IMAGE:
  case SPV_SC_STORAGE_BUFFER:
    return true;
  default:
    return false;
  }
}

bool kido_spirv_reflect(const uint32_t *words, size_t bytes, kido_spv_info_t *out) {
  if (!out) return false;
  memset(out, 0, sizeof(*out));
  if (!words || bytes < 20u || (bytes & 3u) != 0u || bytes > KIDO_VK_MAX_SPIRV_BYTES) {
    return false;
  }
  if (words[0] != SPV_MAGIC) return false;
  uint32_t ver = words[1];
  uint32_t major = (ver >> 16) & 0xFFu;
  uint32_t minor = (ver >> 8) & 0xFFu;
  if ((ver & 0xFF0000FFu) != 0u || major != 1u || minor > 6u) return false;
  uint32_t bound = words[3];
  if (bound == 0u || bound > 1048576u) return false;
  if (words[4] != 0u) return false;

  spv_id_map_t map = {0};
  map.seed = kido_vk_random_u64();
  size_t n = bytes / 4u;
  size_t i = 5u;
  bool ok = true;
  bool has_shader_cap = false;
  uint32_t mem_model_count = 0u;
  uint32_t entry_count = 0u;

  while (i < n) {
    uint32_t hdr = words[i];
    uint32_t wc = hdr >> 16;
    uint32_t op = hdr & 0xFFFFu;
    if (wc == 0u || wc > n - i) {
      ok = false;
      break;
    }

    switch (op) {
    case SPV_OP_CAPABILITY:
      if (wc != 2u || !spv_is_allowed_capability(words[i + 1u])) {
        ok = false;
      } else if (words[i + 1u] == SPV_CAP_SHADER) {
        has_shader_cap = true;
      } else if (words[i + 1u] == SPV_CAP_RAY_QUERY_KHR) {
        out->uses_ray_query = true;
      } else if (words[i + 1u] == SPV_CAP_CLIP_DISTANCE) {
        out->uses_clip_distance = true;
      } else if (words[i + 1u] == SPV_CAP_SHADER_LAYER) {
        out->uses_shader_layer = true;
      } else if (words[i + 1u] == SPV_CAP_STENCIL_EXPORT_EXT) {
        out->uses_stencil_export = true;
      } else if (words[i + 1u] == SPV_CAP_SAMPLE_RATE_SHADING) {
        out->uses_sample_shading = true;
      } else if (words[i + 1u] == 55u) {
        out->uses_storage_img_read_no_fmt = true;
      } else if (words[i + 1u] == 56u) {
        out->uses_storage_img_write_no_fmt = true;
      }
      break;

    case SPV_OP_EXTENSION: {
      if (wc < 2u) { ok = false; break; }
      const char *ext = (const char *)&words[i + 1u];
      size_t max_bytes = (size_t)(wc - 1u) * 4u;
      if (memchr(ext, '\0', max_bytes) == NULL || !spv_is_allowed_extension(ext)) {
        ok = false;
      }
      break;
    }

    case SPV_OP_EXT_INST_IMPORT: {
      if (wc < 3u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      const char *imp = (const char *)&words[i + 2u];
      size_t max_bytes = (size_t)(wc - 2u) * 4u;
      if (memchr(imp, '\0', max_bytes) == NULL || strcmp(imp, "GLSL.std.450") != 0) {
        ok = false;
        break;
      }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_EXT_INST;
      break;
    }

    case SPV_OP_TYPE_FORWARD_POINTER:
    case SPV_OP_DECORATION_GROUP:
    case SPV_OP_GROUP_DECORATE:
    case SPV_OP_GROUP_MEMBER_DECORATE:
      ok = false;
      break;

    case SPV_OP_MEMORY_MODEL:
      if (wc != 3u || mem_model_count != 0u || words[i + 1u] != SPV_ADDR_LOGICAL ||
          (words[i + 2u] != SPV_MEM_GLSL450 && words[i + 2u] != SPV_MEM_VULKAN)) {
        ok = false;
      } else {
        mem_model_count++;
      }
      break;

    case SPV_OP_ENTRY_POINT: {
      if (entry_count != 0u || wc < 4u || words[i + 2u] == 0u || words[i + 2u] >= bound) {
        ok = false;
        break;
      }
      uint32_t em = words[i + 1u];
      uint32_t ftype = KMTL_FN_TYPE_UNKNOWN;
      if (em == SPV_EXEC_VERTEX) ftype = KMTL_FN_TYPE_VERTEX;
      else if (em == SPV_EXEC_FRAGMENT) ftype = KMTL_FN_TYPE_FRAGMENT;
      else if (em == SPV_EXEC_GLCOMPUTE) ftype = KMTL_FN_TYPE_KERNEL;
      else {
        ok = false;
        break;
      }
      const char *ename = (const char *)&words[i + 3u];
      size_t max_bytes = (size_t)(wc - 3u) * 4u;
      const void *nul = memchr(ename, '\0', max_bytes);
      if (!nul) {
        ok = false;
        break;
      }
      size_t elen = (size_t)((const char *)nul - ename);
      if (elen == 0u || elen >= sizeof(out->entry_name)) {
        ok = false;
        break;
      }
      out->mtl_fn_type = ftype;
      memcpy(out->entry_name, ename, elen);
      out->entry_name[elen] = '\0';
      entry_count++;
      break;
    }

    case SPV_OP_TYPE_IMAGE: {
      if (wc < 9u || wc > 10u || words[i + 1u] == 0u || words[i + 1u] >= bound ||
          words[i + 2u] == 0u || words[i + 2u] >= bound) {
        ok = false;
        break;
      }
      uint32_t dim = words[i + 3u];
      uint32_t sampled = words[i + 7u];
      /* Allow 1D(0), 2D(1), 3D(2), Cube(3), Rect(4) with Sampled in {1, 2},
         and SubpassData(6) with Sampled == 2 (input attachment). */
      bool valid_img = (dim < 5u && (sampled == 1u || sampled == 2u)) ||
                       (dim == 6u && sampled == 2u);
      if (!valid_img) {
        ok = false;
        break;
      }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_IMAGE;
      m->dim = dim;
      m->sampled = sampled;
      break;
    }

    case SPV_OP_TYPE_SAMPLER: {
      if (wc != 2u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_SAMPLER;
      break;
    }

    case SPV_OP_TYPE_ACCEL_STRUCT_KHR: {
      if (wc != 2u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_ACCEL_STRUCT;
      break;
    }

    case SPV_OP_TYPE_SAMPLED_IMAGE: {
      if (wc != 3u || words[i + 1u] == 0u || words[i + 1u] >= bound ||
          words[i + 2u] == 0u || words[i + 2u] >= bound) {
        ok = false;
        break;
      }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_SAMPLED_IMAGE;
      m->type_id = words[i + 2u];
      break;
    }

    case SPV_OP_TYPE_STRUCT: {
      if (wc < 2u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_STRUCT;
      m->member_count = wc - 2u;
      break;
    }

    case SPV_OP_TYPE_POINTER: {
      if (wc != 4u || words[i + 1u] == 0u || words[i + 1u] >= bound ||
          words[i + 3u] == 0u || words[i + 3u] >= bound ||
          !spv_is_allowed_storage_class(words[i + 2u])) {
        ok = false;
        break;
      }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_POINTER;
      m->storage_class = words[i + 2u];
      m->type_id = words[i + 3u];
      break;
    }

    case SPV_OP_VARIABLE: {
      if (wc < 4u || words[i + 1u] == 0u || words[i + 1u] >= bound ||
          words[i + 2u] == 0u || words[i + 2u] >= bound ||
          !spv_is_allowed_storage_class(words[i + 3u])) {
        ok = false;
        break;
      }
      uint32_t sc = words[i + 3u];
      if (sc == SPV_SC_PUSH_CONSTANT) {
        out->has_push_constants = true;
      } else if (sc == SPV_SC_STORAGE_BUFFER || sc == SPV_SC_UNIFORM || sc == SPV_SC_UNIFORM_CONSTANT) {
        spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 2u]);
        if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
        m->kind = SPV_ID_VARIABLE;
        m->type_id = words[i + 1u];
        m->storage_class = sc;
      }
      break;
    }

    case SPV_OP_DECORATE: {
      if (wc < 3u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      uint32_t dec = words[i + 2u];
      if (dec == SPV_DEC_BLOCK || dec == SPV_DEC_BUFFER_BLOCK || dec == SPV_DEC_NON_WRITABLE ||
          dec == SPV_DEC_NON_READABLE || dec == SPV_DEC_DESCRIPTOR_SET ||
          dec == SPV_DEC_BINDING || dec == SPV_DEC_INPUT_ATT_INDEX) {
        if ((dec == SPV_DEC_DESCRIPTOR_SET || dec == SPV_DEC_BINDING ||
             dec == SPV_DEC_INPUT_ATT_INDEX) && wc != 4u) {
          ok = false;
          break;
        }
        spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
        if (!m) { ok = false; break; }
        if (dec == SPV_DEC_BLOCK) m->is_block = true;
        else if (dec == SPV_DEC_BUFFER_BLOCK) m->is_buffer_block = true;
        else if (dec == SPV_DEC_NON_WRITABLE) m->non_writable = true;
        else if (dec == SPV_DEC_NON_READABLE) m->non_readable = true;
        else if (dec == SPV_DEC_DESCRIPTOR_SET) {
          if (m->has_set) { ok = false; break; }
          m->has_set = true;
          m->set = words[i + 3u];
        } else if (dec == SPV_DEC_BINDING) {
          if (m->has_binding) { ok = false; break; }
          m->has_binding = true;
          m->binding = words[i + 3u];
        } else if (dec == SPV_DEC_INPUT_ATT_INDEX) {
          if (m->has_input_att_idx) { ok = false; break; }
          m->has_input_att_idx = true;
          m->input_att_idx = words[i + 3u];
        }
      }
      break;
    }

    case SPV_OP_MEMBER_DECORATE: {
      if (wc < 4u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      uint32_t member_idx = words[i + 2u];
      uint32_t dec = words[i + 3u];
      if (dec == SPV_DEC_NON_WRITABLE && member_idx < 64u) {
        spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
        if (!m) { ok = false; break; }
        m->member_nw_mask |= (1ULL << member_idx);
      }
      break;
    }

    default:
      if ((op >= 227u && op <= 244u) || op == 5614u || op == 6035u || op == 6036u) {
        out->uses_atomics = true;
      }
      break;
    }

    if (!ok) break;
    i += wc;
  }

  if (ok && (!has_shader_cap || mem_model_count != 1u || entry_count != 1u ||
             out->mtl_fn_type == KMTL_FN_TYPE_UNKNOWN)) {
    ok = false;
  }

  if (ok) {
    for (size_t s = 0; s < map.cap; s++) {
      const spv_id_meta_t *v = &map.slots[s];
      if (v->id == 0u || v->kind != SPV_ID_VARIABLE) continue;
      /* Every StorageBuffer / Uniform / UniformConstant interface variable must declare a binding. */
      if (!v->has_binding) { ok = false; break; }
      uint32_t set = v->has_set ? v->set : 0u;
      if (set > 1u) { ok = false; break; }
      uint32_t b = v->binding;
      for (uint32_t dup = 0u; dup < out->num_bindings; dup++) {
        if (out->bindings[dup].set == set && out->bindings[dup].binding == b) {
          ok = false;
          break;
        }
      }
      if (!ok) break;
      const spv_id_meta_t *pt = spv_map_find(&map, v->type_id);
      if (!pt || pt->kind != SPV_ID_POINTER || pt->storage_class != v->storage_class) {
        ok = false;
        break;
      }
      const spv_id_meta_t *inner = spv_map_find(&map, pt->type_id);
      if (!inner) { ok = false; break; }

      VkDescriptorType dtype = VK_DESCRIPTOR_TYPE_MAX_ENUM;
      uint32_t img_dim = 1u;
      bool struct_all_nw = false;
      if (inner->kind == SPV_ID_STRUCT && inner->member_count > 0u && inner->member_count <= 64u) {
        uint64_t all_bits = (inner->member_count == 64u) ? ~0ULL : ((1ULL << inner->member_count) - 1ULL);
        struct_all_nw = ((inner->member_nw_mask & all_bits) == all_bits);
      }
      bool readonly = v->non_writable || inner->non_writable || struct_all_nw;

      if (v->storage_class == SPV_SC_STORAGE_BUFFER) {
        if (inner->kind != SPV_ID_STRUCT) { ok = false; break; }
        dtype = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
      } else if (v->storage_class == SPV_SC_UNIFORM) {
        if (inner->kind != SPV_ID_STRUCT) { ok = false; break; }
        if (inner->is_buffer_block) {
          dtype = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        } else {
          dtype = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
          readonly = true;
        }
      } else if (v->storage_class == SPV_SC_UNIFORM_CONSTANT) {
        if (inner->kind == SPV_ID_SAMPLER) {
          dtype = VK_DESCRIPTOR_TYPE_SAMPLER;
          readonly = true;
        } else if (inner->kind == SPV_ID_SAMPLED_IMAGE) {
          const spv_id_meta_t *img = spv_map_find(&map, inner->type_id);
          if (!img || img->kind != SPV_ID_IMAGE || img->sampled != 1u) { ok = false; break; }
          img_dim = img->dim;
          dtype = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;
          readonly = true;
        } else if (inner->kind == SPV_ID_IMAGE) {
          img_dim = inner->dim;
          if (inner->dim == 6u && inner->sampled == 2u) {
            dtype = VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT;
            readonly = true;
          } else if (inner->sampled == 2u) {
            dtype = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE;
          } else if (inner->sampled == 1u) {
            dtype = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE;
            readonly = true;
          }
        } else if (inner->kind == SPV_ID_ACCEL_STRUCT) {
          dtype = VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR;
          readonly = true;
        }
      }

      if (dtype == VK_DESCRIPTOR_TYPE_MAX_ENUM) { ok = false; break; }
      if (out->num_bindings >= KMTL_VK_MAX_SPV_BINDINGS) { ok = false; break; }

      if (dtype == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER || dtype == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {
        if (b >= KMTL_MAX_BUFFER_SLOTS) { ok = false; break; }
        out->buf_mask[set] |= (1u << b);
        if (readonly) out->buf_readonly_mask[set] |= (1u << b);
      } else if (dtype == VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR) {
        if (b >= KMTL_MAX_BUFFER_SLOTS) { ok = false; break; }
        out->accel_mask[set] |= (1u << b);
      } else if (dtype == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE || dtype == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) {
        if (b < KMTL_VK_TEX_BINDING_BASE ||
            b >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
          ok = false;
          break;
        }
        uint32_t tslot = b - KMTL_VK_TEX_BINDING_BASE;
        out->tex_mask[set] |= (1u << tslot);
        if (dtype == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) {
          out->storage_tex_mask[set] |= (1u << tslot);
          if (!v->non_readable && !inner->non_readable) {
            out->storage_readable_tex_mask[set] |= (1u << tslot);
          }
          if (!readonly) {
            out->storage_writable_tex_mask[set] |= (1u << tslot);
          }
        }
      } else if (dtype == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) {
        if (b < KMTL_VK_TEX_BINDING_BASE ||
            b >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
          ok = false;
          break;
        }
        uint32_t tslot = b - KMTL_VK_TEX_BINDING_BASE;
        if (tslot >= KMTL_VK_MAX_GFX_SAMPLERS) { ok = false; break; }
        out->tex_mask[set] |= (1u << tslot);
        out->samp_mask[set] |= (1u << tslot);
      } else if (dtype == VK_DESCRIPTOR_TYPE_SAMPLER) {
        if (b < KMTL_VK_SAMP_BINDING_BASE ||
            b >= KMTL_VK_SAMP_BINDING_BASE + KMTL_VK_MAX_GFX_SAMPLERS) {
          ok = false;
          break;
        }
        uint32_t sslot = b - KMTL_VK_SAMP_BINDING_BASE;
        out->samp_mask[set] |= (1u << sslot);
      } else if (dtype == VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT) {
        if (set != 1u || !v->has_input_att_idx || v->input_att_idx >= KMTL_VK_MAX_INPUT_ATT ||
            b != KMTL_VK_INPUT_ATT_BINDING_BASE + v->input_att_idx) {
          ok = false;
          break;
        }
        out->input_att_mask |= (1u << v->input_att_idx);
      }

      out->bindings[out->num_bindings++] = (kido_spv_binding_t){
          .set = set,
          .binding = b,
          .desc_type = dtype,
          .readonly = readonly,
          .input_att_index = (dtype == VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT) ? v->input_att_idx : 0u,
          .image_dim = img_dim,
      };
    }

    /* Keep reflected bindings sorted deterministically by (set, binding). */
    for (uint32_t a = 1u; a < out->num_bindings; a++) {
      kido_spv_binding_t key = out->bindings[a];
      uint32_t j = a;
      while (j > 0u && (out->bindings[j - 1u].set > key.set ||
                        (out->bindings[j - 1u].set == key.set &&
                         out->bindings[j - 1u].binding > key.binding))) {
        out->bindings[j] = out->bindings[j - 1u];
        j--;
      }
      out->bindings[j] = key;
    }
  }

  free(map.slots);
  if (!ok) memset(out, 0, sizeof(*out));
  return ok;
}

bool kido_vk_pack_immediate_push_data(uint32_t imm_size,
                                      uint32_t max_push_bytes,
                                      bool is_bytes,
                                      const uint8_t *bytes_src,
                                      uint32_t bytes_len,
                                      const uint8_t *buf_mapped,
                                      uint64_t buf_len,
                                      uint64_t buf_off,
                                      bool buf_gpu_dirty,
                                      uint8_t *out_dst,
                                      size_t out_cap) {
  if (!out_dst || imm_size < 4u || imm_size > 256u || (imm_size & 3u) != 0u) return false;
  if (imm_size > max_push_bytes || (size_t)imm_size > out_cap) return false;

  memset(out_dst, 0, imm_size);
  if (is_bytes) {
    if (!bytes_src || bytes_len == 0u) return false;
    uint32_t copy_len = (bytes_len < imm_size) ? bytes_len : imm_size;
    memcpy(out_dst, bytes_src, copy_len);
    return true;
  }

  if (!buf_mapped || buf_gpu_dirty || buf_off >= buf_len) return false;
  uint64_t avail = buf_len - buf_off;
  if (avail < (uint64_t)imm_size) return false;
  memcpy(out_dst, buf_mapped + buf_off, imm_size);
  return true;
}
