/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_common_spv_storage_fmt.h"

#include <stdlib.h>
#include <string.h>

#define SPV_MAGIC 0x07230203u
#define SPV_OP_CAPABILITY 17u
#define SPV_OP_TYPE_VECTOR 23u
#define SPV_OP_TYPE_IMAGE 25u
#define SPV_OP_TYPE_ARRAY 28u
#define SPV_OP_TYPE_RUNTIME_ARRAY 29u
#define SPV_OP_TYPE_POINTER 32u
#define SPV_OP_FUNCTION 54u
#define SPV_OP_FUNCTION_PARAMETER 55u
#define SPV_OP_FUNCTION_CALL 57u
#define SPV_OP_VARIABLE 59u
#define SPV_OP_LOAD 61u
#define SPV_OP_DECORATE 71u
#define SPV_OP_VECTOR_SHUFFLE 79u
#define SPV_OP_COPY_OBJECT 83u
#define SPV_OP_IMAGE_READ 98u
#define SPV_OP_IMAGE_WRITE 99u

#define SPV_SC_UNIFORM_CONSTANT 0u
#define SPV_DEC_BINDING 33u
#define SPV_DEC_DESCRIPTOR_SET 34u

#define SPV_CAP_STORAGE_IMG_EXTENDED 49u
#define SPV_CAP_STORAGE_IMG_READ_NO_FMT 55u
#define SPV_CAP_STORAGE_IMG_WRITE_NO_FMT 56u

#define SPV_DIM_SUBPASS_DATA 6u

#define SPV_IMG_FMT_UNKNOWN 0u
#define SPV_IMG_FMT_RGBA32F 1u
#define SPV_IMG_FMT_RGBA16F 2u
#define SPV_IMG_FMT_R32F 3u
#define SPV_IMG_FMT_RGBA8 4u
#define SPV_IMG_FMT_RGBA8_SNORM 5u
#define SPV_IMG_FMT_RG32F 6u
#define SPV_IMG_FMT_RG16F 7u
#define SPV_IMG_FMT_R11F_G11F_B10F 8u
#define SPV_IMG_FMT_R16F 9u
#define SPV_IMG_FMT_RGBA16 10u
#define SPV_IMG_FMT_RGB10_A2 11u
#define SPV_IMG_FMT_RG16 12u
#define SPV_IMG_FMT_RG8 13u
#define SPV_IMG_FMT_R16 14u
#define SPV_IMG_FMT_R8 15u
#define SPV_IMG_FMT_RGBA16_SNORM 16u
#define SPV_IMG_FMT_RG16_SNORM 17u
#define SPV_IMG_FMT_RG8_SNORM 18u
#define SPV_IMG_FMT_R16_SNORM 19u
#define SPV_IMG_FMT_R8_SNORM 20u
#define SPV_IMG_FMT_RGBA32I 21u
#define SPV_IMG_FMT_RGBA16I 22u
#define SPV_IMG_FMT_RGBA8I 23u
#define SPV_IMG_FMT_R32I 24u
#define SPV_IMG_FMT_RG32I 25u
#define SPV_IMG_FMT_RG16I 26u
#define SPV_IMG_FMT_RG8I 27u
#define SPV_IMG_FMT_R16I 28u
#define SPV_IMG_FMT_R8I 29u
#define SPV_IMG_FMT_RGBA32UI 30u
#define SPV_IMG_FMT_RGBA16UI 31u
#define SPV_IMG_FMT_RGBA8UI 32u
#define SPV_IMG_FMT_R32UI 33u
#define SPV_IMG_FMT_RGB10_A2UI 34u
#define SPV_IMG_FMT_RG32UI 35u
#define SPV_IMG_FMT_RG16UI 36u
#define SPV_IMG_FMT_RG8UI 37u
#define SPV_IMG_FMT_R16UI 38u
#define SPV_IMG_FMT_R8UI 39u

bool kido_vk_format_to_spv_image_format(VkFormat fmt,
                                        uint32_t *out_spv_fmt,
                                        bool *out_needs_extended,
                                        bool *out_swap_rb) {
  if (!out_spv_fmt || !out_needs_extended || !out_swap_rb) return false;
  *out_spv_fmt = SPV_IMG_FMT_UNKNOWN;
  *out_needs_extended = false;
  *out_swap_rb = false;

  switch (fmt) {
  case VK_FORMAT_R32G32B32A32_SFLOAT: *out_spv_fmt = SPV_IMG_FMT_RGBA32F; return true;
  case VK_FORMAT_R16G16B16A16_SFLOAT: *out_spv_fmt = SPV_IMG_FMT_RGBA16F; return true;
  case VK_FORMAT_R32_SFLOAT:          *out_spv_fmt = SPV_IMG_FMT_R32F; return true;
  case VK_FORMAT_R8G8B8A8_UNORM:      *out_spv_fmt = SPV_IMG_FMT_RGBA8; return true;
  case VK_FORMAT_B8G8R8A8_UNORM:
    *out_spv_fmt = SPV_IMG_FMT_RGBA8;
    *out_swap_rb = true;
    return true;
  case VK_FORMAT_R8G8B8A8_SNORM:      *out_spv_fmt = SPV_IMG_FMT_RGBA8_SNORM; return true;
  case VK_FORMAT_R32G32_SFLOAT:       *out_spv_fmt = SPV_IMG_FMT_RG32F; *out_needs_extended = true; return true;
  case VK_FORMAT_R16G16_SFLOAT:       *out_spv_fmt = SPV_IMG_FMT_RG16F; *out_needs_extended = true; return true;
  case VK_FORMAT_B10G11R11_UFLOAT_PACK32:
    *out_spv_fmt = SPV_IMG_FMT_R11F_G11F_B10F;
    *out_needs_extended = true;
    return true;
  case VK_FORMAT_R16_SFLOAT:          *out_spv_fmt = SPV_IMG_FMT_R16F; *out_needs_extended = true; return true;
  case VK_FORMAT_R16G16B16A16_UNORM:  *out_spv_fmt = SPV_IMG_FMT_RGBA16; *out_needs_extended = true; return true;
  case VK_FORMAT_A2B10G10R10_UNORM_PACK32:
    *out_spv_fmt = SPV_IMG_FMT_RGB10_A2;
    *out_needs_extended = true;
    return true;
  case VK_FORMAT_R16G16_UNORM:        *out_spv_fmt = SPV_IMG_FMT_RG16; *out_needs_extended = true; return true;
  case VK_FORMAT_R8G8_UNORM:          *out_spv_fmt = SPV_IMG_FMT_RG8; *out_needs_extended = true; return true;
  case VK_FORMAT_R16_UNORM:           *out_spv_fmt = SPV_IMG_FMT_R16; *out_needs_extended = true; return true;
  case VK_FORMAT_R8_UNORM:            *out_spv_fmt = SPV_IMG_FMT_R8; *out_needs_extended = true; return true;
  case VK_FORMAT_R16G16B16A16_SNORM:  *out_spv_fmt = SPV_IMG_FMT_RGBA16_SNORM; *out_needs_extended = true; return true;
  case VK_FORMAT_R16G16_SNORM:        *out_spv_fmt = SPV_IMG_FMT_RG16_SNORM; *out_needs_extended = true; return true;
  case VK_FORMAT_R8G8_SNORM:          *out_spv_fmt = SPV_IMG_FMT_RG8_SNORM; *out_needs_extended = true; return true;
  case VK_FORMAT_R16_SNORM:           *out_spv_fmt = SPV_IMG_FMT_R16_SNORM; *out_needs_extended = true; return true;
  case VK_FORMAT_R8_SNORM:            *out_spv_fmt = SPV_IMG_FMT_R8_SNORM; *out_needs_extended = true; return true;
  case VK_FORMAT_R32G32B32A32_SINT:   *out_spv_fmt = SPV_IMG_FMT_RGBA32I; return true;
  case VK_FORMAT_R16G16B16A16_SINT:   *out_spv_fmt = SPV_IMG_FMT_RGBA16I; return true;
  case VK_FORMAT_R8G8B8A8_SINT:       *out_spv_fmt = SPV_IMG_FMT_RGBA8I; return true;
  case VK_FORMAT_R32_SINT:            *out_spv_fmt = SPV_IMG_FMT_R32I; return true;
  case VK_FORMAT_R32G32_SINT:         *out_spv_fmt = SPV_IMG_FMT_RG32I; *out_needs_extended = true; return true;
  case VK_FORMAT_R16G16_SINT:         *out_spv_fmt = SPV_IMG_FMT_RG16I; *out_needs_extended = true; return true;
  case VK_FORMAT_R8G8_SINT:           *out_spv_fmt = SPV_IMG_FMT_RG8I; *out_needs_extended = true; return true;
  case VK_FORMAT_R16_SINT:            *out_spv_fmt = SPV_IMG_FMT_R16I; *out_needs_extended = true; return true;
  case VK_FORMAT_R8_SINT:             *out_spv_fmt = SPV_IMG_FMT_R8I; *out_needs_extended = true; return true;
  case VK_FORMAT_R32G32B32A32_UINT:   *out_spv_fmt = SPV_IMG_FMT_RGBA32UI; return true;
  case VK_FORMAT_R16G16B16A16_UINT:   *out_spv_fmt = SPV_IMG_FMT_RGBA16UI; return true;
  case VK_FORMAT_R8G8B8A8_UINT:       *out_spv_fmt = SPV_IMG_FMT_RGBA8UI; return true;
  case VK_FORMAT_R32_UINT:            *out_spv_fmt = SPV_IMG_FMT_R32UI; return true;
  case VK_FORMAT_A2B10G10R10_UINT_PACK32:
    *out_spv_fmt = SPV_IMG_FMT_RGB10_A2UI;
    *out_needs_extended = true;
    return true;
  case VK_FORMAT_R32G32_UINT:         *out_spv_fmt = SPV_IMG_FMT_RG32UI; *out_needs_extended = true; return true;
  case VK_FORMAT_R16G16_UINT:         *out_spv_fmt = SPV_IMG_FMT_RG16UI; *out_needs_extended = true; return true;
  case VK_FORMAT_R8G8_UINT:           *out_spv_fmt = SPV_IMG_FMT_RG8UI; *out_needs_extended = true; return true;
  case VK_FORMAT_R16_UINT:            *out_spv_fmt = SPV_IMG_FMT_R16UI; *out_needs_extended = true; return true;
  case VK_FORMAT_R8_UINT:             *out_spv_fmt = SPV_IMG_FMT_R8UI; *out_needs_extended = true; return true;
  default:
    return false;
  }
}

typedef struct {
  uint32_t *words;
  size_t len;
  size_t cap;
} spv_buf_t;

static bool spv_buf_push(spv_buf_t *b, uint32_t w) {
  if (b->len == b->cap) {
    size_t ncap = b->cap ? b->cap * 2u : 256u;
    if (ncap < b->cap || ncap > KIDO_VK_MAX_SPIRV_BYTES / 4u) return false;
    uint32_t *nw = (uint32_t *)realloc(b->words, ncap * sizeof(uint32_t));
    if (!nw) return false;
    b->words = nw;
    b->cap = ncap;
  }
  b->words[b->len++] = w;
  return true;
}

static bool spv_buf_append(spv_buf_t *b, const uint32_t *src, size_t count) {
  for (size_t i = 0; i < count; i++) {
    if (!spv_buf_push(b, src[i])) return false;
  }
  return true;
}

typedef struct {
  uint32_t var_id;
  uint32_t orig_img_ty;
  uint32_t orig_ptr_ty;
  uint32_t tslot;
  uint32_t spv_fmt;
  uint32_t new_img_ty;
  uint32_t new_ptr_ty;
  bool swap_rb;
} storage_patch_t;

static bool spv_inst_has_result_type_and_id(uint32_t op, uint32_t wc) {
  /* Fast check covering all result-producing SPIR-V opcodes used by value/texel operands. */
  if (wc < 3u) return false;
  switch (op) {
  case 12u: /* OpExtInst */
  case 41u: case 42u: case 43u: case 44u: case 45u: case 46u: /* Constants */
  case 48u: case 49u: case 50u: case 51u: case 52u: /* SpecConstants */
  case 55u: /* OpFunctionParameter */
  case 57u: /* OpFunctionCall */
  case 59u: /* OpVariable */
  case 61u: /* OpLoad */
  case 65u: case 66u: case 67u: /* AccessChain */
  case 77u: case 78u: case 79u: case 80u: case 81u: case 82u: case 83u: /* Composites & Copy */
  case 86u: case 87u: case 88u: case 89u: case 90u: case 91u: case 92u: case 93u: case 94u:
  case 95u: case 96u: case 97u: case 98u: case 100u: case 103u: case 104u: case 105u: case 106u:
  case 107u: /* Image ops */
  case 109u: case 110u: case 111u: case 112u: case 113u: case 114u: case 115u: case 116u:
  case 117u: case 118u: case 119u: case 120u: case 121u: case 122u: case 123u: case 124u: /* Conversions */
  case 126u: case 127u: case 128u: case 129u: case 130u: case 131u: case 132u: case 133u:
  case 134u: case 135u: case 136u: case 137u: case 138u: case 139u: case 140u: case 141u:
  case 142u: case 143u: case 144u: case 145u: case 146u: case 147u: case 148u: /* Arithmetic */
  case 169u: /* OpSelect */
  case 194u: case 195u: case 196u: case 197u: case 198u: case 199u: case 200u: case 201u:
  case 202u: case 203u: case 204u: case 205u: /* Bitwise */
  case 245u: /* OpPhi */
    return true;
  default:
    return false;
  }
}

bool kido_vk_spv_specialize_storage_images(const uint32_t *in_words,
                                           size_t in_bytes,
                                           uint32_t target_set,
                                           const VkFormat bound_formats[KMTL_VK_MAX_GFX_TEXTURES],
                                           bool has_extended_formats,
                                           bool strip_write_without_fmt,
                                           bool strip_read_without_fmt,
                                           uint32_t **out_words,
                                           size_t *out_bytes,
                                           uint32_t *out_swap_rb_mask) {
  if (!in_words || in_bytes < 20u || (in_bytes & 3u) != 0u ||
      in_bytes > KIDO_VK_MAX_SPIRV_BYTES || !bound_formats || !out_words || !out_bytes) {
    return false;
  }
  *out_words = NULL;
  *out_bytes = 0u;
  if (out_swap_rb_mask) *out_swap_rb_mask = 0u;

  size_t n = in_bytes / 4u;
  if (in_words[0] != SPV_MAGIC) return false;
  uint32_t bound = in_words[3];
  if (bound == 0u || bound > 1048576u) return false;

  /* Per-ID metadata tables indexed directly by SPIR-V ID (< bound). */
  uint8_t *id_kind = (uint8_t *)calloc(bound, sizeof(uint8_t));
  uint32_t *id_type = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint32_t *id_extra = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint32_t *id_dim = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint32_t *id_set = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint32_t *id_binding = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint8_t *id_flags = (uint8_t *)calloc(bound, sizeof(uint8_t));
  uint8_t *id_vec_len = (uint8_t *)calloc(bound, sizeof(uint8_t));
  size_t *img_inst_off = (size_t *)calloc(bound, sizeof(size_t));
  if (!id_kind || !id_type || !id_extra || !id_dim || !id_set || !id_binding ||
      !id_flags || !id_vec_len || !img_inst_off) {
    free(id_kind); free(id_type); free(id_extra); free(id_dim); free(id_set);
    free(id_binding); free(id_flags); free(id_vec_len); free(img_inst_off);
    return false;
  }

  enum {
    K_NONE = 0,
    K_IMG = 1,
    K_PTR = 2,
    K_VAR = 3,
    K_ARR = 4,
  };
  enum {
    F_HAS_SET = 1u << 0,
    F_HAS_BINDING = 1u << 1,
  };

  bool has_ext_cap_already = false;
  bool valid = true;
  size_t n_orig_imgs = 0u;
  size_t i = 5u;
  while (i < n) {
    uint32_t wc = in_words[i] >> 16;
    uint32_t op = in_words[i] & 0xFFFFu;
    if (wc == 0u || wc > n - i) { valid = false; break; }

    if (op == SPV_OP_CAPABILITY && wc == 2u) {
      if (in_words[i + 1u] == SPV_CAP_STORAGE_IMG_EXTENDED) has_ext_cap_already = true;
    } else if (op == SPV_OP_TYPE_VECTOR && wc == 4u) {
      uint32_t rid = in_words[i + 1u];
      if (rid > 0u && rid < bound) {
        id_vec_len[rid] = (in_words[i + 3u] <= 255u) ? (uint8_t)in_words[i + 3u] : 0u;
      }
    } else if (op == SPV_OP_TYPE_IMAGE && wc >= 9u) {
      uint32_t rid = in_words[i + 1u];
      if (wc > 12u) { valid = false; break; }
      if (rid > 0u && rid < bound) {
        id_kind[rid] = K_IMG;
        id_dim[rid] = in_words[i + 3u];  /* Dim: 6 = SubpassData */
        id_type[rid] = in_words[i + 7u]; /* Sampled: 2 = storage image */
        id_extra[rid] = in_words[i + 8u]; /* ImageFormat: 0 = Unknown */
        img_inst_off[rid] = i;
        n_orig_imgs++;
      }
    } else if ((op == SPV_OP_TYPE_ARRAY || op == SPV_OP_TYPE_RUNTIME_ARRAY) && wc >= 3u) {
      uint32_t rid = in_words[i + 1u];
      if (rid > 0u && rid < bound) {
        id_kind[rid] = K_ARR;
        id_type[rid] = in_words[i + 2u]; /* Element type */
      }
    } else if (op == SPV_OP_TYPE_POINTER && wc == 4u) {
      uint32_t rid = in_words[i + 1u];
      if (rid > 0u && rid < bound) {
        id_kind[rid] = K_PTR;
        id_extra[rid] = in_words[i + 2u]; /* StorageClass */
        id_type[rid] = in_words[i + 3u];  /* Pointee type */
        img_inst_off[rid] = i;
      }
    } else if (op == SPV_OP_VARIABLE && wc >= 4u) {
      uint32_t res_ty = in_words[i + 1u];
      uint32_t rid = in_words[i + 2u];
      uint32_t sc = in_words[i + 3u];
      if (rid > 0u && rid < bound && sc == SPV_SC_UNIFORM_CONSTANT) {
        id_kind[rid] = K_VAR;
        id_type[rid] = res_ty;
        id_extra[rid] = sc;
        img_inst_off[rid] = i;
      }
    } else if (op == SPV_OP_DECORATE && wc == 4u) {
      uint32_t tid = in_words[i + 1u];
      uint32_t dec = in_words[i + 2u];
      if (tid > 0u && tid < bound) {
        if (dec == SPV_DEC_DESCRIPTOR_SET) {
          id_set[tid] = in_words[i + 3u];
          id_flags[tid] |= F_HAS_SET;
        } else if (dec == SPV_DEC_BINDING) {
          id_binding[tid] = in_words[i + 3u];
          id_flags[tid] |= F_HAS_BINDING;
        }
      }
    } else if (spv_inst_has_result_type_and_id(op, wc)) {
      uint32_t res_ty = in_words[i + 1u];
      uint32_t rid = in_words[i + 2u];
      if (rid > 0u && rid < bound && id_kind[rid] == K_NONE) {
        id_type[rid] = res_ty;
      }
    }
    i += wc;
  }

  storage_patch_t patches[KMTL_VK_MAX_GFX_TEXTURES];
  uint32_t n_patches = 0u;
  bool any_unpatched_unknown = false;
  bool need_ext_cap = false;
  uint32_t swap_rb_mask = 0u;

  for (uint32_t vid = 1u; vid < bound && valid; vid++) {
    if (id_kind[vid] != K_VAR) continue;
    uint32_t pty = id_type[vid];
    if (pty == 0u || pty >= bound || id_kind[pty] != K_PTR) continue;
    uint32_t inner = id_type[pty];
    if (inner == 0u || inner >= bound) continue;

    /* Reject arrayed/bindless storage images cleanly when specialization is needed. */
    if (id_kind[inner] == K_ARR) {
      uint32_t elem = id_type[inner];
      if (elem > 0u && elem < bound && id_kind[elem] == K_IMG &&
          id_type[elem] == 2u && id_dim[elem] != SPV_DIM_SUBPASS_DATA) {
        uint32_t aset = (id_flags[vid] & F_HAS_SET) ? id_set[vid] : 0u;
        if (id_extra[elem] == SPV_IMG_FMT_UNKNOWN || aset == target_set) {
          valid = false;
          break;
        }
      }
      continue;
    }

    if (id_kind[inner] != K_IMG || id_type[inner] != 2u ||
        id_dim[inner] == SPV_DIM_SUBPASS_DATA) {
      continue;
    }

    uint32_t set = (id_flags[vid] & F_HAS_SET) ? id_set[vid] : 0u;
    if (!(id_flags[vid] & F_HAS_BINDING) || set != target_set) {
      if (id_extra[inner] == SPV_IMG_FMT_UNKNOWN) {
        any_unpatched_unknown = true;
      }
      continue;
    }
    uint32_t b = id_binding[vid];
    if (b < KMTL_VK_TEX_BINDING_BASE ||
        b >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
      valid = false;
      break;
    }
    uint32_t tslot = b - KMTL_VK_TEX_BINDING_BASE;
    VkFormat vk_fmt = bound_formats[tslot];
    if (vk_fmt == VK_FORMAT_UNDEFINED) {
      if (id_extra[inner] != SPV_IMG_FMT_UNKNOWN) {
        /* Unbound dummy slot already carries a type-matched explicit placeholder format. */
        continue;
      }
      vk_fmt = VK_FORMAT_R8G8B8A8_UNORM;
    }
    uint32_t spv_fmt = SPV_IMG_FMT_UNKNOWN;
    bool needs_ext = false;
    bool swap_rb = false;
    if (!kido_vk_format_to_spv_image_format(vk_fmt, &spv_fmt, &needs_ext, &swap_rb)) {
      valid = false;
      break;
    }
    if (needs_ext && !has_extended_formats) {
      valid = false;
      break;
    }
    if (needs_ext) need_ext_cap = true;
    if (swap_rb) swap_rb_mask |= (1u << tslot);
    if (n_patches >= KMTL_VK_MAX_GFX_TEXTURES) {
      valid = false;
      break;
    }
    patches[n_patches++] = (storage_patch_t){
        .var_id = vid,
        .orig_img_ty = inner,
        .orig_ptr_ty = pty,
        .tslot = tslot,
        .spv_fmt = spv_fmt,
        .new_img_ty = 0u,
        .new_ptr_ty = 0u,
        .swap_rb = swap_rb,
    };
  }

  typedef struct {
    uint32_t id;
    uint32_t ptr_id;
    uint32_t wc;
    uint32_t ops[10];
    size_t orig_off;
    size_t ptr_off;
    uint32_t emit_after_id;
    bool emit_img;
    bool emit_ptr;
    bool hoisted;
  } spv_img_intern_t;

  spv_img_intern_t *intern = NULL;
  size_t n_intern = 0u;
  size_t intern_cap = n_orig_imgs + (size_t)n_patches;
  if (valid && intern_cap > 0u) {
    intern = (spv_img_intern_t *)calloc(intern_cap, sizeof(*intern));
    if (!intern) valid = false;
  }

  /* Map each variable/loaded image SSA ID to patch index + 1 (0 = unpatched). */
  uint8_t *id_patch = NULL;
  if (valid) {
    id_patch = (uint8_t *)calloc(bound, sizeof(uint8_t));
    if (!id_patch) valid = false;
  }
  uint32_t next_id = bound;
  if (valid) {
    /* Seed intern table with every pre-existing OpTypeImage and UniformConstant pointer to it. */
    i = 5u;
    while (i < n && n_intern < intern_cap) {
      uint32_t wc = in_words[i] >> 16;
      uint32_t op = in_words[i] & 0xFFFFu;
      if (op == SPV_OP_TYPE_IMAGE && wc >= 9u && wc <= 12u) {
        uint32_t rid = in_words[i + 1u];
        if (rid > 0u && rid < bound) {
          spv_img_intern_t *e = &intern[n_intern++];
          e->id = rid;
          e->wc = wc;
          memcpy(e->ops, &in_words[i + 2u], (size_t)(wc - 2u) * sizeof(uint32_t));
          e->orig_off = i;
          e->ptr_off = SIZE_MAX;
        }
      }
      i += wc;
    }
    for (uint32_t pid = 1u; pid < bound; pid++) {
      if (id_kind[pid] != K_PTR || id_extra[pid] != SPV_SC_UNIFORM_CONSTANT) continue;
      uint32_t pt = id_type[pid];
      for (size_t k = 0u; k < n_intern; k++) {
        if (intern[k].id == pt) {
          size_t poff = img_inst_off[pid];
          if (intern[k].ptr_id == 0u || poff < intern[k].ptr_off) {
            intern[k].ptr_id = pid;
            intern[k].ptr_off = poff;
          }
          break;
        }
      }
    }

    for (uint32_t p = 0u; p < n_patches; p++) {
      size_t orig_off = img_inst_off[patches[p].orig_img_ty];
      size_t var_off = img_inst_off[patches[p].var_id];
      if (orig_off < 5u || orig_off >= n) {
        valid = false;
        break;
      }
      uint32_t orig_wc = in_words[orig_off] >> 16;
      if (orig_wc < 9u || orig_wc > 12u || orig_wc > n - orig_off) {
        valid = false;
        break;
      }
      uint32_t target_ops[10];
      memcpy(target_ops, &in_words[orig_off + 2u], (size_t)(orig_wc - 2u) * sizeof(uint32_t));
      target_ops[6] = patches[p].spv_fmt;

      size_t found = SIZE_MAX;
      for (size_t k = 0u; k < n_intern; k++) {
        if (intern[k].wc == orig_wc &&
            memcmp(intern[k].ops, target_ops, (size_t)(orig_wc - 2u) * sizeof(uint32_t)) == 0) {
          found = k;
          break;
        }
      }
      if (found != SIZE_MAX) {
        spv_img_intern_t *e = &intern[found];
        /* If an existing matching OpTypeImage appears after this patched OpVariable, hoist it
         * immediately after orig_img_ty so type declarations strictly precede OpVariable uses. */
        if (!e->emit_img && e->orig_off >= var_off) {
          e->hoisted = true;
          e->emit_img = true;
          e->emit_after_id = patches[p].orig_img_ty;
          e->orig_off = orig_off;
        }
        /* If a newly synthesized entry was scheduled after a later OpTypeImage, pull it earlier. */
        if (e->emit_img && e->emit_after_id != 0u &&
            img_inst_off[e->emit_after_id] >= var_off) {
          e->emit_after_id = patches[p].orig_img_ty;
          e->orig_off = orig_off;
        }
        if (e->ptr_id == 0u || (!e->emit_ptr && e->ptr_off >= var_off)) {
          e->ptr_id = next_id++;
          e->emit_ptr = true;
          e->ptr_off = e->orig_off;
        }
        patches[p].new_img_ty = e->id;
        patches[p].new_ptr_ty = e->ptr_id;
      } else {
        if (n_intern >= intern_cap) {
          valid = false;
          break;
        }
        spv_img_intern_t *e = &intern[n_intern++];
        e->id = next_id++;
        e->ptr_id = next_id++;
        e->wc = orig_wc;
        memcpy(e->ops, target_ops, (size_t)(orig_wc - 2u) * sizeof(uint32_t));
        e->orig_off = orig_off;
        e->ptr_off = orig_off;
        e->emit_after_id = patches[p].orig_img_ty;
        e->emit_img = true;
        e->emit_ptr = true;
        patches[p].new_img_ty = e->id;
        patches[p].new_ptr_ty = e->ptr_id;
      }
      id_patch[patches[p].var_id] = (uint8_t)(p + 1u);
    }
    /* Propagate patch tags from OpVariable -> OpLoad / OpCopyObject, and reject
       unsupported helper-function parameter passing of patched storage images. */
    i = 5u;
    while (i < n && valid) {
      uint32_t wc = in_words[i] >> 16;
      uint32_t op = in_words[i] & 0xFFFFu;
      if (op == SPV_OP_LOAD && wc >= 4u) {
        uint32_t rid = in_words[i + 2u];
        uint32_t ptr = in_words[i + 3u];
        if (rid > 0u && rid < bound && ptr > 0u && ptr < bound && id_patch[ptr] != 0u) {
          id_patch[rid] = id_patch[ptr];
        }
      } else if (op == SPV_OP_COPY_OBJECT && wc == 4u) {
        uint32_t rid = in_words[i + 2u];
        uint32_t src = in_words[i + 3u];
        if (rid > 0u && rid < bound && src > 0u && src < bound && id_patch[src] != 0u) {
          id_patch[rid] = id_patch[src];
        }
      } else if (op == SPV_OP_FUNCTION_CALL && wc >= 4u) {
        for (uint32_t a = 4u; a < wc; a++) {
          uint32_t arg = in_words[i + a];
          if (arg > 0u && arg < bound && id_patch[arg] != 0u) {
            valid = false;
            break;
          }
        }
      }
      i += wc;
    }
  }

  spv_buf_t out = {0};
  if (valid) {
    out.cap = n + (size_t)n_patches * 24u + 64u;
    out.words = (uint32_t *)malloc(out.cap * sizeof(uint32_t));
    if (!out.words) {
      valid = false;
    } else {
      /* Copy 5-word SPIR-V header (bound updated at the end). */
      valid = spv_buf_append(&out, in_words, 5u);
      if (valid && need_ext_cap && !has_ext_cap_already) {
        uint32_t cap_inst[2] = {(2u << 16) | SPV_OP_CAPABILITY, SPV_CAP_STORAGE_IMG_EXTENDED};
        valid = spv_buf_append(&out, cap_inst, 2u);
      }
    }
  }

  bool strip_w = strip_write_without_fmt && !any_unpatched_unknown;
  bool strip_r = strip_read_without_fmt && !any_unpatched_unknown;

  i = 5u;
  while (i < n && valid) {
    uint32_t wc = in_words[i] >> 16;
    uint32_t op = in_words[i] & 0xFFFFu;

    if (op == SPV_OP_CAPABILITY && wc == 2u) {
      uint32_t cap = in_words[i + 1u];
      if ((cap == SPV_CAP_STORAGE_IMG_WRITE_NO_FMT && strip_w) ||
          (cap == SPV_CAP_STORAGE_IMG_READ_NO_FMT && strip_r)) {
        i += wc;
        continue;
      }
      valid = spv_buf_append(&out, &in_words[i], wc);
    } else if (op == SPV_OP_TYPE_IMAGE && wc >= 9u) {
      uint32_t orig_id = in_words[i + 1u];
      size_t self_idx = SIZE_MAX;
      for (size_t k = 0u; k < n_intern; k++) {
        if (intern[k].id == orig_id) {
          self_idx = k;
          break;
        }
      }
      if (self_idx == SIZE_MAX || !intern[self_idx].hoisted) {
        valid = spv_buf_append(&out, &in_words[i], wc);
        if (valid && self_idx != SIZE_MAX && intern[self_idx].emit_ptr &&
            !intern[self_idx].emit_img) {
          uint32_t ptr_inst[4] = {
              (4u << 16) | SPV_OP_TYPE_POINTER,
              intern[self_idx].ptr_id,
              SPV_SC_UNIFORM_CONSTANT,
              intern[self_idx].id,
          };
          valid = spv_buf_append(&out, ptr_inst, 4u);
        }
      }
      /* Emit interned specialized (or hoisted) OpTypeImage + OpTypePointer after orig_id. */
      for (size_t k = 0u; k < n_intern && valid; k++) {
        if (!intern[k].emit_img || intern[k].emit_after_id != orig_id) continue;
        uint32_t inst[12];
        inst[0] = (intern[k].wc << 16) | SPV_OP_TYPE_IMAGE;
        inst[1] = intern[k].id;
        memcpy(&inst[2], intern[k].ops, (size_t)(intern[k].wc - 2u) * sizeof(uint32_t));
        valid = spv_buf_append(&out, inst, intern[k].wc);
        if (valid && intern[k].emit_ptr) {
          uint32_t ptr_inst[4] = {
              (4u << 16) | SPV_OP_TYPE_POINTER,
              intern[k].ptr_id,
              SPV_SC_UNIFORM_CONSTANT,
              intern[k].id,
          };
          valid = spv_buf_append(&out, ptr_inst, 4u);
        }
      }
    } else if (op == SPV_OP_VARIABLE && wc >= 4u) {
      uint32_t vid = in_words[i + 2u];
      if (vid > 0u && vid < bound && id_patch[vid] != 0u) {
        uint32_t p = (uint32_t)(id_patch[vid] - 1u);
        valid = spv_buf_push(&out, in_words[i]) &&
                spv_buf_push(&out, patches[p].new_ptr_ty) &&
                spv_buf_append(&out, &in_words[i + 2u], wc - 2u);
      } else {
        valid = spv_buf_append(&out, &in_words[i], wc);
      }
    } else if ((op == SPV_OP_LOAD || op == SPV_OP_COPY_OBJECT) && wc >= 4u) {
      uint32_t rid = in_words[i + 2u];
      if (rid > 0u && rid < bound && id_patch[rid] != 0u) {
        uint32_t p = (uint32_t)(id_patch[rid] - 1u);
        valid = spv_buf_push(&out, in_words[i]) &&
                spv_buf_push(&out, patches[p].new_img_ty) &&
                spv_buf_append(&out, &in_words[i + 2u], wc - 2u);
      } else {
        valid = spv_buf_append(&out, &in_words[i], wc);
      }
    } else if (op == SPV_OP_IMAGE_WRITE && wc >= 4u) {
      uint32_t img_id = in_words[i + 1u];
      uint32_t texel_id = in_words[i + 3u];
      if (img_id > 0u && img_id < bound && id_patch[img_id] != 0u &&
          patches[id_patch[img_id] - 1u].swap_rb &&
          texel_id > 0u && texel_id < bound &&
          id_type[texel_id] > 0u && id_type[texel_id] < bound &&
          id_vec_len[id_type[texel_id]] == 4u) {
        uint32_t swiz_id = next_id++;
        uint32_t shuf[9] = {
            (9u << 16) | SPV_OP_VECTOR_SHUFFLE,
            id_type[texel_id],
            swiz_id,
            texel_id,
            texel_id,
            2u, 1u, 0u, 3u,
        };
        valid = spv_buf_append(&out, shuf, 9u) &&
                spv_buf_push(&out, in_words[i]) &&
                spv_buf_push(&out, in_words[i + 1u]) &&
                spv_buf_push(&out, in_words[i + 2u]) &&
                spv_buf_push(&out, swiz_id) &&
                spv_buf_append(&out, &in_words[i + 4u], wc - 4u);
      } else {
        valid = spv_buf_append(&out, &in_words[i], wc);
      }
    } else if (op == SPV_OP_IMAGE_READ && wc >= 5u) {
      uint32_t res_ty = in_words[i + 1u];
      uint32_t res_id = in_words[i + 2u];
      uint32_t img_id = in_words[i + 3u];
      if (img_id > 0u && img_id < bound && id_patch[img_id] != 0u &&
          patches[id_patch[img_id] - 1u].swap_rb &&
          res_ty > 0u && res_ty < bound && id_vec_len[res_ty] == 4u) {
        uint32_t raw_id = next_id++;
        uint32_t shuf[9] = {
            (9u << 16) | SPV_OP_VECTOR_SHUFFLE,
            res_ty,
            res_id,
            raw_id,
            raw_id,
            2u, 1u, 0u, 3u,
        };
        valid = spv_buf_push(&out, in_words[i]) &&
                spv_buf_push(&out, res_ty) &&
                spv_buf_push(&out, raw_id) &&
                spv_buf_append(&out, &in_words[i + 3u], wc - 3u) &&
                spv_buf_append(&out, shuf, 9u);
      } else {
        valid = spv_buf_append(&out, &in_words[i], wc);
      }
    } else {
      valid = spv_buf_append(&out, &in_words[i], wc);
    }
    i += wc;
  }

  free(id_kind);
  free(id_type);
  free(id_extra);
  free(id_dim);
  free(id_set);
  free(id_binding);
  free(id_flags);
  free(id_vec_len);
  free(img_inst_off);
  free(intern);
  free(id_patch);

  if (!valid || out.len < 5u || next_id > 1048576u) {
    free(out.words);
    return false;
  }
  out.words[3] = next_id;
  *out_words = out.words;
  *out_bytes = out.len * sizeof(uint32_t);
  if (out_swap_rb_mask) *out_swap_rb_mask = swap_rb_mask;
  return true;
}
