/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_spv_link.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#define SPV_MAGIC_NUMBER 0x07230203u
#define SPV_MAX_BOUND (1u << 20)

#define SPV_OP_CAPABILITY 17u
#define SPV_OP_TYPE_STRUCT 30u
#define SPV_OP_TYPE_POINTER 32u
#define SPV_OP_VARIABLE 59u
#define SPV_OP_DECORATE 71u
#define SPV_OP_MEMBER_DECORATE 72u

#define SPV_STORAGE_CLASS_INPUT 1u
#define SPV_STORAGE_CLASS_OUTPUT 3u

#define SPV_DECORATION_BUILTIN 11u
#define SPV_DECORATION_LOCATION 30u

#define SPV_BUILTIN_BASE_VERTEX 4424u
#define SPV_BUILTIN_BASE_INSTANCE 4425u
#define SPV_BUILTIN_DRAW_INDEX 4426u
#define SPV_CAP_DRAW_PARAMETERS 4427u

static bool spv_header_valid(const uint32_t *words, size_t bytes, size_t *out_nwords, uint32_t *out_bound) {
  if (!words || bytes < 20u || (bytes & 3u) != 0u) return false;
  if (words[0] != SPV_MAGIC_NUMBER) return false;
  uint32_t bound = words[3];
  if (bound == 0u || bound > SPV_MAX_BOUND) return false;
  *out_nwords = bytes / 4u;
  *out_bound = bound;
  return true;
}

static inline void bit_set(uint8_t *bits, uint32_t id) {
  bits[id >> 3] |= (uint8_t)(1u << (id & 7u));
}

static inline bool bit_test(const uint8_t *bits, uint32_t id) {
  return (bits[id >> 3] & (uint8_t)(1u << (id & 7u))) != 0u;
}

bool kido_vk_spv_uses_draw_params(const uint32_t *words, size_t bytes) {
  size_t nwords = 0u;
  uint32_t bound = 0u;
  if (!spv_header_valid(words, bytes, &nwords, &bound)) return false;

  for (size_t i = 5u; i < nwords;) {
    uint32_t w0 = words[i];
    uint32_t op = w0 & 0xFFFFu;
    uint32_t wc = w0 >> 16;
    if (wc == 0u || wc > nwords - i) return false;

    if (op == SPV_OP_CAPABILITY && wc >= 2u && words[i + 1u] == SPV_CAP_DRAW_PARAMETERS) {
      return true;
    }
    if (op == SPV_OP_DECORATE && wc >= 4u && words[i + 2u] == SPV_DECORATION_BUILTIN) {
      uint32_t bi = words[i + 3u];
      if (bi == SPV_BUILTIN_BASE_VERTEX || bi == SPV_BUILTIN_BASE_INSTANCE ||
          bi == SPV_BUILTIN_DRAW_INDEX) {
        return true;
      }
    } else if (op == SPV_OP_MEMBER_DECORATE && wc >= 5u &&
               words[i + 3u] == SPV_DECORATION_BUILTIN) {
      uint32_t bi = words[i + 4u];
      if (bi == SPV_BUILTIN_BASE_VERTEX || bi == SPV_BUILTIN_BASE_INSTANCE ||
          bi == SPV_BUILTIN_DRAW_INDEX) {
        return true;
      }
    }
    i += wc;
  }
  return false;
}

bool kido_vk_spv_ensure_draw_params_cap(const uint32_t *in_words,
                                        size_t in_bytes,
                                        uint32_t **out_words,
                                        size_t *out_bytes) {
  if (out_words) *out_words = NULL;
  if (out_bytes) *out_bytes = 0u;
  size_t nwords = 0u;
  uint32_t bound = 0u;
  if (!out_words || !out_bytes || !spv_header_valid(in_words, in_bytes, &nwords, &bound)) {
    return false;
  }

  bool has_cap = false;
  bool needs_cap = false;
  for (size_t i = 5u; i < nwords;) {
    uint32_t w0 = in_words[i];
    uint32_t op = w0 & 0xFFFFu;
    uint32_t wc = w0 >> 16;
    if (wc == 0u || wc > nwords - i) return false;

    if (op == SPV_OP_CAPABILITY && wc >= 2u && in_words[i + 1u] == SPV_CAP_DRAW_PARAMETERS) {
      has_cap = true;
    } else if (op == SPV_OP_DECORATE && wc >= 4u && in_words[i + 2u] == SPV_DECORATION_BUILTIN) {
      uint32_t bi = in_words[i + 3u];
      if (bi == SPV_BUILTIN_BASE_VERTEX || bi == SPV_BUILTIN_BASE_INSTANCE ||
          bi == SPV_BUILTIN_DRAW_INDEX) {
        needs_cap = true;
      }
    } else if (op == SPV_OP_MEMBER_DECORATE && wc >= 5u &&
               in_words[i + 3u] == SPV_DECORATION_BUILTIN) {
      uint32_t bi = in_words[i + 4u];
      if (bi == SPV_BUILTIN_BASE_VERTEX || bi == SPV_BUILTIN_BASE_INSTANCE ||
          bi == SPV_BUILTIN_DRAW_INDEX) {
        needs_cap = true;
      }
    }
    i += wc;
  }

  if (!needs_cap || has_cap) return false;
  if (in_bytes > SIZE_MAX - 8u) return false;

  uint32_t *patched = (uint32_t *)malloc(in_bytes + 8u);
  if (!patched) return false;
  memcpy(patched, in_words, 20u);
  patched[5] = (2u << 16) | SPV_OP_CAPABILITY;
  patched[6] = SPV_CAP_DRAW_PARAMETERS;
  memcpy(patched + 7, in_words + 5, in_bytes - 20u);
  *out_words = patched;
  *out_bytes = in_bytes + 8u;
  return true;
}

static bool collect_input_ids(const uint32_t *words,
                              size_t nwords,
                              uint32_t bound,
                              uint8_t **out_input_vars,
                              uint8_t **out_input_structs) {
  size_t bbytes = ((size_t)bound + 7u) / 8u;
  uint8_t *input_vars = (uint8_t *)calloc(bbytes, 1u);
  uint8_t *input_structs = (uint8_t *)calloc(bbytes, 1u);
  uint8_t *output_structs = (uint8_t *)calloc(bbytes, 1u);
  uint8_t *is_struct = (uint8_t *)calloc(bbytes, 1u);
  uint32_t *ptr_pointee = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint8_t *ptr_sc = (uint8_t *)calloc(bound, 1u);
  if (!input_vars || !input_structs || !output_structs || !is_struct || !ptr_pointee || !ptr_sc) {
    free(input_vars);
    free(input_structs);
    free(output_structs);
    free(is_struct);
    free(ptr_pointee);
    free(ptr_sc);
    return false;
  }

  bool ok = true;
  for (size_t i = 5u; i < nwords;) {
    uint32_t w0 = words[i];
    uint32_t op = w0 & 0xFFFFu;
    uint32_t wc = w0 >> 16;
    if (wc == 0u || wc > nwords - i) {
      ok = false;
      break;
    }
    if (op == SPV_OP_TYPE_STRUCT && wc >= 2u) {
      uint32_t rid = words[i + 1u];
      if (rid < bound) bit_set(is_struct, rid);
    } else if (op == SPV_OP_TYPE_POINTER && wc >= 4u) {
      uint32_t rid = words[i + 1u];
      uint32_t sc = words[i + 2u];
      uint32_t pty = words[i + 3u];
      if (rid < bound && (sc == SPV_STORAGE_CLASS_INPUT || sc == SPV_STORAGE_CLASS_OUTPUT)) {
        ptr_pointee[rid] = pty;
        ptr_sc[rid] = (uint8_t)sc;
      }
    } else if (op == SPV_OP_VARIABLE && wc >= 4u) {
      uint32_t pty = words[i + 1u];
      uint32_t rid = words[i + 2u];
      uint32_t sc = words[i + 3u];
      if (rid < bound && sc == SPV_STORAGE_CLASS_INPUT) {
        bit_set(input_vars, rid);
        if (pty < bound && ptr_sc[pty] == SPV_STORAGE_CLASS_INPUT) {
          uint32_t st = ptr_pointee[pty];
          if (st < bound && bit_test(is_struct, st)) bit_set(input_structs, st);
        }
      } else if (rid < bound && sc == SPV_STORAGE_CLASS_OUTPUT) {
        if (pty < bound && ptr_sc[pty] == SPV_STORAGE_CLASS_OUTPUT) {
          uint32_t st = ptr_pointee[pty];
          if (st < bound && bit_test(is_struct, st)) bit_set(output_structs, st);
        }
      }
    }
    i += wc;
  }

  /* Exclude any struct shared by both Input and Output variables so Output locations are preserved. */
  if (ok) {
    for (size_t k = 0u; k < bbytes; k++) {
      input_structs[k] &= (uint8_t)(~output_structs[k]);
    }
  }

  free(output_structs);
  free(is_struct);
  free(ptr_pointee);
  free(ptr_sc);
  if (!ok) {
    free(input_vars);
    free(input_structs);
    return false;
  }
  *out_input_vars = input_vars;
  *out_input_structs = input_structs;
  return true;
}

bool kido_vk_spv_has_input_locations(const uint32_t *words, size_t bytes) {
  size_t nwords = 0u;
  uint32_t bound = 0u;
  if (!spv_header_valid(words, bytes, &nwords, &bound)) return false;

  uint8_t *input_vars = NULL;
  uint8_t *input_structs = NULL;
  if (!collect_input_ids(words, nwords, bound, &input_vars, &input_structs)) return false;

  bool found = false;
  for (size_t i = 5u; i < nwords;) {
    uint32_t w0 = words[i];
    uint32_t op = w0 & 0xFFFFu;
    uint32_t wc = w0 >> 16;
    if (wc == 0u || wc > nwords - i) break;
    if (op == SPV_OP_DECORATE && wc >= 4u && words[i + 2u] == SPV_DECORATION_LOCATION) {
      uint32_t tid = words[i + 1u];
      if (tid < bound && bit_test(input_vars, tid)) {
        found = true;
        break;
      }
    } else if (op == SPV_OP_MEMBER_DECORATE && wc >= 5u &&
               words[i + 3u] == SPV_DECORATION_LOCATION) {
      uint32_t tid = words[i + 1u];
      if (tid < bound && bit_test(input_structs, tid)) {
        found = true;
        break;
      }
    }
    i += wc;
  }

  free(input_vars);
  free(input_structs);
  return found;
}

bool kido_vk_spv_remap_frag_input_locations(const uint32_t *in_words,
                                            size_t in_bytes,
                                            const uint32_t *loc_map,
                                            uint32_t map_cap,
                                            uint32_t **out_words,
                                            size_t *out_bytes) {
  if (out_words) *out_words = NULL;
  if (out_bytes) *out_bytes = 0u;
  size_t nwords = 0u;
  uint32_t bound = 0u;
  if (!loc_map || map_cap == 0u || !out_words || !out_bytes ||
      !spv_header_valid(in_words, in_bytes, &nwords, &bound)) {
    return false;
  }

  uint8_t *input_vars = NULL;
  uint8_t *input_structs = NULL;
  if (!collect_input_ids(in_words, nwords, bound, &input_vars, &input_structs)) return false;

  uint32_t *copy = (uint32_t *)malloc(in_bytes);
  if (!copy) {
    free(input_vars);
    free(input_structs);
    return false;
  }
  memcpy(copy, in_words, in_bytes);

  bool changed = false;
  for (size_t i = 5u; i < nwords;) {
    uint32_t w0 = copy[i];
    uint32_t op = w0 & 0xFFFFu;
    uint32_t wc = w0 >> 16;
    if (wc == 0u || wc > nwords - i) {
      changed = false;
      break;
    }
    if (op == SPV_OP_DECORATE && wc >= 4u && copy[i + 2u] == SPV_DECORATION_LOCATION) {
      uint32_t tid = copy[i + 1u];
      uint32_t old_loc = copy[i + 3u];
      if (tid < bound && bit_test(input_vars, tid) && old_loc < map_cap &&
          loc_map[old_loc] != old_loc) {
        copy[i + 3u] = loc_map[old_loc];
        changed = true;
      }
    } else if (op == SPV_OP_MEMBER_DECORATE && wc >= 5u &&
               copy[i + 3u] == SPV_DECORATION_LOCATION) {
      uint32_t tid = copy[i + 1u];
      uint32_t old_loc = copy[i + 4u];
      if (tid < bound && bit_test(input_structs, tid) && old_loc < map_cap &&
          loc_map[old_loc] != old_loc) {
        copy[i + 4u] = loc_map[old_loc];
        changed = true;
      }
    }
    i += wc;
  }

  free(input_vars);
  free(input_structs);
  if (!changed) {
    free(copy);
    return false;
  }
  *out_words = copy;
  *out_bytes = in_bytes;
  return true;
}

/* --- Minimal WGSL varying parser --- */

static inline bool is_ident_start(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static inline bool is_ident_char(char c) {
  return is_ident_start(c) || (c >= '0' && c <= '9');
}

static size_t wgsl_skip_ws_comments(const char *s, size_t len, size_t pos) {
  while (pos < len) {
    unsigned char c = (unsigned char)s[pos];
    if (isspace(c)) {
      pos++;
      continue;
    }
    if (pos + 1u < len && s[pos] == '/' && s[pos + 1u] == '/') {
      pos += 2u;
      while (pos < len && s[pos] != '\n') pos++;
      continue;
    }
    if (pos + 1u < len && s[pos] == '/' && s[pos + 1u] == '*') {
      pos += 2u;
      while (pos + 1u < len && !(s[pos] == '*' && s[pos + 1u] == '/')) pos++;
      pos = (pos + 1u < len) ? (pos + 2u) : len;
      continue;
    }
    break;
  }
  return pos;
}

static bool wgsl_read_ident(const char *s, size_t len, size_t *io_pos,
                            const char **out_ptr, size_t *out_len) {
  size_t p = wgsl_skip_ws_comments(s, len, *io_pos);
  if (p >= len || !is_ident_start(s[p])) return false;
  size_t start = p;
  p++;
  while (p < len && is_ident_char(s[p])) p++;
  *out_ptr = s + start;
  *out_len = p - start;
  *io_pos = p;
  return true;
}

static bool wgsl_match_balanced(const char *s, size_t len, size_t *io_pos,
                                char open_ch, char close_ch,
                                size_t *out_inner_start, size_t *out_inner_end) {
  size_t p = wgsl_skip_ws_comments(s, len, *io_pos);
  if (p >= len || s[p] != open_ch) return false;
  size_t start = p + 1u;
  int depth = 1;
  p++;
  while (p < len && depth > 0) {
    p = wgsl_skip_ws_comments(s, len, p);
    if (p >= len) break;
    if (s[p] == open_ch) depth++;
    else if (s[p] == close_ch) depth--;
    p++;
  }
  if (depth != 0) return false;
  *out_inner_start = start;
  *out_inner_end = p - 1u;
  *io_pos = p;
  return true;
}

static bool wgsl_find_struct_body(const char *s, size_t len,
                                  const char *name, size_t name_len,
                                  size_t *out_start, size_t *out_end) {
  size_t p = 0u;
  while (p < len) {
    p = wgsl_skip_ws_comments(s, len, p);
    if (p >= len) break;
    if (is_ident_start(s[p])) {
      const char *tok = NULL;
      size_t tlen = 0u;
      if (!wgsl_read_ident(s, len, &p, &tok, &tlen)) break;
      if (tlen == 6u && memcmp(tok, "struct", 6u) == 0) {
        const char *sname = NULL;
        size_t slen = 0u;
        size_t save = p;
        if (wgsl_read_ident(s, len, &p, &sname, &slen) &&
            slen == name_len && memcmp(sname, name, name_len) == 0) {
          if (wgsl_match_balanced(s, len, &p, '{', '}', out_start, out_end)) {
            return true;
          }
        }
        p = save;
      }
      continue;
    }
    p++;
  }
  return false;
}

static void varying_list_push(kido_vk_varying_list_t *out,
                              uint32_t loc,
                              const char *name,
                              size_t name_len,
                              const char *type_str,
                              bool strip_in_prefix) {
  if (!out || out->count >= KIDO_VK_MAX_VARYINGS || !name || name_len == 0u) return;
  if (strip_in_prefix && name_len > 3u && memcmp(name, "in_", 3u) == 0) {
    name += 3u;
    name_len -= 3u;
  }
  if (name_len >= KIDO_VK_VARYING_NAME_CAP) name_len = KIDO_VK_VARYING_NAME_CAP - 1u;
  for (uint32_t i = 0u; i < out->count; i++) {
    if (out->items[i].location == loc) return;
  }
  kido_vk_varying_t *v = &out->items[out->count++];
  v->location = loc;
  memcpy(v->name, name, name_len);
  v->name[name_len] = '\0';
  if (type_str && type_str[0] != '\0') {
    size_t tlen = strlen(type_str);
    if (tlen >= KIDO_VK_VARYING_TYPE_CAP) tlen = KIDO_VK_VARYING_TYPE_CAP - 1u;
    memcpy(v->type_str, type_str, tlen);
    v->type_str[tlen] = '\0';
  } else {
    v->type_str[0] = '\0';
  }
}

static void wgsl_parse_location_list(const char *s,
                                     size_t start,
                                     size_t end,
                                     bool strip_in_prefix,
                                     kido_vk_varying_list_t *out) {
  size_t p = start;
  while (p < end) {
    bool has_loc = false;
    bool has_builtin = false;
    uint32_t loc_val = 0u;

    /* Consume leading @attributes on this field/parameter. */
    for (;;) {
      p = wgsl_skip_ws_comments(s, end, p);
      if (p >= end || s[p] != '@') break;
      p++;
      const char *aname = NULL;
      size_t alen = 0u;
      if (!wgsl_read_ident(s, end, &p, &aname, &alen)) break;
      size_t peek = wgsl_skip_ws_comments(s, end, p);
      if (peek < end && s[peek] == '(') {
        size_t a_start = 0u, a_end = 0u;
        if (!wgsl_match_balanced(s, end, &p, '(', ')', &a_start, &a_end)) return;
        if (alen == 8u && memcmp(aname, "location", 8u) == 0) {
          size_t ap = wgsl_skip_ws_comments(s, a_end, a_start);
          if (ap < a_end && isdigit((unsigned char)s[ap])) {
            uint64_t val = 0ULL;
            while (ap < a_end && isdigit((unsigned char)s[ap])) {
              val = val * 10ULL + (uint64_t)(s[ap] - '0');
              if (val > 1024ULL) break;
              ap++;
            }
            if (val <= 1024ULL) {
              has_loc = true;
              loc_val = (uint32_t)val;
            }
          }
        } else if (alen == 7u && memcmp(aname, "builtin", 7u) == 0) {
          has_builtin = true;
        }
      }
    }

    p = wgsl_skip_ws_comments(s, end, p);
    if (p >= end) break;
    if (s[p] == ',') {
      p++;
      continue;
    }

    const char *fname = NULL;
    size_t flen = 0u;
    bool have_colon = false;
    if (wgsl_read_ident(s, end, &p, &fname, &flen)) {
      p = wgsl_skip_ws_comments(s, end, p);
      if (p < end && s[p] == ':') {
        p++;
        have_colon = true;
      }
    }

    /* Parse and normalize type expression until next top-level comma. */
    char type_buf[KIDO_VK_VARYING_TYPE_CAP];
    size_t tpos = 0u;
    int paren = 0, angle = 0, brack = 0, brace = 0;
    while (p < end) {
      p = wgsl_skip_ws_comments(s, end, p);
      if (p >= end) break;
      char c = s[p++];
      if (c == ',' && paren == 0 && angle == 0 && brack == 0 && brace == 0) break;
      if (c == '(') paren++;
      else if (c == ')' && paren > 0) paren--;
      else if (c == '<') angle++;
      else if (c == '>' && angle > 0) angle--;
      else if (c == '[') brack++;
      else if (c == ']' && brack > 0) brack--;
      else if (c == '{') brace++;
      else if (c == '}' && brace > 0) brace--;
      if (have_colon && !isspace((unsigned char)c) && tpos + 1u < sizeof(type_buf)) {
        type_buf[tpos++] = c;
      }
    }
    type_buf[tpos] = '\0';
    if (have_colon && has_loc && !has_builtin) {
      varying_list_push(out, loc_val, fname, flen, type_buf, strip_in_prefix);
    }
  }

  /* Non-sequential or gapped location assignment proves explicit [[user(locnN)]] attributes. */
  if (out->count > 0u) {
    uint64_t seen = 0ULL;
    uint32_t max_loc = 0u;
    for (uint32_t i = 0u; i < out->count; i++) {
      uint32_t l = out->items[i].location;
      if (l >= 64u) {
        out->has_explicit_locations = true;
        break;
      }
      seen |= (1ULL << l);
      if (l > max_loc) max_loc = l;
    }
    if (!out->has_explicit_locations && max_loc >= out->count) {
      out->has_explicit_locations = true;
    } else if (!out->has_explicit_locations && out->count < 64u) {
      uint64_t expected = (1ULL << out->count) - 1ULL;
      if (seen != expected) out->has_explicit_locations = true;
    }
  }
}

bool kido_vk_wgsl_parse_varyings(const char *wgsl,
                                 size_t wgsl_len,
                                 bool is_vertex,
                                 kido_vk_varying_list_t *out) {
  if (!out) return false;
  memset(out, 0, sizeof(*out));
  if (!wgsl || wgsl_len == 0u) return false;

  const char *stage_attr = is_vertex ? "vertex" : "fragment";
  size_t stage_attr_len = strlen(stage_attr);

  size_t p = 0u;
  while (p < wgsl_len) {
    p = wgsl_skip_ws_comments(wgsl, wgsl_len, p);
    if (p >= wgsl_len) break;
    if (wgsl[p] != '@') {
      p++;
      continue;
    }
    p++;
    const char *attr = NULL;
    size_t alen = 0u;
    if (!wgsl_read_ident(wgsl, wgsl_len, &p, &attr, &alen)) continue;
    if (alen != stage_attr_len || memcmp(attr, stage_attr, stage_attr_len) != 0) continue;

    /* Skip any additional @attributes before `fn`. */
    for (;;) {
      p = wgsl_skip_ws_comments(wgsl, wgsl_len, p);
      if (p >= wgsl_len || wgsl[p] != '@') break;
      p++;
      const char *a2 = NULL;
      size_t a2l = 0u;
      if (!wgsl_read_ident(wgsl, wgsl_len, &p, &a2, &a2l)) break;
      size_t pk = wgsl_skip_ws_comments(wgsl, wgsl_len, p);
      if (pk < wgsl_len && wgsl[pk] == '(') {
        size_t s0 = 0u, e0 = 0u;
        if (!wgsl_match_balanced(wgsl, wgsl_len, &p, '(', ')', &s0, &e0)) return false;
      }
    }

    const char *fn_kw = NULL;
    size_t fn_kw_len = 0u;
    if (!wgsl_read_ident(wgsl, wgsl_len, &p, &fn_kw, &fn_kw_len) ||
        fn_kw_len != 2u || memcmp(fn_kw, "fn", 2u) != 0) {
      continue;
    }
    const char *fn_name = NULL;
    size_t fn_name_len = 0u;
    if (!wgsl_read_ident(wgsl, wgsl_len, &p, &fn_name, &fn_name_len)) return false;

    size_t param_start = 0u, param_end = 0u;
    if (!wgsl_match_balanced(wgsl, wgsl_len, &p, '(', ')', &param_start, &param_end)) {
      return false;
    }

    if (!is_vertex) {
      /* Fragment stage: parse @location(N) parameters directly. */
      wgsl_parse_location_list(wgsl, param_start, param_end, true, out);
      if (out->count == 0u) {
        /* Fallback: fragment entry point taking a stage-in struct parameter. */
        size_t pp = param_start;
        while (pp < param_end) {
          pp = wgsl_skip_ws_comments(wgsl, param_end, pp);
          if (pp >= param_end) break;
          if (wgsl[pp] == ':') {
            pp++;
            const char *tname = NULL;
            size_t tlen = 0u;
            if (wgsl_read_ident(wgsl, param_end, &pp, &tname, &tlen)) {
              size_t bstart = 0u, bend = 0u;
              if (wgsl_find_struct_body(wgsl, wgsl_len, tname, tlen, &bstart, &bend)) {
                wgsl_parse_location_list(wgsl, bstart, bend, true, out);
              }
            }
          } else {
            pp++;
          }
        }
      }
      return true;
    }

    /* Vertex stage: parse `-> <RetStruct>` and reflect its struct fields. */
    p = wgsl_skip_ws_comments(wgsl, wgsl_len, p);
    if (p + 1u >= wgsl_len || wgsl[p] != '-' || wgsl[p + 1u] != '>') return true;
    p += 2u;
    for (;;) {
      p = wgsl_skip_ws_comments(wgsl, wgsl_len, p);
      if (p >= wgsl_len || wgsl[p] != '@') break;
      p++;
      const char *ra = NULL;
      size_t ral = 0u;
      if (!wgsl_read_ident(wgsl, wgsl_len, &p, &ra, &ral)) break;
      size_t pk = wgsl_skip_ws_comments(wgsl, wgsl_len, p);
      if (pk < wgsl_len && wgsl[pk] == '(') {
        size_t s0 = 0u, e0 = 0u;
        if (!wgsl_match_balanced(wgsl, wgsl_len, &p, '(', ')', &s0, &e0)) return false;
      }
    }
    const char *ret_ty = NULL;
    size_t ret_ty_len = 0u;
    if (!wgsl_read_ident(wgsl, wgsl_len, &p, &ret_ty, &ret_ty_len)) return true;

    size_t body_start = 0u, body_end = 0u;
    if (wgsl_find_struct_body(wgsl, wgsl_len, ret_ty, ret_ty_len, &body_start, &body_end)) {
      wgsl_parse_location_list(wgsl, body_start, body_end, false, out);
    }
    return true;
  }

  return false;
}

static const char *trim_leading_underscores(const char *s) {
  while (*s == '_') s++;
  return s;
}

typedef enum {
  WGSL_SCALAR_OTHER = 0,
  WGSL_SCALAR_F32 = 1,
  WGSL_SCALAR_F16 = 2,
  WGSL_SCALAR_INT32 = 3,
} wgsl_scalar_class_t;

static bool parse_wgsl_io_type(const char *t, wgsl_scalar_class_t *out_cls, uint32_t *out_comps) {
  if (!t || t[0] == '\0') return false;
  uint32_t comps = 1u;
  const char *elem = t;
  if (strncmp(t, "vec", 3u) == 0 && (t[3] >= '2' && t[3] <= '4') && t[4] == '<') {
    comps = (uint32_t)(t[3] - '0');
    elem = t + 5;
  }
  size_t elen = strlen(elem);
  if (comps > 1u) {
    if (elen == 0u || elem[elen - 1u] != '>') return false;
    elen--;
  }
  if (elen == 3u && memcmp(elem, "f32", 3u) == 0) {
    *out_cls = WGSL_SCALAR_F32;
  } else if (elen == 3u && memcmp(elem, "f16", 3u) == 0) {
    *out_cls = WGSL_SCALAR_F16;
  } else if (elen == 3u && (memcmp(elem, "u32", 3u) == 0 || memcmp(elem, "i32", 3u) == 0)) {
    *out_cls = WGSL_SCALAR_INT32;
  } else {
    return false;
  }
  *out_comps = comps;
  return true;
}

static bool varying_types_compatible(const char *vs_type, const char *fs_type) {
  if (!vs_type || !fs_type || vs_type[0] == '\0' || fs_type[0] == '\0') return true;
  if (strcmp(vs_type, fs_type) == 0) return true;
  wgsl_scalar_class_t vc = WGSL_SCALAR_OTHER, fc = WGSL_SCALAR_OTHER;
  uint32_t vn = 0u, fn = 0u;
  if (parse_wgsl_io_type(vs_type, &vc, &vn) && parse_wgsl_io_type(fs_type, &fc, &fn)) {
    return vc == fc && vn >= fn;
  }
  return false;
}

static const kido_vk_varying_t *find_varying_at_loc(const kido_vk_varying_list_t *list, uint32_t loc) {
  for (uint32_t i = 0u; i < list->count && i < KIDO_VK_MAX_VARYINGS; i++) {
    if (list->items[i].location == loc) return &list->items[i];
  }
  return NULL;
}

bool kido_vk_compute_varying_remap(const kido_vk_varying_list_t *vs_out,
                                   const kido_vk_varying_list_t *fs_in,
                                   uint32_t *out_map,
                                   uint32_t map_cap,
                                   bool *out_changed) {
  if (!vs_out || !fs_in || !out_map || map_cap == 0u || !out_changed) return false;
  for (uint32_t i = 0u; i < map_cap; i++) out_map[i] = i;
  *out_changed = false;
  if (fs_in->count == 0u) return true;
  if (vs_out->count == 0u) return false;

  /* Preserve explicit Metal [[user(locnN)]] bindings whenever all FS inputs already match
     exact-type VS outputs at the same locations (explicit tags outrank member names). */
  if (vs_out->has_explicit_locations || fs_in->has_explicit_locations) {
    bool all_match_at_loc = true;
    for (uint32_t fi = 0u; fi < fs_in->count && fi < KIDO_VK_MAX_VARYINGS; fi++) {
      const kido_vk_varying_t *f = &fs_in->items[fi];
      const kido_vk_varying_t *v = find_varying_at_loc(vs_out, f->location);
      bool exact_type = (!v || (v->type_str[0] != '\0' && f->type_str[0] != '\0'))
                            ? (v && strcmp(v->type_str, f->type_str) == 0)
                            : (v != NULL);
      if (!v || !exact_type) {
        all_match_at_loc = false;
        break;
      }
    }
    if (all_match_at_loc) {
      *out_changed = false;
      return true;
    }
  }

  bool mapped[KIDO_VK_MAX_VARYINGS];
  uint32_t dst_for_item[KIDO_VK_MAX_VARYINGS];
  memset(mapped, 0, sizeof(mapped));
  memset(dst_for_item, 0, sizeof(dst_for_item));

  uint64_t used_dst_mask = 0ULL;

  for (uint32_t fi = 0u; fi < fs_in->count && fi < KIDO_VK_MAX_VARYINGS; fi++) {
    const kido_vk_varying_t *f = &fs_in->items[fi];
    if (f->location >= map_cap || f->location >= 64u) return false;
    if (f->name[0] == '\0') continue;

    int match_vi = -1;
    uint32_t exact_matches = 0u;
    for (uint32_t vi = 0u; vi < vs_out->count && vi < KIDO_VK_MAX_VARYINGS; vi++) {
      if (strcmp(vs_out->items[vi].name, f->name) == 0 &&
          varying_types_compatible(vs_out->items[vi].type_str, f->type_str)) {
        match_vi = (int)vi;
        exact_matches++;
      }
    }
    if (exact_matches > 1u) return false;
    if (exact_matches == 0u) {
      const char *ft = trim_leading_underscores(f->name);
      if (ft[0] != '\0') {
        int cand = -1;
        uint32_t ncand = 0u;
        for (uint32_t vi = 0u; vi < vs_out->count && vi < KIDO_VK_MAX_VARYINGS; vi++) {
          if (strcmp(trim_leading_underscores(vs_out->items[vi].name), ft) == 0 &&
              varying_types_compatible(vs_out->items[vi].type_str, f->type_str)) {
            cand = (int)vi;
            ncand++;
          }
        }
        if (ncand == 1u) match_vi = cand;
      }
    }

    if (match_vi >= 0) {
      uint32_t vloc = vs_out->items[match_vi].location;
      if (vloc >= map_cap || vloc >= 64u) return false;
      if (used_dst_mask & (1ULL << vloc)) return false;
      used_dst_mask |= (1ULL << vloc);
      mapped[fi] = true;
      dst_for_item[fi] = vloc;
    }
  }

  /* Every remaining FS input must match an unclaimed, type-compatible VS output at its
     declared location; never relocate unmatched inputs to arbitrary non-produced locations. */
  for (uint32_t fi = 0u; fi < fs_in->count && fi < KIDO_VK_MAX_VARYINGS; fi++) {
    if (mapped[fi]) continue;
    const kido_vk_varying_t *f = &fs_in->items[fi];
    uint32_t floc = f->location;
    if (floc >= map_cap || floc >= 64u) return false;
    if ((used_dst_mask & (1ULL << floc)) != 0ULL) return false;
    const kido_vk_varying_t *v = find_varying_at_loc(vs_out, floc);
    if (!v || !varying_types_compatible(v->type_str, f->type_str)) return false;
    used_dst_mask |= (1ULL << floc);
    dst_for_item[fi] = floc;
    mapped[fi] = true;
  }

  bool any_changed = false;
  for (uint32_t fi = 0u; fi < fs_in->count && fi < KIDO_VK_MAX_VARYINGS; fi++) {
    if (!mapped[fi]) return false;
    uint32_t floc = fs_in->items[fi].location;
    out_map[floc] = dst_for_item[fi];
    if (dst_for_item[fi] != floc) any_changed = true;
  }
  *out_changed = any_changed;
  return true;
}
