/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Inter-stage SPIR-V linking helpers for binary AIR shaders:
 *   1. Inject missing OpCapability DrawParameters when BaseVertex/BaseInstance/
 *      DrawIndex builtins are referenced.
 *   2. Parse WGSL stage-I/O varying names and locations emitted by libair2 and
 *      remap fragment Input Location decorations to match vertex Output
 *      locations by varying field name (matching Apple Metal struct-member
 *      name linking when fragment shaders omit or reorder unused varyings).
 */
#ifndef KIDO_VK_SPV_LINK_H
#define KIDO_VK_SPV_LINK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIDO_VK_MAX_VARYINGS 32u
#define KIDO_VK_VARYING_NAME_CAP 128u
#define KIDO_VK_VARYING_TYPE_CAP 32u

typedef struct {
  uint32_t location;
  char name[KIDO_VK_VARYING_NAME_CAP];
  char type_str[KIDO_VK_VARYING_TYPE_CAP];
} kido_vk_varying_t;

typedef struct {
  kido_vk_varying_t items[KIDO_VK_MAX_VARYINGS];
  uint32_t count;
  bool has_explicit_locations;
} kido_vk_varying_list_t;

/*
 * Returns true if the SPIR-V module declares OpCapability DrawParameters (4427)
 * or references BuiltIn BaseVertex (4424), BaseInstance (4425), or DrawIndex (4426).
 */
bool kido_vk_spv_uses_draw_params(const uint32_t *words, size_t bytes);

/*
 * If the SPIR-V module references BuiltIn BaseVertex (4424), BaseInstance (4425),
 * or DrawIndex (4426) without declaring OpCapability DrawParameters (4427),
 * allocate and return a patched SPIR-V copy with OpCapability DrawParameters
 * inserted immediately after the 5-word SPIR-V header.
 * Returns true if a patched copy was produced (caller owns *out_words),
 * or false if no patch was needed or the input was malformed.
 */
bool kido_vk_spv_ensure_draw_params_cap(const uint32_t *in_words,
                                        size_t in_bytes,
                                        uint32_t **out_words,
                                        size_t *out_bytes);

/*
 * Returns true if the SPIR-V module declares at least one StorageClass Input
 * variable (or input struct member) with a Location decoration.
 */
bool kido_vk_spv_has_input_locations(const uint32_t *words, size_t bytes);

/*
 * Parse vertex stage output varyings (is_vertex=true) or fragment stage input
 * varyings (is_vertex=false) from WGSL text emitted by libair2.
 * Fragment input parameter names have any leading "in_" prefix stripped to match
 * the corresponding vertex output struct field names.
 */
bool kido_vk_wgsl_parse_varyings(const char *wgsl,
                                 size_t wgsl_len,
                                 bool is_vertex,
                                 kido_vk_varying_list_t *out);

/*
 * Compute a location remap table mapping fragment input locations (index) to
 * matching vertex output locations (value) by varying name.
 * Sets *out_changed = true iff at least one fragment input location changes.
 * Returns false on invalid arguments or unresolvable location collision.
 */
bool kido_vk_compute_varying_remap(const kido_vk_varying_list_t *vs_out,
                                   const kido_vk_varying_list_t *fs_in,
                                   uint32_t *out_map,
                                   uint32_t map_cap,
                                   bool *out_changed);

/*
 * Clone a fragment SPIR-V module and rewrite Location decorations ONLY on
 * StorageClass Input variables (leaving Output color attachments untouched).
 * Returns true and populates *out_words and *out_bytes iff at least one Location
 * decoration was rewritten; returns false otherwise (no allocation retained).
 */
bool kido_vk_spv_remap_frag_input_locations(const uint32_t *in_words,
                                            size_t in_bytes,
                                            const uint32_t *loc_map,
                                            uint32_t map_cap,
                                            uint32_t **out_words,
                                            size_t *out_bytes);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_VK_SPV_LINK_H */
