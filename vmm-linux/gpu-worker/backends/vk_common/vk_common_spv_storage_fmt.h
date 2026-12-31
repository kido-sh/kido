/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Capability-gated SPIR-V storage image format specialization for GPUs lacking
 * shaderStorageImageWriteWithoutFormat or shaderStorageImageReadWithoutFormat.
 */
#ifndef KIDO_VK_SPV_STORAGE_FMT_H
#define KIDO_VK_SPV_STORAGE_FMT_H

#include "vk_common_gfx_util.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <vulkan/vulkan.h>

/*
 * Map a concrete Vulkan texture format to a SPIR-V ImageFormat literal.
 * For VK_FORMAT_B8G8R8A8_UNORM (which has no SPIR-V storage image format),
 * maps to Rgba8 (4) and sets *out_swap_rb = true so the shader swaps R and B
 * against a mutable VK_FORMAT_R8G8B8A8_UNORM storage image view.
 */
bool kido_vk_format_to_spv_image_format(VkFormat fmt,
                                        uint32_t *out_spv_fmt,
                                        bool *out_needs_extended,
                                        bool *out_swap_rb);

/*
 * Return true when a BGRA8 storage texture must use a mutable RGBA8 storage
 * image view paired with shader R/B channel swizzling. Whenever either
 * shaderStorageImageWriteWithoutFormat or shaderStorageImageReadWithoutFormat
 * is absent, storage shaders specialize BGRA8 bindings to Rgba8 + swap_rb, so
 * the bound storage image view must match VK_FORMAT_R8G8B8A8_UNORM.
 */
static inline bool kido_vk_bgra8_needs_rgba8_storage_fallback(
    VkFormat fmt,
    bool has_storage_image_write_without_format,
    bool has_storage_image_read_without_format) {
  return fmt == VK_FORMAT_B8G8R8A8_UNORM &&
         (!has_storage_image_write_without_format ||
          !has_storage_image_read_without_format);
}

/*
 * Intern and specialize per-binding OpTypeImage + OpTypePointer chains to
 * concrete SPIR-V formats keyed by the currently bound textures on target_set.
 * Never mutates a shared OpTypeImage in place, deduplicates identical
 * OpTypeImage operand tuples across original and specialized declarations, and
 * rejects arrayed/bindless unknown storage images cleanly.
 *
 * Caller frees *out_words with free().
 */
bool kido_vk_spv_specialize_storage_images(const uint32_t *in_words,
                                           size_t in_bytes,
                                           uint32_t target_set,
                                           const VkFormat bound_formats[KMTL_VK_MAX_GFX_TEXTURES],
                                           bool has_extended_formats,
                                           bool strip_write_without_fmt,
                                           bool strip_read_without_fmt,
                                           uint32_t **out_words,
                                           size_t *out_bytes,
                                           uint32_t *out_swap_rb_mask);

#endif /* KIDO_VK_SPV_STORAGE_FMT_H */
