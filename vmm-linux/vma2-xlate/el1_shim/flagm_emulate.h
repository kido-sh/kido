/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef KIDO_VMA2_FLAGM_EMULATE_H
#define KIDO_VMA2_FLAGM_EMULATE_H

#include <stdint.h>

/* FEAT_FlagM (ARMv8.4) and FEAT_FlagM2 (ARMv8.5) NZCV emulation:
 *   CFINV                    0xd500401f
 *   XAFLAG                   0xd500403f
 *   AXFLAG                   0xd500405f
 *   SETF8  Wn / SETF16 Wn    mask 0xffffbc1f, match 0x3a00080d
 *   RMIF   Xn, #shift, #mask mask 0xffe07c10, match 0xba000400
 */

#define EL1_FLAG_N     8u
#define EL1_FLAG_Z     4u
#define EL1_FLAG_C     2u
#define EL1_FLAG_V     1u
#define EL1_FLAGM_NONE 0xffffffffu

/* Returns new 4-bit NZCV value, or EL1_FLAGM_NONE if w is not a FlagM/FlagM2 op. */
static inline uint32_t el1_flagm_emulate(uint32_t w, uint32_t nzcv, uint64_t xn) {
    const uint32_t z = (nzcv & EL1_FLAG_Z) != 0u;
    const uint32_t c = (nzcv & EL1_FLAG_C) != 0u;
    const uint32_t v = (nzcv & EL1_FLAG_V) != 0u;

    if (w == 0xd500401fu) {
        return nzcv ^ EL1_FLAG_C;
    }
    if (w == 0xd500403fu) {
        return ((!c && !z) ? EL1_FLAG_N : 0u) |
               ((z && c) ? EL1_FLAG_Z : 0u) |
               ((c || z) ? EL1_FLAG_C : 0u) |
               ((!c && z) ? EL1_FLAG_V : 0u);
    }
    if (w == 0xd500405fu) {
        return ((z || v) ? EL1_FLAG_Z : 0u) | ((c && !v) ? EL1_FLAG_C : 0u);
    }
    if ((w & 0xffffbc1fu) == 0x3a00080du) {
        const uint32_t top = (w & 0x4000u) ? 15u : 7u;
        const uint32_t sign = (uint32_t)((xn >> top) & 1ULL);
        const uint32_t next = (uint32_t)((xn >> (top + 1u)) & 1ULL);
        const uint32_t is_zero = (xn & ((2ULL << top) - 1ULL)) == 0ULL;
        return (sign ? EL1_FLAG_N : 0u) |
               (is_zero ? EL1_FLAG_Z : 0u) |
               (nzcv & EL1_FLAG_C) |
               (sign ^ next);
    }
    if ((w & 0xffe07c10u) == 0xba000400u) {
        const uint32_t shift = (w >> 15) & 63u;
        const uint32_t mask = w & 15u;
        const uint32_t rotated =
            (uint32_t)(shift != 0u ? ((xn >> shift) | (xn << (64u - shift))) : xn);
        return (nzcv & ~mask) | (rotated & mask);
    }
    return EL1_FLAGM_NONE;
}

#endif /* KIDO_VMA2_FLAGM_EMULATE_H */
