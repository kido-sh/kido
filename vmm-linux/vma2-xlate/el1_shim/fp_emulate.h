/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef KIDO_VMA2_FP_EMULATE_H
#define KIDO_VMA2_FP_EMULATE_H

#include <stdint.h>

/* Integer-only emulation of FEAT_JSCVT (FJCVTZS) and FEAT_FRINTTS
 * (FRINT32Z/X, FRINT64Z/X scalar and vector) for -mgeneral-regs-only EL1 code.
 *
 * Encodings:
 *   FJCVTZS Wd, Dn           mask 0xfffffc00, match 0x1e7e0000
 *   FRINT32/64 Z/X (scalar)  mask 0xffbe7c00, match 0x1e284000
 *   FRINT32/64 Z/X (vector)  mask 0x9fbfec00, match 0x0e21e800
 */

#define EL1_FPSR_IOC 0x01u
#define EL1_FPSR_IXC 0x10u
#define EL1_FPSR_IDC 0x80u
#define EL1_FPCR_FZ  (1u << 24)
#define EL1_RMODE_RZ 3u

#define EL1_FP_RES_NONE 0u
#define EL1_FP_RES_VREG 1u
#define EL1_FP_RES_WREG 2u

struct el1_ieee_fmt {
    uint32_t frac_bits;
    uint32_t exp_bits;
};

static inline uint64_t el1_round_ieee_int(uint64_t bits, struct el1_ieee_fmt fmt,
                                          uint32_t limit_bits, uint32_t rmode,
                                          int flush_subnorm, uint32_t *flags) {
    const uint32_t fb = fmt.frac_bits;
    const uint32_t eb = fmt.exp_bits;
    const uint32_t sign_bit = fb + eb;
    const int32_t bias = (int32_t)((1u << (eb - 1u)) - 1u);
    const uint64_t exp_mask = (1ULL << eb) - 1ULL;
    const uint64_t frac_mask = (1ULL << fb) - 1ULL;
    const uint64_t biased_exp = (bits >> fb) & exp_mask;
    const uint64_t frac = bits & frac_mask;
    const uint64_t sign = bits & (1ULL << sign_bit);
    const int neg = (sign != 0ULL);
    const uint64_t min_val = (1ULL << sign_bit) |
                             ((uint64_t)(bias + (int32_t)limit_bits) << fb);
    const int32_t exp = (int32_t)biased_exp - bias;

    if (biased_exp == 0ULL && frac == 0ULL) {
        return bits;
    }
    if (biased_exp == 0ULL && flush_subnorm) {
        *flags |= EL1_FPSR_IDC;
        return sign;
    }
    if (biased_exp == exp_mask || exp > (int32_t)limit_bits) {
        *flags |= EL1_FPSR_IOC;
        return min_val;
    }
    if (exp >= (int32_t)fb) {
        if (exp == (int32_t)limit_bits && bits != min_val) {
            *flags |= EL1_FPSR_IOC;
            return min_val;
        }
        return bits;
    }

    const uint64_t mant = (biased_exp != 0ULL ? (1ULL << fb) : 0ULL) | frac;
    uint64_t ipart = 0ULL;
    uint32_t rem_cmp = 1u; /* 0: exact, 1: < 0.5, 2: == 0.5, 3: > 0.5 */
    if (exp >= -1) {
        const uint32_t shift = fb - (uint32_t)exp;
        const uint64_t half = 1ULL << (shift - 1u);
        const uint64_t low = mant & ((half << 1) - 1ULL);
        ipart = mant >> shift;
        if (low == 0ULL) {
            rem_cmp = 0u;
        } else if (low < half) {
            rem_cmp = 1u;
        } else if (low == half) {
            rem_cmp = 2u;
        } else {
            rem_cmp = 3u;
        }
    }

    if (rem_cmp != 0u) {
        int round_up = 0;
        if (rmode == 0u) {
            round_up = (rem_cmp == 3u) || (rem_cmp == 2u && ((ipart & 1ULL) != 0ULL));
        } else if (rmode == 1u) {
            round_up = !neg;
        } else if (rmode == 2u) {
            round_up = neg;
        }
        ipart += (uint64_t)round_up;
    }

    const uint64_t max_mag = (1ULL << limit_bits) - (neg ? 0ULL : 1ULL);
    if (ipart > max_mag) {
        *flags |= EL1_FPSR_IOC;
        return min_val;
    }
    if (rem_cmp != 0u) {
        *flags |= EL1_FPSR_IXC;
    }
    if (ipart == 0ULL) {
        return sign;
    }

    const uint32_t msb = 63u - (uint32_t)__builtin_clzll(ipart);
    const uint64_t out_frac = (ipart << (fb - msb)) & frac_mask;
    return sign | ((uint64_t)(bias + (int32_t)msb) << fb) | out_frac;
}

static inline uint32_t el1_fjcvtzs_core(uint64_t bits, int flush_subnorm,
                                        uint32_t *z_flag, uint32_t *flags) {
    const uint32_t sign = (uint32_t)(bits >> 63);
    const int32_t exp = (int32_t)((bits >> 52) & 0x7ffu) - 1023;
    const uint64_t frac = bits & 0x000fffffffffffffULL;

    *z_flag = 0u;
    if (exp >= 84) {
        *flags |= EL1_FPSR_IOC;
        return 0u;
    }
    if (exp < 0) {
        if ((bits << 1) == 0ULL) {
            *z_flag = sign ? 0u : 1u;
        } else if (exp == -1023 && flush_subnorm) {
            *flags |= EL1_FPSR_IDC;
        } else {
            *flags |= EL1_FPSR_IXC;
        }
        return 0u;
    }

    const uint64_t mant = (1ULL << 52) | frac;
    const uint64_t mag = (exp >= 52) ? (mant << (exp - 52)) : (mant >> (52 - exp));
    const int has_frac = (exp < 52) && ((mant & ((1ULL << (52 - exp)) - 1ULL)) != 0ULL);
    const int in_range = (exp < 31) || (exp == 31 && sign != 0u && (frac >> 21) == 0ULL);
    if (!in_range) {
        *flags |= EL1_FPSR_IOC;
    } else if (has_frac) {
        *flags |= EL1_FPSR_IXC;
    }
    *z_flag = (in_range && !has_frac) ? 1u : 0u;
    return sign ? (uint32_t)(0u - (uint32_t)mag) : (uint32_t)mag;
}

static inline int el1_is_fp_round_or_jscvt(uint32_t w) {
    return (w & 0xfffffc00u) == 0x1e7e0000u ||
           (w & 0xffbe7c00u) == 0x1e284000u ||
           (w & 0x9fbfec00u) == 0x0e21e800u;
}

/* Emulate FJCVTZS / FRINT32 / FRINT64 using v[0..1] = Vn on entry.
 * Return encoding:
 *   bits [7:0]  : EL1_FP_RES_NONE / EL1_FP_RES_VREG / EL1_FP_RES_WREG
 *   bits [15:8] : FPSR exception bits to OR in
 *   bit  [16]   : NZCV.Z flag for EL1_FP_RES_WREG (NZCV becomes 0Z00)
 */
static inline uint32_t el1_fp_emulate_regs(uint32_t w, uint64_t v[2], uint32_t fpcr) {
    const int flush = (fpcr & EL1_FPCR_FZ) != 0u;
    uint32_t flags = 0u;

    if ((w & 0xfffffc00u) == 0x1e7e0000u) {
        uint32_t z = 0u;
        v[0] = (uint64_t)el1_fjcvtzs_core(v[0], flush, &z, &flags);
        return EL1_FP_RES_WREG | (flags << 8) | (z << 16);
    }

    const int is_scalar = (w & 0xffbe7c00u) == 0x1e284000u;
    if (!is_scalar && (w & 0x9fbfec00u) != 0x0e21e800u) {
        return EL1_FP_RES_NONE;
    }

    const uint32_t is_f64 = (w >> 22) & 1u;
    const uint32_t q_bit = (w >> 30) & 1u;
    if (!is_scalar && is_f64 && !q_bit) {
        return EL1_FP_RES_NONE; /* reserved vector form */
    }

    const uint32_t use_fpcr_rm = (w >> (is_scalar ? 15u : 29u)) & 1u;
    const uint32_t limit = ((w >> (is_scalar ? 16u : 12u)) & 1u) ? 63u : 31u;
    const uint32_t rmode = use_fpcr_rm ? ((fpcr >> 22) & 3u) : EL1_RMODE_RZ;
    const uint32_t active_halves = (is_scalar || !q_bit) ? 1u : 2u;
    const struct el1_ieee_fmt f32 = {23u, 8u};
    const struct el1_ieee_fmt f64 = {52u, 11u};

    for (uint32_t i = 0u; i < 2u; ++i) {
        const uint64_t in = v[i];
        if (i >= active_halves) {
            v[i] = 0ULL;
        } else if (is_f64) {
            v[i] = el1_round_ieee_int(in, f64, limit, rmode, flush, &flags);
        } else {
            uint64_t lo = el1_round_ieee_int(in & 0xffffffffULL, f32, limit, rmode, flush, &flags);
            if (is_scalar) {
                v[i] = lo;
            } else {
                uint64_t hi = el1_round_ieee_int(in >> 32, f32, limit, rmode, flush, &flags);
                v[i] = lo | (hi << 32);
            }
        }
    }

    return EL1_FP_RES_VREG | (flags << 8);
}

#endif /* KIDO_VMA2_FP_EMULATE_H */
