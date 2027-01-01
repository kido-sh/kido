/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef KIDO_VMA2_A76_REWRITE_H
#define KIDO_VMA2_A76_REWRITE_H

#include <stdint.h>

/* Architectural execution space for ARMv8.2-A (Cortex-A76) 1:1 lowering. */
enum a76_exec_space {
    A76_SPACE_USER = 0,
    A76_SPACE_KERNEL = 1,
};

#define A76_INSN_NOP            0xd503201fu
#define A76_INSN_ISB            0xd5033fdfu
#define A76_INSN_RET            0xd65f03c0u
#define A76_INSN_ERET           0xd69f03e0u
#define A76_INSN_BR_BASE        0xd61f0000u
#define A76_INSN_BLR_BASE       0xd63f0000u
#define A76_INSN_MOV_XZR_BASE   0xaa1f03e0u
#define A76_INSN_TLBI_VMALLE1IS 0xd508831fu
#define A76_INSN_TLBI_VMALLE1   0xd508871fu

/* Returns non-zero if w is LDRAA or LDRAB (authenticated load; handled via EL1 trap). */
static inline int a76_is_ldr_auth(uint32_t w) {
    return (w & 0xff200400u) == 0xf8200400u;
}

/* 1:1 same-PC rewrite of a single 32-bit little-endian A64 instruction word.
 * Returns the replacement encoding, or w unchanged when no 1:1 rewrite applies.
 * HINT-space PACIBSP/AUTIBSP/BTI encodings are already hardware NOPs on ARMv8.2-A. */
static inline uint32_t a76_rewrite_word(uint32_t w, enum a76_exec_space space) {
    switch (w >> 24) {
    case 0xd5u: {
        /* SB -> ISB */
        if (w == 0xd50330ffu) {
            return A76_INSN_ISB;
        }
        /* MSR DIT, #imm and MSR TCO, #imm -> NOP (SSBS #imm and DAIFSet/Clr stay native) */
        if ((w & 0xfffff0ffu) == 0xd503405fu || (w & 0xfffff0ffu) == 0xd503409fu) {
            return A76_INSN_NOP;
        }
        /* MSR DIT/SSBS/TCO, Xt -> NOP */
        if ((w & 0xffffffe0u) == 0xd51b42a0u || (w & 0xffffffc0u) == 0xd51b42c0u) {
            return A76_INSN_NOP;
        }
        /* MRS Xt, DIT/SSBS/TCO -> MOV Xt, XZR */
        if ((w & 0xffffffe0u) == 0xd53b42a0u || (w & 0xffffffc0u) == 0xd53b42c0u) {
            return A76_INSN_MOV_XZR_BASE | (w & 31u);
        }
        if (space == A76_SPACE_USER) {
            /* FEAT_ECV: CNTVCTSS_EL0 -> CNTVCT_EL0, CNTPCTSS_EL0 -> CNTPCT_EL0 */
            uint32_t reg = w & ~31u;
            if (reg == 0xd53be0c0u || reg == 0xd53be0a0u) {
                return w & ~0x80u;
            }
        } else if ((w >> 12) == 0xd5088u) {
            /* Kernel EL1 TLBIOS / TLBIRANGE: preserve local CRm=6 as TLBI VMALLE1. */
            uint32_t crm = (w >> 8) & 15u;
            if (crm == 6u) {
                return A76_INSN_TLBI_VMALLE1;
            }
            if (crm != 3u && crm != 7u) {
                return A76_INSN_TLBI_VMALLE1IS;
            }
        }
        return w;
    }
    case 0xd6u:
        /* RETAA / RETAB -> RET */
        if ((w & 0xfffffbffu) == 0xd65f0bffu) {
            return A76_INSN_RET;
        }
        /* ERETAA / ERETAB -> ERET (kernel space only) */
        if (space == A76_SPACE_KERNEL && (w & 0xfffffbffu) == 0xd69f0bffu) {
            return A76_INSN_ERET;
        }
        /* BRAAZ / BRABZ -> BR Xn */
        if ((w & 0xfffff81fu) == 0xd61f081fu) {
            return A76_INSN_BR_BASE | (w & 0x000003e0u);
        }
        /* BLRAAZ / BLRABZ -> BLR Xn */
        if ((w & 0xfffff81fu) == 0xd63f081fu) {
            return A76_INSN_BLR_BASE | (w & 0x000003e0u);
        }
        return w;
    case 0xd7u:
        /* BRAA / BRAB -> BR Xn */
        if ((w & 0xfffff800u) == 0xd71f0800u) {
            return A76_INSN_BR_BASE | (w & 0x000003e0u);
        }
        /* BLRAA / BLRAB -> BLR Xn */
        if ((w & 0xfffff800u) == 0xd73f0800u) {
            return A76_INSN_BLR_BASE | (w & 0x000003e0u);
        }
        return w;
    case 0xdau:
        /* PAC*, AUT*, XPACI, XPACD -> NOP */
        if ((w & 0xffffc000u) == 0xdac10000u || (w & 0xfffff800u) == 0xdac14000u) {
            return A76_INSN_NOP;
        }
        return w;
    case 0x9au:
        /* PACGA Xd, Xn, Xm -> MOV Xd, XZR */
        if ((w & 0xffe0fc00u) == 0x9ac03000u) {
            return A76_INSN_MOV_XZR_BASE | (w & 31u);
        }
        return w;
    default:
        return w;
    }
}

#endif /* KIDO_VMA2_A76_REWRITE_H */
