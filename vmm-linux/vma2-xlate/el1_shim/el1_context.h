/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef KIDO_VMA2_EL1_CONTEXT_H
#define KIDO_VMA2_EL1_CONTEXT_H

#include <stddef.h>
#include <stdint.h>

/* XNU arm_saved_state64_t ABI prefix (flavor 0x15). */
typedef struct {
    uint32_t flavor;
    uint32_t count;
    uint64_t x[31]; /* x0..x28, fp (x29), lr (x30) */
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t pad;
    uint64_t far;
    uint32_t esr;
} __attribute__((packed)) el1_saved_state64_t;

_Static_assert(offsetof(el1_saved_state64_t, pc) == 0x108, "saved_state64 pc offset");
_Static_assert(offsetof(el1_saved_state64_t, far) == 0x118, "saved_state64 far offset");
_Static_assert(offsetof(el1_saved_state64_t, esr) == 0x120, "saved_state64 esr offset");

/* XNU arm_context_t NEON save-area offsets relative to el1_saved_state64_t base. */
#define EL1_SAVED_STATE64_FLAVOR 0x15u
#define EL1_NEON_STATE64_FLAVOR  0x17u
#define EL1_CTX_NEON_FLAVOR_OFF  0x130u
#define EL1_CTX_NEON_Q_OFF       0x140u
#define EL1_CTX_NEON_FPSR_OFF    0x340u
#define EL1_CTX_NEON_FPCR_OFF    0x344u

/* Return codes shared with the EL1 exception hook trampoline. */
#define EL1_SHIM_HANDLED    0
#define EL1_SHIM_UNHANDLED  1
#define EL1_SHIM_DATA_ABORT 2

static inline uint64_t el1_get_reg(const el1_saved_state64_t *ss, uint32_t r) {
    return (r & 31u) == 31u ? 0ULL : ss->x[r & 31u];
}

static inline uint64_t el1_get_reg_sp(const el1_saved_state64_t *ss, uint32_t r) {
    return (r & 31u) == 31u ? ss->sp : ss->x[r & 31u];
}

static inline void el1_set_reg(el1_saved_state64_t *ss, uint32_t r, uint64_t val) {
    if ((r & 31u) != 31u) {
        ss->x[r & 31u] = val;
    }
}

static inline void el1_set_reg_sp(el1_saved_state64_t *ss, uint32_t r, uint64_t val) {
    if ((r & 31u) == 31u) {
        ss->sp = val;
    } else {
        ss->x[r & 31u] = val;
    }
}

static inline volatile uint32_t *el1_ctx_u32(el1_saved_state64_t *ss, uint32_t off) {
    return (volatile uint32_t *)((uint8_t *)ss + off);
}

static inline int el1_neon_state_ok(el1_saved_state64_t *ss) {
    return *el1_ctx_u32(ss, EL1_CTX_NEON_FLAVOR_OFF) == EL1_NEON_STATE64_FLAVOR;
}

static inline void el1_read_qreg(el1_saved_state64_t *ss, uint32_t r, uint64_t out[2]) {
    const volatile uint64_t *q =
        (const volatile uint64_t *)((uint8_t *)ss + EL1_CTX_NEON_Q_OFF + 16u * (r & 31u));
    out[0] = q[0];
    out[1] = q[1];
}

static inline void el1_write_qreg(el1_saved_state64_t *ss, uint32_t r, const uint64_t in[2]) {
    volatile uint64_t *q =
        (volatile uint64_t *)((uint8_t *)ss + EL1_CTX_NEON_Q_OFF + 16u * (r & 31u));
    q[0] = in[0];
    q[1] = in[1];
}

#endif /* KIDO_VMA2_EL1_CONTEXT_H */
