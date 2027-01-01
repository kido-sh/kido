/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef KIDO_VMA2_SCALAR_MEM_H
#define KIDO_VMA2_SCALAR_MEM_H

#include <stdint.h>

/* Resolve one user VA to its writable/readable kernel alias.
 * Must return 0 on success or an EL1_SHIM_* status on fault. */
typedef int (*el1_resolve_byte_fn)(void *ctx, uint64_t va, int is_store, volatile uint8_t **kva_out);

/* Naturally aligned accesses stay single-copy atomic; unaligned accesses
 * pre-resolve up to two 4 KiB translation windows before touching memory so a
 * fault on the second page leaves guest memory unmodified. */
static inline int el1_scalar_access(void *ctx, el1_resolve_byte_fn resolve, uint64_t addr,
                                    uint32_t width, int is_store, uint64_t *val) {
    volatile uint8_t *parts[2] = {0, 0};
    int rc = resolve(ctx, addr, is_store, &parts[0]);
    if (rc != 0) {
        return rc;
    }

    if ((addr & (uint64_t)(width - 1u)) == 0ULL) {
        switch (width) {
        case 1u:
            if (is_store) {
                *(volatile uint8_t *)parts[0] = (uint8_t)*val;
            } else {
                *val = *(const volatile uint8_t *)parts[0];
            }
            return 0;
        case 2u:
            if (is_store) {
                *(volatile uint16_t *)parts[0] = (uint16_t)*val;
            } else {
                *val = *(const volatile uint16_t *)parts[0];
            }
            return 0;
        case 4u:
            if (is_store) {
                *(volatile uint32_t *)parts[0] = (uint32_t)*val;
            } else {
                *val = *(const volatile uint32_t *)parts[0];
            }
            return 0;
        case 8u:
            if (is_store) {
                *(volatile uint64_t *)parts[0] = *val;
            } else {
                *val = *(const volatile uint64_t *)parts[0];
            }
            return 0;
        default:
            return 1;
        }
    }

    const uint32_t first_chunk = 4096u - (uint32_t)(addr & 4095ULL);
    if (first_chunk < width) {
        rc = resolve(ctx, addr + first_chunk, is_store, &parts[1]);
        if (rc != 0) {
            return rc;
        }
    }

    volatile uint8_t *cursor = parts[0];
    uint64_t accum = 0ULL;
    for (uint32_t i = 0u; i < width; ++i) {
        if (i == first_chunk) {
            cursor = parts[1];
        }
        if (is_store) {
            *cursor = (uint8_t)(*val >> (i * 8u));
        } else {
            accum |= (uint64_t)(*cursor) << (i * 8u);
        }
        ++cursor;
    }
    if (!is_store) {
        *val = accum;
    }
    return 0;
}

static inline uint64_t el1_extend_load(uint64_t raw, uint32_t width_bytes, uint32_t opc) {
    if (opc == 1u) {
        return raw; /* zero-extended */
    }
    const uint64_t sign_bit = 1ULL << (width_bytes * 8u - 1u);
    const uint64_t sext64 = (raw ^ sign_bit) - sign_bit;
    return opc == 3u ? (uint32_t)sext64 : sext64;
}

#endif /* KIDO_VMA2_SCALAR_MEM_H */
