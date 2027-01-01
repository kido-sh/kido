/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef KIDO_VMA2_EL1_SHIM_H
#define KIDO_VMA2_EL1_SHIM_H

#include <stdint.h>

#include "a76_rewrite.h"
#include "el1_context.h"
#include "flagm_emulate.h"
#include "fp_emulate.h"
#include "scalar_mem.h"

#define EL1_PAGE_SIZE      0x4000ULL
#define EL1_PAGE_MASK      (~(EL1_PAGE_SIZE - 1ULL))
#define EL1_PAGE_WORDS     4096u
#define EL1_DCACHE_LINE    64ULL
#define EL1_PAR_PA_MASK    0x0000fffffffff000ULL

/* Deterministic early-boot FIPSPOST_USER veto state machine stored in two
 * 32-bit words: gate[0] = state (WAIT/ACTIVE/DONE), gate[1] = cc_fips_test PID.
 * Keeps EL0 code pages bit-exact until cc_fips_test has run and a subsequent
 * post-FIPS process executes, then permanently unlocks 16 KiB lazy rewriting. */
enum {
    EL1_FIPS_GATE_WAIT = 0u,
    EL1_FIPS_GATE_ACTIVE = 1u,
    EL1_FIPS_GATE_DONE = 2u,
};

int el1_fips_gate_veto(volatile uint32_t gate[2], int pid, const char *name);

/* Optional platform callback to veto in-place writes to specific pages
 * (for example, checksum-verified runtime pages). Return non-zero to keep
 * the page unmodified and emulate trapped instructions read-only instead. */
typedef int (*el1_page_veto_fn)(const volatile uint32_t *page);

/* Returns non-zero if a 16 KiB code page contains arm64e pointer-authenticated
 * control-flow instructions (RETAA/RETAB, BRAA/BRAB, BLRAA/BLRAB). Non-arm64e
 * pages stay unmodified and are emulated read-only to preserve code signatures. */
int el1_is_arm64e_page(const volatile uint32_t *page);

/* Returns non-zero if a page containing a rewritable word must remain
 * unmodified (read-only emulation) rather than undergoing a 16 KiB rewrite. */
int el1_should_keep_page_ro(const volatile uint32_t *page, uint32_t replacement,
                            el1_page_veto_fn veto);

/* Rewrite all 1:1 ARMv8.3+ words across a 16 KiB EL0 code page in place.
 * Returns the number of replaced words. */
uint32_t el1_rewrite_page(volatile uint32_t *page, uint32_t words);

/* Emulate a 1:1 rewritable instruction directly against saved state without
 * modifying guest code memory (used for non-arm64e and read-only pages). */
int el1_emulate_rewritable(el1_saved_state64_t *ss, uint32_t replacement);

/* Emulate LDRAA / LDRAB with PAC tag stripping, signed 10-bit scaled offset,
 * optional pre-index writeback, and EL0 data-abort synthesis on fault. */
int el1_emulate_ldr_auth(el1_saved_state64_t *ss, uint32_t w,
                         el1_resolve_byte_fn resolve, void *resolve_ctx);

/* Emulate FEAT_LRCPC2 unscaled RCpc loads/stores (LDAPUR* / STLUR*). */
int el1_emulate_lrcpc2(el1_saved_state64_t *ss, uint32_t w,
                       el1_resolve_byte_fn resolve, void *resolve_ctx);

/* Emulate FEAT_SHA3 (EOR3, BCAX, RAX1, XAR) and FEAT_SHA512 (SHA512H/H2/SU0/SU1)
 * using integer-only arithmetic on XNU's saved NEON register area. */
int el1_emulate_crypto_vec(el1_saved_state64_t *ss, uint32_t w);

/* Called from el1_fast_path.S for live-register FRINT32/64 and FJCVTZS traps. */
uint32_t el1_fast_fp_emulate(uint32_t w, uint64_t reg_val[2], uint32_t fpcr);

/* Main EL1 synchronous-exception entry point hooked into XNU sleh_synchronous
 * when ESR_EL1.EC == 0 (undefined instruction from AArch64 EL0). */
int el1_arm64e_shim_entry(el1_saved_state64_t *ss, uint32_t esr);

#endif /* KIDO_VMA2_EL1_SHIM_H */
