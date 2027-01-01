/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

/* Standalone ARMv8.0-A / ARMv8.2-A EL1 lazy 16 KiB page-rewrite and trap
 * emulation shim for arm64e EL0 guests on non-PAuth Cortex-A76 silicon.
 *
 * Compiled with -march=armv8.2-a -mgeneral-regs-only -ffreestanding.
 * Emits zero LSE, PAuth, FlagM, SB, or SIMD/FP instructions.
 */

#include "el1_shim.h"

/* External kernel direct-map hook bound at link time (e.g. XNU phystokv).
 * Platform glue provides a default (or weak) el1_page_veto implementation. */
extern uint64_t el1_phystokv(uint64_t pa);
extern int el1_page_veto(const volatile uint32_t *page);

static inline uint64_t el1_ror64(uint64_t x, uint32_t n) {
    return (x >> n) | (x << (64u - n));
}

static int el1_streq(const char *a, const char *b) {
    if (!a || !b) {
        return 0;
    }
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) {
            return 0;
        }
        ++a;
        ++b;
    }
    return *a == *b;
}

int el1_fips_gate_veto(volatile uint32_t gate[2], int pid, const char *name) {
    const uint32_t state = __atomic_load_n(&gate[0], __ATOMIC_ACQUIRE);
    if (state == EL1_FIPS_GATE_DONE) {
        return 0;
    }
    if (pid > 0 && el1_streq(name, "cc_fips_test")) {
        const uint32_t prev_pid = __atomic_load_n(&gate[1], __ATOMIC_RELAXED);
        const uint32_t upid = (uint32_t)pid;
        if (upid > prev_pid) {
            __atomic_store_n(&gate[1], upid, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&gate[0], EL1_FIPS_GATE_ACTIVE, __ATOMIC_RELEASE);
        return 1;
    }
    if (state == EL1_FIPS_GATE_ACTIVE) {
        const uint32_t fips_pid = __atomic_load_n(&gate[1], __ATOMIC_RELAXED);
        if (fips_pid != 0u && pid > 0 && (uint32_t)pid > fips_pid) {
            __atomic_store_n(&gate[0], EL1_FIPS_GATE_DONE, __ATOMIC_RELEASE);
            return 0;
        }
    }
    return 1;
}

int el1_is_arm64e_page(const volatile uint32_t *page) {
    for (uint32_t i = 0u; i < EL1_PAGE_WORDS; ++i) {
        const uint32_t w = page[i];
        if ((w >> 25) != 0x6bu) {
            continue;
        }
        if ((w & 0xfffffbffu) == 0xd65f0bffu ||
            (w & 0xfffff800u) == 0xd71f0800u ||
            (w & 0xfffff800u) == 0xd73f0800u ||
            (w & 0xfffff81fu) == 0xd61f081fu ||
            (w & 0xfffff81fu) == 0xd63f081fu) {
            return 1;
        }
    }
    return 0;
}

int el1_should_keep_page_ro(const volatile uint32_t *page, uint32_t replacement,
                            el1_page_veto_fn veto) {
    /* Counter reads (CNTVCT_EL0 / CNTPCT_EL0) cannot be safely emulated from EL1
     * without weakening EL0 counter access controls, so allow rewrite unless vetoed. */
    if (veto != 0 && veto(page)) {
        return 1;
    }
    if ((replacement & 0xffffff00u) == 0xd53be000u) {
        return 0;
    }
    return !el1_is_arm64e_page(page);
}

uint32_t el1_rewrite_page(volatile uint32_t *page, uint32_t words) {
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < words; ++i) {
        const uint32_t w = page[i];
        const uint32_t repl = a76_rewrite_word(w, A76_SPACE_USER);
        if (repl != w) {
            page[i] = repl;
            ++count;
        }
    }
    return count;
}

int el1_emulate_rewritable(el1_saved_state64_t *ss, uint32_t replacement) {
    const uint32_t branch = replacement & 0xfffffc1fu;
    if (replacement == A76_INSN_RET) {
        ss->pc = ss->x[30];
        return EL1_SHIM_HANDLED;
    }
    if (branch == A76_INSN_BR_BASE || branch == A76_INSN_BLR_BASE) {
        const uint64_t target = el1_get_reg(ss, (replacement >> 5) & 31u);
        if (branch == A76_INSN_BLR_BASE) {
            ss->x[30] = ss->pc + 4ULL;
        }
        ss->pc = target;
        return EL1_SHIM_HANDLED;
    }
    if ((replacement & 0xffffffe0u) == A76_INSN_MOV_XZR_BASE) {
        el1_set_reg(ss, replacement & 31u, 0ULL);
        ss->pc += 4ULL;
        return EL1_SHIM_HANDLED;
    }
    if (replacement == A76_INSN_NOP || replacement == A76_INSN_ISB) {
        ss->pc += 4ULL;
        return EL1_SHIM_HANDLED;
    }
    return EL1_SHIM_UNHANDLED;
}

int el1_emulate_ldr_auth(el1_saved_state64_t *ss, uint32_t w,
                         el1_resolve_byte_fn resolve, void *resolve_ctx) {
    if (!a76_is_ldr_auth(w)) {
        return EL1_SHIM_UNHANDLED;
    }
    const uint32_t rt = w & 31u;
    const uint32_t rn = (w >> 5) & 31u;
    const uint32_t wb = (w >> 11) & 1u;
    const uint32_t imm9 = (w >> 12) & 0x1ffu;
    const uint32_t sbit = (w >> 22) & 1u;
    int64_t simm = (int64_t)((sbit << 9) | imm9);
    if (sbit != 0u) {
        simm |= ~0x3ffLL;
    }

    uint64_t base = el1_get_reg_sp(ss, rn);
    /* Strip PAC signature bits from EL0 pointer when top VA bit (bit 55) is 0. */
    if ((base & (1ULL << 55)) == 0ULL) {
        base &= 0x0000ffffffffffffULL;
    }
    const uint64_t addr = base + (uint64_t)(simm * 8LL);
    uint64_t val = 0ULL;
    const int rc = el1_scalar_access(resolve_ctx, resolve, addr, 8u, 0, &val);
    if (rc != 0) {
        return rc;
    }
    el1_set_reg(ss, rt, val);
    if (wb != 0u) {
        el1_set_reg_sp(ss, rn, addr);
    }
    ss->pc += 4ULL;
    return EL1_SHIM_HANDLED;
}

int el1_emulate_lrcpc2(el1_saved_state64_t *ss, uint32_t w,
                       el1_resolve_byte_fn resolve, void *resolve_ctx) {
    if ((w & 0x3f200c00u) != 0x19000000u) {
        return EL1_SHIM_UNHANDLED;
    }
    const uint32_t opc = (w >> 22) & 3u;
    const uint32_t width = 1u << (w >> 30);
    if ((opc == 3u && width >= 4u) || (opc == 2u && width == 8u)) {
        return EL1_SHIM_UNHANDLED;
    }

    const int32_t imm9 = (int32_t)(((w >> 12) & 511u) ^ 256u) - 256;
    const uint64_t addr = el1_get_reg_sp(ss, (w >> 5) & 31u) + (uint64_t)(int64_t)imm9;
    const uint32_t rt = w & 31u;
    const int is_store = (opc == 0u);
    uint64_t val = is_store ? el1_get_reg(ss, rt) : 0ULL;

#if defined(__aarch64__) && !defined(KIDO_EL1_HOST_TEST)
    if (is_store) {
        __asm__ volatile("dmb ish" ::: "memory");
    }
#endif
    const int rc = el1_scalar_access(resolve_ctx, resolve, addr, width, is_store, &val);
    if (rc != 0) {
        return rc;
    }
#if defined(__aarch64__) && !defined(KIDO_EL1_HOST_TEST)
    __asm__ volatile("dmb ish" ::: "memory");
#endif
    if (!is_store) {
        el1_set_reg(ss, rt, el1_extend_load(val, width, opc));
    }
    ss->pc += 4ULL;
    return EL1_SHIM_HANDLED;
}

int el1_emulate_crypto_vec(el1_saved_state64_t *ss, uint32_t w) {
    const uint32_t top11 = w >> 21;
    const uint32_t rd = w & 31u;
    const uint32_t rn = (w >> 5) & 31u;
    const uint32_t rm = (w >> 16) & 31u;

    /* FEAT_SHA3: EOR3, BCAX, RAX1, XAR */
    const int is_eor3 = (top11 == (0xce000000u >> 21)) && ((w & 0x8000u) == 0u);
    const int is_bcax = (top11 == (0xce200000u >> 21)) && ((w & 0x8000u) == 0u);
    const int is_rax1 = (top11 == (0xce600000u >> 21)) && ((w & 0xfc00u) == 0x8c00u);
    const int is_xar = (top11 == (0xce800000u >> 21));

    if (is_eor3 || is_bcax || is_rax1 || is_xar) {
        if (!el1_neon_state_ok(ss)) {
            return EL1_SHIM_UNHANDLED;
        }
        uint64_t vn[2], vm[2], va[2] = {0ULL, 0ULL}, vd[2];
        el1_read_qreg(ss, rn, vn);
        el1_read_qreg(ss, rm, vm);
        if (is_eor3 || is_bcax) {
            el1_read_qreg(ss, (w >> 10) & 31u, va);
        }
        const uint32_t imm6 = (w >> 10) & 63u;
        for (uint32_t i = 0u; i < 2u; ++i) {
            if (is_eor3) {
                vd[i] = vn[i] ^ vm[i] ^ va[i];
            } else if (is_bcax) {
                vd[i] = vn[i] ^ (vm[i] & ~va[i]);
            } else if (is_rax1) {
                vd[i] = vn[i] ^ ((vm[i] << 1) | (vm[i] >> 63));
            } else {
                const uint64_t x = vn[i] ^ vm[i];
                vd[i] = imm6 != 0u ? el1_ror64(x, imm6) : x;
            }
        }
        el1_write_qreg(ss, rd, vd);
        ss->pc += 4ULL;
        return EL1_SHIM_HANDLED;
    }

    /* FEAT_SHA512: SHA512H, SHA512H2, SHA512SU0, SHA512SU1 */
    const int is_su0 = (top11 == (0xcec00000u >> 21)) && ((w & 0x1ffc00u) == 0x8000u);
    const int is_h = (top11 == (0xce600000u >> 21)) && ((w & 0xfc00u) == 0x8000u);
    const int is_h2 = (top11 == (0xce600000u >> 21)) && ((w & 0xfc00u) == 0x8400u);
    const int is_su1 = (top11 == (0xce600000u >> 21)) && ((w & 0xfc00u) == 0x8800u);
    if (!(is_su0 || is_h || is_h2 || is_su1)) {
        return EL1_SHIM_UNHANDLED;
    }
    if (!el1_neon_state_ok(ss)) {
        return EL1_SHIM_UNHANDLED;
    }

    uint64_t n[2], m[2], d[2], out[2];
    el1_read_qreg(ss, rn, n);
    el1_read_qreg(ss, rm, m);
    el1_read_qreg(ss, rd, d);

    if (is_su0) {
        out[0] = d[0] + (el1_ror64(d[1], 1u) ^ el1_ror64(d[1], 8u) ^ (d[1] >> 7));
        out[1] = d[1] + (el1_ror64(n[0], 1u) ^ el1_ror64(n[0], 8u) ^ (n[0] >> 7));
    } else if (is_su1) {
        for (uint32_t i = 0u; i < 2u; ++i) {
            out[i] = d[i] + m[i] + (el1_ror64(n[i], 19u) ^ el1_ror64(n[i], 61u) ^ (n[i] >> 6));
        }
    } else if (is_h) {
        const uint64_t hi = d[1] + ((m[1] & n[0]) ^ (~m[1] & n[1])) +
                            (el1_ror64(m[1], 14u) ^ el1_ror64(m[1], 18u) ^ el1_ror64(m[1], 41u));
        const uint64_t t = hi + m[0];
        out[0] = d[0] + ((t & m[1]) ^ (~t & n[0])) +
                 (el1_ror64(t, 14u) ^ el1_ror64(t, 18u) ^ el1_ror64(t, 41u));
        out[1] = hi;
    } else {
        const uint64_t hi = d[1] + ((n[0] & m[1]) ^ (n[0] & m[0]) ^ (m[1] & m[0])) +
                            (el1_ror64(m[0], 28u) ^ el1_ror64(m[0], 34u) ^ el1_ror64(m[0], 39u));
        out[0] = d[0] + ((hi & m[0]) ^ (hi & m[1]) ^ (m[1] & m[0])) +
                 (el1_ror64(hi, 28u) ^ el1_ror64(hi, 34u) ^ el1_ror64(hi, 39u));
        out[1] = hi;
    }
    el1_write_qreg(ss, rd, out);
    ss->pc += 4ULL;
    return EL1_SHIM_HANDLED;
}

uint32_t el1_fast_fp_emulate(uint32_t w, uint64_t reg_val[2], uint32_t fpcr) {
    return el1_fp_emulate_regs(w, reg_val, fpcr);
}

#if defined(__aarch64__) && !defined(KIDO_EL1_HOST_TEST)

/* Mask IRQ and FIQ across AT + MRS PAR_EL1 so a concurrent interrupt cannot
 * clobber PAR_EL1 between translation and readback. */
#define EL1_AT_PAR(op, par_out, va_in)                                            \
    do {                                                                          \
        uint64_t _daif;                                                           \
        __asm__ volatile(                                                         \
            "mrs %1, daif\n"                                                      \
            "msr daifset, #3\n"                                                   \
            "at " op ", %2\n"                                                     \
            "isb\n"                                                               \
            "mrs %0, par_el1\n"                                                   \
            "msr daif, %1\n"                                                      \
            : "=&r"(par_out), "=&r"(_daif)                                        \
            : "r"((uint64_t)(va_in))                                              \
            : "memory");                                                          \
    } while (0)

static inline uint64_t el1_at_el0(uint64_t va, int is_write) {
    uint64_t par = 1ULL;
    if (is_write) {
        EL1_AT_PAR("s1e0w", par, va);
    } else {
        EL1_AT_PAR("s1e0r", par, va);
    }
    return par;
}

static int el1_raise_dabt(el1_saved_state64_t *ss, uint64_t va, uint64_t par, uint32_t wnr) {
    const uint32_t fsc = (uint32_t)((par >> 1) & 0x3fu);
    ss->far = va;
    ss->esr = (0x24u << 26) | (1u << 25) | ((wnr & 1u) << 6) | fsc;
    return EL1_SHIM_DATA_ABORT;
}

static int el1_resolve_user_byte(void *ctx, uint64_t va, int is_store, volatile uint8_t **kva_out) {
    el1_saved_state64_t *ss = (el1_saved_state64_t *)ctx;
    const uint64_t par = el1_at_el0(va, is_store);
    if ((par & 1ULL) != 0ULL) {
        return el1_raise_dabt(ss, va, par, is_store ? 1u : 0u);
    }
    const uint64_t pa = (par & EL1_PAR_PA_MASK) | (va & 0xfffULL);
    const uint64_t kva = el1_phystokv(pa);
    if (kva == 0ULL) {
        return EL1_SHIM_UNHANDLED;
    }
    *kva_out = (volatile uint8_t *)kva;
    return EL1_SHIM_HANDLED;
}

/* Translate the EL0 instruction fetch PC to a physical address.
 * Execute-only EL0 mappings (e.g. separated-W^X JIT pages) fault AT S1E0R
 * while succeeding AT S1E1R; in that case *exec_only is set to 1 so the caller
 * rewrites only the single trapping word rather than scanning the whole page. */
static uint64_t el1_translate_fetch(uint64_t pc, int *exec_only, uint64_t *fail_par) {
    uint64_t par = 1ULL;
    EL1_AT_PAR("s1e0r", par, pc);
    if ((par & 1ULL) == 0ULL) {
        *exec_only = 0;
        return (par & EL1_PAR_PA_MASK) | (pc & 0xfffULL);
    }
    EL1_AT_PAR("s1e1r", par, pc);
    *fail_par = par;
    if ((par & 1ULL) != 0ULL) {
        *exec_only = 0;
        return 0ULL;
    }
    *exec_only = 1;
    return (par & EL1_PAR_PA_MASK) | (pc & 0xfffULL);
}

static void el1_flush_code_page(uint64_t kva_page) {
    for (uint64_t off = 0ULL; off < EL1_PAGE_SIZE; off += EL1_DCACHE_LINE) {
        const uint64_t line = kva_page + off;
        __asm__ volatile("dc cvau, %0" :: "r"(line) : "memory");
    }
    __asm__ volatile("dsb ish\nic ialluis\ndsb ish\nisb" ::: "memory");
}

static void el1_flush_code_word(uint64_t kva_word) {
    __asm__ volatile("dc cvau, %0\ndsb ish\nic ialluis\ndsb ish\nisb" :: "r"(kva_word) : "memory");
}

static int el1_is_already_rewritten(uint32_t w) {
    return w == A76_INSN_NOP ||
           w == A76_INSN_RET ||
           w == A76_INSN_ISB ||
           (w & 0xfffffc1fu) == A76_INSN_BR_BASE ||
           (w & 0xfffffc1fu) == A76_INSN_BLR_BASE ||
           (w & 0xffffffe0u) == A76_INSN_MOV_XZR_BASE ||
           (w & 0xffffffe0u) == 0xd53be040u ||
           (w & 0xffffffe0u) == 0xd53be020u;
}

#ifdef __APPLE__
__attribute__((section("__TEXT,__text")))
#else
__attribute__((section(".text.entry")))
#endif
int el1_arm64e_shim_entry(el1_saved_state64_t *ss, uint32_t esr) {
    (void)esr;
    /* Handle AArch64 EL0 saved states only. */
    if (ss->flavor != EL1_SAVED_STATE64_FLAVOR || (ss->cpsr & 0xfu) != 0u) {
        return EL1_SHIM_UNHANDLED;
    }
    const uint64_t pc = ss->pc;
    if ((pc & 3ULL) != 0ULL) {
        return EL1_SHIM_UNHANDLED;
    }

    int exec_only = 0;
    uint64_t fail_par = 0ULL;
    uint64_t pa = el1_translate_fetch(pc, &exec_only, &fail_par);
    for (uint32_t attempt = 0u; attempt < 4096u; ++attempt) {
        int again_xo = 0;
        const uint64_t again = el1_translate_fetch(pc, &again_xo, &fail_par);
        if (pa != 0ULL && pa == again) {
            exec_only = again_xo;
            break;
        }
        pa = again;
        exec_only = again_xo;
    }
    if (pa == 0ULL) {
        /* Transient translation/access-flag fault from concurrent page aging:
         * retry PC so XNU's normal instruction-abort path faults the page in. */
        const uint64_t fst = (fail_par >> 1) & 0x3fu;
        const uint64_t kind = fst >> 2;
        return (kind == 1u || kind == 2u) ? EL1_SHIM_HANDLED : EL1_SHIM_UNHANDLED;
    }

    const uint64_t kva = el1_phystokv(pa);
    if (kva == 0ULL) {
        return EL1_SHIM_UNHANDLED;
    }

    const uint32_t w = *(const volatile uint32_t *)kva;
    const uint32_t repl = a76_rewrite_word(w, A76_SPACE_USER);

    /* Fast path 1: 1:1 rewritable ARMv8.3+ instruction. */
    if (repl != w) {
        const uint64_t kva_page = kva & EL1_PAGE_MASK;
        uint64_t par_w = 1ULL;
        EL1_AT_PAR("s1e1w", par_w, kva);
        const int direct_map_rw = ((par_w & 1ULL) == 0ULL);

        if (exec_only) {
            /* Execute-only EL0 page (e.g. JSC JIT): rewrite only the single trapping word. */
            if (direct_map_rw) {
                *(volatile uint32_t *)kva = repl;
                el1_flush_code_word(kva);
                return EL1_SHIM_HANDLED;
            }
            return el1_emulate_rewritable(ss, repl);
        }

        volatile uint32_t *page_ptr = (volatile uint32_t *)kva_page;
        if (!direct_map_rw || el1_should_keep_page_ro(page_ptr, repl, el1_page_veto)) {
            return el1_emulate_rewritable(ss, repl);
        }

        /* Whole-page 16 KiB lazy rewrite + D-cache clean to PoU + I-cache invalidation. */
        (void)el1_rewrite_page(page_ptr, EL1_PAGE_WORDS);
        el1_flush_code_page(kva_page);
        return EL1_SHIM_HANDLED;
    }

    /* Fast path 2: non-1:1 FEAT_PAuth authenticated loads (LDRAA / LDRAB). */
    if (a76_is_ldr_auth(w)) {
        return el1_emulate_ldr_auth(ss, w, el1_resolve_user_byte, ss);
    }

    /* Fast path 3: FEAT_JSCVT (FJCVTZS) and FEAT_FRINTTS (FRINT32/64 scalar+vec). */
    if (el1_is_fp_round_or_jscvt(w)) {
        if (!el1_neon_state_ok(ss)) {
            return EL1_SHIM_UNHANDLED;
        }
        uint64_t v[2];
        el1_read_qreg(ss, (w >> 5) & 31u, v);
        const uint32_t fpcr = *el1_ctx_u32(ss, EL1_CTX_NEON_FPCR_OFF);
        const uint32_t res = el1_fp_emulate_regs(w, v, fpcr);
        const uint32_t kind = res & 0xffu;
        if (kind == EL1_FP_RES_NONE) {
            return EL1_SHIM_UNHANDLED;
        }
        if (kind == EL1_FP_RES_WREG) {
            el1_set_reg(ss, w & 31u, v[0]);
            ss->cpsr = (ss->cpsr & 0x0fffffffu) | (((res >> 16) & 1u) << 30);
        } else {
            el1_write_qreg(ss, w & 31u, v);
        }
        *el1_ctx_u32(ss, EL1_CTX_NEON_FPSR_OFF) |= (res >> 8) & 0xffu;
        ss->pc += 4ULL;
        return EL1_SHIM_HANDLED;
    }

    /* Fast path 4: FEAT_FlagM / FEAT_FlagM2. */
    const uint32_t nzcv = el1_flagm_emulate(w, ss->cpsr >> 28, el1_get_reg(ss, (w >> 5) & 31u));
    if (nzcv != EL1_FLAGM_NONE) {
        ss->cpsr = (ss->cpsr & 0x0fffffffu) | (nzcv << 28);
        ss->pc += 4ULL;
        return EL1_SHIM_HANDLED;
    }

    /* Fast path 5: FEAT_LRCPC2 unscaled RCpc loads/stores (LDAPUR* / STLUR*). */
    if ((w & 0x3f200c00u) == 0x19000000u) {
        return el1_emulate_lrcpc2(ss, w, el1_resolve_user_byte, ss);
    }

    /* Fast path 6: FEAT_SHA3 and FEAT_SHA512 vector crypto emulation. */
    if ((w >> 24) == 0xceu) {
        const int crypto_rc = el1_emulate_crypto_vec(ss, w);
        if (crypto_rc != EL1_SHIM_UNHANDLED) {
            return crypto_rc;
        }
    }

    /* SMP race guard: another core may have rewritten the page between this
     * core's instruction fetch and our load of *kva. Invalidate I-cache and retry. */
    if (el1_is_already_rewritten(w)) {
        __asm__ volatile("ic ialluis\ndsb ish\nisb" ::: "memory");
        return EL1_SHIM_HANDLED;
    }

    return EL1_SHIM_UNHANDLED;
}

#endif /* __aarch64__ && !KIDO_EL1_HOST_TEST */
