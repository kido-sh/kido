/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

/* Host C11 unit tests for the ARMv8.2-A EL1 shim core logic:
 *   - 1:1 ARMv8.2-A instruction rewriter (kernel and user spaces)
 *   - 16 KiB page rewrite and arm64e / read-only page guards
 *   - LDRAA / LDRAB emulation (PAC stripping, pre-index WB, page-crossing, fault)
 *   - FEAT_FRINTTS (FRINT32/64 scalar & vector) and FEAT_JSCVT (FJCVTZS)
 *   - FEAT_FlagM / FEAT_FlagM2 (CFINV, XAFLAG, AXFLAG, SETF8/16, RMIF)
 *   - FEAT_LRCPC2 (LDAPUR / STLUR) and FEAT_SHA3 / FEAT_SHA512
 */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "el1_shim.h"

/* Satisfy extern symbols for host-mode linking of el1_shim.c and vma2_gicv2.c. */
uint64_t el1_phystokv(uint64_t pa) {
    return pa;
}

volatile uint32_t *volatile kido_gicd_va_ptr = NULL;
volatile uint32_t *volatile kido_gicc_va_ptr = NULL;
volatile uint64_t kido_g_int_ctrl = 0ULL;

static int g_test_has_gicv3 = 0;
static int g_test_vtimer_asserted = 0;
static int g_test_vtimer_dispatches = 0;

int kido_host_test_has_gicv3(void) {
    return g_test_has_gicv3;
}

int kido_host_test_vtimer_asserted(void) {
    return g_test_vtimer_asserted;
}

void kido_host_test_dispatch_vtimer(void) {
    g_test_vtimer_dispatches++;
}

extern int kido_gicv2_pe_fiq_init(void);
extern uint64_t kido_gicv2_sleh_irq_hook(void);

struct mock_mem {
    uint8_t buf[8192];
    uint64_t base_va;
    uint64_t fault_va;
};

static int mock_resolve(void *ctx, uint64_t va, int is_store, volatile uint8_t **out) {
    struct mock_mem *m = (struct mock_mem *)ctx;
    (void)is_store;
    if (va == m->fault_va || va < m->base_va || va >= m->base_va + sizeof(m->buf)) {
        return EL1_SHIM_DATA_ABORT;
    }
    *out = &m->buf[va - m->base_va];
    return EL1_SHIM_HANDLED;
}

static uint64_t f64_bits(double d) {
    uint64_t u = 0;
    memcpy(&u, &d, sizeof(u));
    return u;
}

static uint32_t f32_bits(float f) {
    uint32_t u = 0;
    memcpy(&u, &f, sizeof(u));
    return u;
}

static void test_a76_rewrite_and_page_guards(void) {
    /* Kernel and user 1:1 rewrites */
    assert(a76_rewrite_word(0xd65f0bffu, A76_SPACE_KERNEL) == A76_INSN_RET);
    assert(a76_rewrite_word(0xd65f0fffu, A76_SPACE_USER) == A76_INSN_RET);
    assert(a76_rewrite_word(0xd69f0bffu, A76_SPACE_KERNEL) == A76_INSN_ERET);
    assert(a76_rewrite_word(0xd69f0bffu, A76_SPACE_USER) == 0xd69f0bffu);
    assert(a76_rewrite_word(0xd71f0822u, A76_SPACE_KERNEL) == (A76_INSN_BR_BASE | (1u << 5)));
    assert(a76_rewrite_word(0xd73f0d4bu, A76_SPACE_USER) == (A76_INSN_BLR_BASE | (10u << 5)));
    assert(a76_rewrite_word(0xdac10020u, A76_SPACE_USER) == A76_INSN_NOP);
    assert(a76_rewrite_word(0xdac143e8u, A76_SPACE_USER) == A76_INSN_NOP);
    assert(a76_rewrite_word(0x9acc316au, A76_SPACE_USER) == (A76_INSN_MOV_XZR_BASE | 10u));
    assert(a76_rewrite_word(0xd50330ffu, A76_SPACE_KERNEL) == A76_INSN_ISB);
    assert(a76_rewrite_word(0xd5088220u, A76_SPACE_KERNEL) == A76_INSN_TLBI_VMALLE1IS);
    assert(a76_rewrite_word(0xd5088620u, A76_SPACE_KERNEL) == A76_INSN_TLBI_VMALLE1);
    assert(a76_rewrite_word(0xd508831fu, A76_SPACE_KERNEL) == 0xd508831fu);
    assert(a76_rewrite_word(0xd51b42a1u, A76_SPACE_USER) == A76_INSN_NOP);
    assert(a76_rewrite_word(0xd53b42e6u, A76_SPACE_USER) == (A76_INSN_MOV_XZR_BASE | 6u));
    assert(a76_rewrite_word(0xd53be0c8u, A76_SPACE_USER) == 0xd53be048u);
    assert(a76_rewrite_word(0xd53be0a9u, A76_SPACE_USER) == 0xd53be029u);
    /* Native instructions untouched */
    assert(a76_rewrite_word(0xd503237fu, A76_SPACE_USER) == 0xd503237fu); /* pacibsp */
    assert(a76_rewrite_word(0xd503413fu, A76_SPACE_USER) == 0xd503413fu); /* msr ssbs, #1 */
    assert(a76_rewrite_word(0xd50343dfu, A76_SPACE_USER) == 0xd50343dfu); /* msr daifset, #3 */
    assert(a76_rewrite_word(0x91000400u, A76_SPACE_USER) == 0x91000400u); /* add x0, x0, #1 */

    /* Non-arm64e page (only stray XPACI) must stay read-only */
    uint32_t page[EL1_PAGE_WORDS];
    for (uint32_t i = 0; i < EL1_PAGE_WORDS; ++i) {
        page[i] = 0xd503201fu;
    }
    page[4] = 0xdac143e8u; /* xpaci x8 */
    assert(!el1_is_arm64e_page(page));
    assert(el1_should_keep_page_ro(page, A76_INSN_NOP, 0));

    /* ECV counter replacement still allows rewrite on non-arm64e page */
    assert(!el1_should_keep_page_ro(page, 0xd53be048u, 0));

    /* Adding RETAB makes it an arm64e page eligible for full 16 KiB rewrite */
    page[8] = 0xd65f0fffu;
    assert(el1_is_arm64e_page(page));
    assert(!el1_should_keep_page_ro(page, A76_INSN_RET, 0));
    assert(el1_rewrite_page(page, EL1_PAGE_WORDS) == 2u);
    assert(page[4] == A76_INSN_NOP);
    assert(page[8] == A76_INSN_RET);
}

static void test_ldraa_ldrab_emulation(void) {
    struct mock_mem mem;
    memset(&mem, 0, sizeof(mem));
    mem.base_va = 0x100000ULL;
    mem.fault_va = 0x100000ULL + 0x1800ULL;

    const uint64_t expected = 0x1122334455667788ULL;
    /* Place 8-byte value across a 4 KiB boundary at offset 4093 (unaligned page crossing). */
    memcpy(&mem.buf[4093], &expected, sizeof(expected));

    el1_saved_state64_t ss;
    memset(&ss, 0, sizeof(ss));
    ss.pc = 0x400000ULL;
    /* Signed user pointer with synthetic PAC bits in [63:48], bit 55 == 0. */
    ss.x[1] = 0x3a00000000000000ULL | (mem.base_va + 4093ULL - 8ULL);

    /* ldraa x0, [x1, #8] -> 0xf8201420 */
    assert(el1_emulate_ldr_auth(&ss, 0xf8201420u, mock_resolve, &mem) == EL1_SHIM_HANDLED);
    assert(ss.x[0] == expected);
    assert(ss.pc == 0x400004ULL);

    /* ldrab x2, [x3, #-16]! -> 0xf8ffec62 (pre-index writeback, negative offset) */
    const uint64_t v2 = 0xaabbccddeeff0011ULL;
    memcpy(&mem.buf[0x200], &v2, sizeof(v2));
    ss.x[3] = 0x002f000000000000ULL | (mem.base_va + 0x210ULL);
    assert(el1_emulate_ldr_auth(&ss, 0xf8ffec62u, mock_resolve, &mem) == EL1_SHIM_HANDLED);
    assert(ss.x[2] == v2);
    assert(ss.x[3] == mem.base_va + 0x200ULL);
    assert(ss.pc == 0x400008ULL);

    /* Faulting address propagates EL1_SHIM_DATA_ABORT without advancing PC */
    ss.x[1] = mem.fault_va - 8ULL;
    assert(el1_emulate_ldr_auth(&ss, 0xf8201420u, mock_resolve, &mem) == EL1_SHIM_DATA_ABORT);
    assert(ss.pc == 0x400008ULL);
}

static void test_fp_frintts_and_fjcvtzs(void) {
    /* FJCVTZS w0, d1 (0x1e7e0020): +42.0 -> 42, Z=1, flags=0 */
    uint64_t v[2] = {f64_bits(42.0), 0};
    uint32_t res = el1_fast_fp_emulate(0x1e7e0020u, v, 0u);
    assert((res & 0xffu) == EL1_FP_RES_WREG);
    assert(v[0] == 42ULL);
    assert(((res >> 16) & 1u) == 1u);
    assert(((res >> 8) & 0xffu) == 0u);

    /* FJCVTZS: -0.0 -> 0, Z=0, flags=0 */
    v[0] = 0x8000000000000000ULL;
    res = el1_fast_fp_emulate(0x1e7e0020u, v, 0u);
    assert(v[0] == 0ULL);
    assert(((res >> 16) & 1u) == 0u);
    assert(((res >> 8) & 0xffu) == 0u);

    /* FJCVTZS: 42.5 -> 42, Z=0, IXC */
    v[0] = f64_bits(42.5);
    res = el1_fast_fp_emulate(0x1e7e0020u, v, 0u);
    assert(v[0] == 42ULL);
    assert(((res >> 16) & 1u) == 0u);
    assert(((res >> 8) & 0xffu) == EL1_FPSR_IXC);

    /* FJCVTZS: -2147483648.0 -> 0x80000000, Z=1, flags=0 */
    v[0] = f64_bits(-2147483648.0);
    res = el1_fast_fp_emulate(0x1e7e0020u, v, 0u);
    assert(v[0] == 0x80000000ULL);
    assert(((res >> 16) & 1u) == 1u);
    assert(((res >> 8) & 0xffu) == 0u);

    /* FRINT32Z s0, s1 (0x1e284020): 3.75f -> 3.0f, IXC */
    v[0] = f32_bits(3.75f);
    v[1] = 0xdeadbeefULL;
    res = el1_fast_fp_emulate(0x1e284020u, v, 0u);
    assert((res & 0xffu) == EL1_FP_RES_VREG);
    assert(v[0] == (uint64_t)f32_bits(3.0f));
    assert(v[1] == 0ULL);
    assert(((res >> 8) & 0xffu) == EL1_FPSR_IXC);

    /* FRINT32X d2, d3 (0x1e68c062) with RMode=0 (RN): 2.5 -> 2.0 (ties to even), 3.5 -> 4.0 */
    v[0] = f64_bits(2.5);
    res = el1_fast_fp_emulate(0x1e68c062u, v, 0u);
    assert(v[0] == f64_bits(2.0));
    assert(((res >> 8) & 0xffu) == EL1_FPSR_IXC);

    v[0] = f64_bits(3.5);
    res = el1_fast_fp_emulate(0x1e68c062u, v, 0u);
    assert(v[0] == f64_bits(4.0));

    /* FRINT32Z d2, d3 overflow (2^31 -> -2^31, IOC) */
    v[0] = f64_bits(2147483648.0);
    res = el1_fast_fp_emulate(0x1e684062u, v, 0u);
    assert(v[0] == f64_bits(-2147483648.0));
    assert(((res >> 8) & 0xffu) == EL1_FPSR_IOC);

    /* Vector FRINT64X v2.2d, v3.2d (0x6e61f862) */
    v[0] = f64_bits(-1.5);
    v[1] = f64_bits(1.5);
    res = el1_fast_fp_emulate(0x6e61f862u, v, 0u);
    assert((res & 0xffu) == EL1_FP_RES_VREG);
    assert(v[0] == f64_bits(-2.0));
    assert(v[1] == f64_bits(2.0));
}

static void test_flagm_and_lrcpc2_and_crypto(void) {
    /* CFINV toggles C */
    assert(el1_flagm_emulate(0xd500401fu, 0u, 0ULL) == EL1_FLAG_C);
    assert(el1_flagm_emulate(0xd500401fu, EL1_FLAG_C, 0ULL) == 0u);
    /* XAFLAG: C=0, Z=0 -> N=1 */
    assert(el1_flagm_emulate(0xd500403fu, 0u, 0ULL) == EL1_FLAG_N);
    /* AXFLAG: Z=0, C=1, V=1 -> Z=1, C=0 */
    assert(el1_flagm_emulate(0xd500405fu, EL1_FLAG_C | EL1_FLAG_V, 0ULL) == EL1_FLAG_Z);
    /* SETF8 w1 with 0x0080 -> N=1, Z=0, V=1 (bit7 != bit8) */
    assert(el1_flagm_emulate(0x3a00082du, 0u, 0x80ULL) == (EL1_FLAG_N | EL1_FLAG_V));
    /* RMIF x3, #4, #0xf with 0xa0 -> NZCV = 0xa */
    assert(el1_flagm_emulate(0xba02046fu, 0u, 0xa0ULL) == 0xau);

    /* LDAPUR / STLUR roundtrip */
    struct mock_mem mem;
    memset(&mem, 0, sizeof(mem));
    mem.base_va = 0x200000ULL;
    el1_saved_state64_t ss;
    memset(&ss, 0, sizeof(ss));
    ss.x[2] = 0x12345678ULL;
    ss.x[3] = mem.base_va + 0x100ULL;
    /* stlur w2, [x3, #16] -> 0x99010062 */
    assert(el1_emulate_lrcpc2(&ss, 0x99010062u, mock_resolve, &mem) == EL1_SHIM_HANDLED);
    uint32_t stored = 0;
    memcpy(&stored, &mem.buf[0x110], sizeof(stored));
    assert(stored == 0x12345678u);

    /* EOR3 v0.16b, v1.16b, v2.16b, v3.16b -> 0xce020c20 */
    uint8_t ctx_buf[0x360];
    memset(ctx_buf, 0, sizeof(ctx_buf));
    el1_saved_state64_t *ctx = (el1_saved_state64_t *)ctx_buf;
    *el1_ctx_u32(ctx, EL1_CTX_NEON_FLAVOR_OFF) = EL1_NEON_STATE64_FLAVOR;
    uint64_t q1[2] = {0x0f0f0f0f0f0f0f0fULL, 0x1111111111111111ULL};
    uint64_t q2[2] = {0xf0f0f0f0f0f0f0f0ULL, 0x2222222222222222ULL};
    uint64_t q3[2] = {0xaaaaaaaaaaaaaaaaULL, 0x4444444444444444ULL};
    el1_write_qreg(ctx, 1u, q1);
    el1_write_qreg(ctx, 2u, q2);
    el1_write_qreg(ctx, 3u, q3);
    assert(el1_emulate_crypto_vec(ctx, 0xce020c20u) == EL1_SHIM_HANDLED);
    uint64_t q0[2] = {0, 0};
    el1_read_qreg(ctx, 0u, q0);
    assert(q0[0] == (q1[0] ^ q2[0] ^ q3[0]));
    assert(q0[1] == (q1[1] ^ q2[1] ^ q3[1]));
}

static void test_fips_gate_state_machine(void) {
    volatile uint32_t gate[2] = {EL1_FIPS_GATE_WAIT, 0u};

    /* Before cc_fips_test runs, all EL0 pages stay vetoed (bit-exact). */
    assert(el1_fips_gate_veto(gate, 0, NULL) == 1);
    assert(el1_fips_gate_veto(gate, 1, "launchd") == 1);
    assert(el1_fips_gate_veto(gate, 3, "mount_apfs") == 1);
    assert(gate[0] == EL1_FIPS_GATE_WAIT);

    /* cc_fips_test latches ACTIVE with its PID and remains vetoed. */
    assert(el1_fips_gate_veto(gate, 5, "cc_fips_test") == 1);
    assert(gate[0] == EL1_FIPS_GATE_ACTIVE);
    assert(gate[1] == 5u);

    /* Concurrent traps from launchd or earlier processes must NOT unlock early. */
    assert(el1_fips_gate_veto(gate, 1, "launchd") == 1);
    assert(el1_fips_gate_veto(gate, 4, "fsck_apfs") == 1);
    assert(el1_fips_gate_veto(gate, 5, "cc_fips_test") == 1);
    assert(gate[0] == EL1_FIPS_GATE_ACTIVE);

    /* First newly spawned post-FIPS process (pid > fips_pid) unlocks rewriting. */
    assert(el1_fips_gate_veto(gate, 6, "logd") == 0);
    assert(gate[0] == EL1_FIPS_GATE_DONE);

    /* Once DONE, steady-state fast path returns 0 regardless of caller. */
    assert(el1_fips_gate_veto(gate, 1, "launchd") == 0);
    assert(el1_fips_gate_veto(gate, 5, "cc_fips_test") == 0);
    assert(el1_fips_gate_veto(gate, 100, "sshd") == 0);
}

static void test_gicv2_vtimer_priority_and_enable_gating(void) {
    enum {
        GICD_ISENABLER = 0x100u / 4u,
        GICD_ISPENDR = 0x200u / 4u,
        GICD_IPRIORITYR = 0x400u / 4u,
        GICD_SPENDSGIR_BYTE = 0xf20u,
        GICC_IAR = 0x00cu / 4u,
        GICC_EOIR = 0x010u / 4u,
        GIC_VTIMER_PPI = 27u,
    };

    uint32_t gicd[0x1000u / 4u];
    uint32_t gicc[0x100u / 4u];
    memset(gicd, 0, sizeof(gicd));
    memset(gicc, 0, sizeof(gicc));

    kido_gicd_va_ptr = gicd;
    kido_gicc_va_ptr = gicc;
    g_test_has_gicv3 = 0;

    /* pe_fiq_init programs PPI 27 to highest priority (0x00) vs 0xa0 for SGIs/PPIs. */
    assert(kido_gicv2_pe_fiq_init() == 1);
    assert(gicd[GICD_IPRIORITYR + 6u] == 0x00a0a0a0u);
    assert(gicd[GICD_IPRIORITYR + 0u] == 0xa0a0a0a0u);
    assert((gicd[GICD_ISENABLER] & (1u << GIC_VTIMER_PPI)) != 0u);

    /* Non-timer IRQ fast path: returns ctrl without touching GICC when vtimer not asserted. */
    kido_g_int_ctrl = 0xdeadbeefULL;
    g_test_vtimer_asserted = 0;
    g_test_vtimer_dispatches = 0;
    gicc[GICC_IAR] = 27u;
    gicc[GICC_EOIR] = 0u;
    assert(kido_gicv2_sleh_irq_hook() == 0xdeadbeefULL);
    assert(g_test_vtimer_dispatches == 0);
    assert(gicc[GICC_EOIR] == 0u);

    /* Normal PPI 27 delivery dispatches vtimer and EOIs token. */
    g_test_vtimer_asserted = 1;
    gicc[GICC_IAR] = 27u;
    assert(kido_gicv2_sleh_irq_hook() == 0ULL);
    assert(g_test_vtimer_dispatches == 1);
    assert(gicc[GICC_EOIR] == 27u);

    /* Spurious 1023 with PPI 27 enabled in GICD dispatches vtimer; disabled does NOT. */
    gicc[GICC_IAR] = 1023u;
    g_test_vtimer_dispatches = 0;
    assert(kido_gicv2_sleh_irq_hook() == 0ULL);
    assert(g_test_vtimer_dispatches == 1);

    gicd[GICD_ISENABLER] &= ~(1u << GIC_VTIMER_PPI);
    g_test_vtimer_dispatches = 0;
    assert(kido_gicv2_sleh_irq_hook() == 0ULL);
    assert(g_test_vtimer_dispatches == 0);

    /* Early-boot ctrl == 0 non-timer IRQ with PPI 27 disabled in GICD must not dispatch vtimer. */
    kido_g_int_ctrl = 0ULL;
    gicc[GICC_IAR] = 64u;
    gicc[GICC_EOIR] = 0u;
    assert(kido_gicv2_sleh_irq_hook() == 0ULL);
    assert(gicc[GICC_EOIR] == 64u);
    assert(g_test_vtimer_dispatches == 0);

    /* Non-timer SGI #1 preempting asserted vtimer with PPI 27 disabled in GICD:
     * re-pends SGI #1, does NOT dispatch vtimer, and hands ctrl directly to AppleARMGICv2. */
    kido_g_int_ctrl = 0x12345678ULL;
    gicc[GICC_IAR] = (2u << 10) | 1u; /* SGI #1 from CPU 2 */
    ((uint8_t *)gicd)[GICD_SPENDSGIR_BYTE + 1u] = 0u;
    assert(kido_gicv2_sleh_irq_hook() == 0x12345678ULL);
    assert(((uint8_t *)gicd)[GICD_SPENDSGIR_BYTE + 1u] == (1u << 2));
    assert(g_test_vtimer_dispatches == 0);

    /* Same SGI #1 preemption with PPI 27 enabled in GICD: re-pends SGI #1, dispatches vtimer, returns 0. */
    gicd[GICD_ISENABLER] |= (1u << GIC_VTIMER_PPI);
    ((uint8_t *)gicd)[GICD_SPENDSGIR_BYTE + 1u] = 0u;
    assert(kido_gicv2_sleh_irq_hook() == 0ULL);
    assert(((uint8_t *)gicd)[GICD_SPENDSGIR_BYTE + 1u] == (1u << 2));
    assert(g_test_vtimer_dispatches == 1);

    /* SPI re-pend path with PPI 27 enabled in GICD. */
    gicc[GICC_IAR] = 64u;
    gicd[GICD_ISPENDR + 2u] = 0u;
    assert(kido_gicv2_sleh_irq_hook() == 0ULL);
    assert(gicd[GICD_ISPENDR + 2u] == 1u);
    assert(g_test_vtimer_dispatches == 2);

    kido_gicd_va_ptr = NULL;
    kido_gicc_va_ptr = NULL;
    kido_g_int_ctrl = 0ULL;
}

int main(void) {
    test_a76_rewrite_and_page_guards();
    test_ldraa_ldrab_emulation();
    test_fp_frintts_and_fjcvtzs();
    test_flagm_and_lrcpc2_and_crypto();
    test_fips_gate_state_machine();
    test_gicv2_vtimer_priority_and_enable_gating();
    puts("el1_shim_test: all assertions passed");
    return 0;
}
