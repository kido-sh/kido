/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

/* Pure ARMv8.0-A / ARMv8.2-A EL0 synchronous-exception fast path.
 *
 * Placed ahead of XNU's EL0 synchronous exception entry (`xnu_el0_sync`).
 * Handles hot FEAT_FlagM/FlagM2, FEAT_JSCVT (FJCVTZS), and FEAT_FRINTTS
 * (FRINT32/64 scalar and vector) traps directly in live registers without
 * incurring XNU's full GPR+NEON context save/restore.
 *
 * All other exceptions restore x0..x7 and branch to `xnu_el0_sync` with
 * SP_EL1 and architectural state completely unchanged.
 */

#ifdef __APPLE__
#define CSYM(name) _##name
.macro LOAD_ADDR reg, sym
    adrp    \reg, \sym@PAGE
    add     \reg, \reg, \sym@PAGEOFF
.endm
.macro LOAD_U64 reg, sym
    adrp    \reg, \sym@PAGE
    ldr     \reg, [\reg, \sym@PAGEOFF]
.endm
#else
#define CSYM(name) name
.macro LOAD_ADDR reg, sym
    adrp    \reg, \sym
    add     \reg, \reg, :lo12:\sym
.endm
.macro LOAD_U64 reg, sym
    adrp    \reg, \sym
    ldr     \reg, [\reg, :lo12:\sym]
.endm
#endif

.equ EL1_FP_RES_WREG, 2
/* Stack frame for live-register FP helper call:
 *   [sp +   0.. 15] : uint64_t reg_val[2] (Vn in, Vd/Xd out)
 *   [sp +  16.. 95] : saved x8..x17
 *   [sp +  96..111] : saved x30, w4 (trapping instruction word)
 */
.equ EL1_FP_FRAME, 112

.text
.balign 64
.global CSYM(el1_el0_sync_fast_path)
CSYM(el1_el0_sync_fast_path):
    stp     x0, x1, [sp, #-64]!
    mrs     x0, esr_el1
    lsr     w0, w0, #26
    cbnz    w0, .Lto_xnu_x01            /* EC != 0: not an undefined instruction */
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]

    mrs     x1, spsr_el1
    tbnz    x1, #21, .Lto_xnu           /* software single-step active */
    tst     x1, #0x1f
    b.ne    .Lto_xnu                    /* not AArch64 EL0 */
    mrs     x2, elr_el1
    tst     x2, #3
    b.ne    .Lto_xnu                    /* unaligned PC */

    /* Translate EL0 instruction PC via AT S1E1R (handles execute-only pages). */
    at      s1e1r, x2
    isb
    mrs     x3, par_el1
    tbnz    x3, #0, .Lto_xnu
    and     x3, x3, #0x0000fffffffff000
    bfxil   x3, x2, #0, #12             /* x3 = physical address of faulting insn */

    /* Inline phystokv(x3): scan 8-entry ptov_table, then linear main DRAM window. */
    LOAD_ADDR x0, CSYM(el1_ptov_table)
    add     x5, x0, #(8 * 24)
1:  ldr     x6, [x0, #16]
    cbz     x6, 3f
    ldp     x7, x4, [x0]
    sub     x7, x3, x7
    cmp     x7, x6
    b.lo    2f
    add     x0, x0, #24
    cmp     x0, x5
    b.lo    1b
    b       3f
2:  add     x4, x4, x7
    b       4f
3:  LOAD_U64 x7, CSYM(el1_gphys_base)
    LOAD_U64 x6, CSYM(el1_real_phys_size)
    sub     x7, x3, x7
    cmp     x7, x6
    b.hs    .Lto_xnu
    LOAD_U64 x4, CSYM(el1_gvirt_base)
    cbz     x4, .Lto_xnu
    add     x4, x4, x7
4:  ldr     w4, [x4]                    /* w4 = trapping A64 instruction */

    /* Check FJCVTZS (0x1e7e0000 / mask 0xfffffc00). */
    movz    w6, #0xfc00
    movk    w6, #0xffff, lsl #16
    movz    w7, #0x0000
    movk    w7, #0x1e7e, lsl #16
    and     w5, w4, w6
    cmp     w5, w7
    b.eq    .Lfast_fp

    /* Check scalar FRINT32/64 Z/X (0x1e284000 / mask 0xffbe7c00). */
    movz    w6, #0x7c00
    movk    w6, #0xffbe, lsl #16
    movz    w7, #0x4000
    movk    w7, #0x1e28, lsl #16
    and     w5, w4, w6
    cmp     w5, w7
    b.eq    .Lfast_fp

    /* Check vector FRINT32/64 Z/X (0x0e21e800 / mask 0x9fbfec00). */
    movz    w6, #0xec00
    movk    w6, #0x9fbf, lsl #16
    movz    w7, #0xe800
    movk    w7, #0x0e21, lsl #16
    and     w5, w4, w6
    cmp     w5, w7
    b.eq    .Lfast_fp

    /* Check FEAT_FlagM / FEAT_FlagM2 exact opcodes: CFINV, XAFLAG, AXFLAG. */
    movz    w5, #0x401f
    movk    w5, #0xd500, lsl #16
    cmp     w4, w5
    b.eq    .Lfast_cfinv
    add     w5, w5, #0x20
    cmp     w4, w5
    b.eq    .Lfast_xaflag
    add     w5, w5, #0x20
    cmp     w4, w5
    b.eq    .Lfast_axflag

    /* Check SETF8 / SETF16 (0x3a00080d / mask 0xffffbc1f). */
    movz    w6, #0xbc1f
    movk    w6, #0xffff, lsl #16
    movz    w7, #0x080d
    movk    w7, #0x3a00, lsl #16
    and     w5, w4, w6
    cmp     w5, w7
    b.eq    .Lfast_setf

    /* Check RMIF (0xba000400 / mask 0xffe07c10). */
    movz    w6, #0x7c10
    movk    w6, #0xffe0, lsl #16
    movz    w7, #0x0400
    movk    w7, #0xba00, lsl #16
    and     w5, w4, w6
    cmp     w5, w7
    b.ne    .Lto_xnu

    /* RMIF Xn, #shift, #mask */
    adr     x0, 5f
    b       .Lread_xn
5:  ubfx    w6, w4, #15, #6
    ror     x5, x5, x6
    and     w4, w4, #15
    ubfx    w6, w1, #28, #4
    bic     w6, w6, w4
    and     w5, w5, w4
    orr     w6, w6, w5
    bfi     x1, x6, #28, #4
    b       .Lfast_done

.Lfast_cfinv:
    eor     x1, x1, #(1 << 29)
    b       .Lfast_done

.Lfast_xaflag:
    /* N = !C & !Z, Z = Z & C, C = C | Z, V = !C & Z */
    ubfx    w6, w1, #29, #1
    ubfx    w7, w1, #30, #1
    orr     w5, w6, w7
    eor     w0, w5, #1
    bfi     x1, x0, #31, #1
    and     w0, w6, w7
    bfi     x1, x0, #30, #1
    bfi     x1, x5, #29, #1
    bic     w0, w7, w6
    bfi     x1, x0, #28, #1
    b       .Lfast_done

.Lfast_axflag:
    /* N = 0, Z = Z | V, C = C & !V, V = 0 */
    ubfx    w5, w1, #28, #1
    ubfx    w6, w1, #29, #1
    ubfx    w7, w1, #30, #1
    orr     w7, w7, w5
    bic     w6, w6, w5
    bfi     x1, xzr, #28, #4
    bfi     x1, x7, #30, #1
    bfi     x1, x6, #29, #1
    b       .Lfast_done

.Lfast_setf:
    adr     x0, 6f
    b       .Lread_xn
6:  tbnz    w4, #14, 7f
    lsl     w5, w5, #8
7:  ubfx    w6, w5, #15, #1
    ubfx    w7, w5, #16, #1
    eor     w7, w7, w6
    tst     w5, #0xffff
    cset    w0, eq
    bfi     x1, x6, #31, #1
    bfi     x1, x0, #30, #1
    bfi     x1, x7, #28, #1

.Lfast_done:
    msr     spsr_el1, x1
    add     x2, x2, #4
    msr     elr_el1, x2
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    ldp     x0, x1, [sp], #64
    eret
    dsb     nsh
    isb

.Lto_xnu:
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
.Lto_xnu_x01:
    ldp     x0, x1, [sp], #64
    b       CSYM(xnu_el0_sync)

.Lfast_fp:
    /* Ensure FP/SIMD access is enabled at EL0/EL1 before touching live Q regs. */
    mrs     x0, cpacr_el1
    ubfx    x0, x0, #20, #2
    cmp     x0, #3
    b.ne    .Lto_xnu

    sub     sp, sp, #EL1_FP_FRAME
    stp     x8, x9, [sp, #16]
    stp     x10, x11, [sp, #32]
    stp     x12, x13, [sp, #48]
    stp     x14, x15, [sp, #64]
    stp     x16, x17, [sp, #80]
    stp     x30, x4, [sp, #96]

    /* Spill live Vn into [sp + 0..15], then call integer-only el1_fast_fp_emulate. */
    ubfx    w5, w4, #5, #5
    adr     x6, .Lstore_vn
    add     x6, x6, x5, lsl #3
    br      x6
.Lstore_vn:
.irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
    str     q\n, [sp]
    b       .Lcall_fp_c
.endr

.Lcall_fp_c:
    mov     w0, w4
    mov     x1, sp
    mrs     x2, fpcr
    bl      CSYM(el1_fast_fp_emulate)

    ldp     x8, x9, [sp, #16]
    ldp     x10, x11, [sp, #32]
    ldp     x12, x13, [sp, #48]
    ldp     x14, x15, [sp, #64]
    ldp     x16, x17, [sp, #80]
    ldp     x30, x4, [sp, #96]

    ands    w5, w0, #0xff
    b.eq    .Lfp_unhandled

    /* Merge FPSR flags from bits [15:8]. */
    ubfx    w6, w0, #8, #8
    mrs     x7, fpsr
    orr     x7, x7, x6
    msr     fpsr, x7

    mrs     x1, spsr_el1
    mrs     x2, elr_el1
    cmp     w5, #EL1_FP_RES_WREG
    b.eq    .Lfp_write_wreg

    /* Reload destination Q register from [sp]. */
    and     w5, w4, #31
    adr     x6, .Lload_vd
    add     x6, x6, x5, lsl #3
    br      x6
.Lload_vd:
.irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
    ldr     q\n, [sp]
    b       .Lfp_done
.endr

.Lfp_write_wreg:
    /* FJCVTZS sets NZCV = 0Z00 and writes Wd (zero-extended into Xd). */
    ubfx    w6, w0, #16, #1
    bfi     x1, xzr, #28, #4
    bfi     x1, x6, #30, #1
    ldr     x5, [sp]
    add     sp, sp, #EL1_FP_FRAME
    and     w6, w4, #31
    b       .Lwrite_xd

.Lfp_done:
    add     sp, sp, #EL1_FP_FRAME
    b       .Lfast_done

.Lfp_unhandled:
    add     sp, sp, #EL1_FP_FRAME
    b       .Lto_xnu

/* Read live Xn (n in w4[9:5], 31 -> XZR) into x5; return to x0; clobbers x6. */
.Lread_xn:
    ubfx    w5, w4, #5, #5
    adr     x6, .Lread_xn_tbl
    add     x6, x6, x5, lsl #3
    br      x6
.Lread_xn_tbl:
.irp n, 0, 1, 2, 3, 4, 5, 6, 7
    ldr     x5, [sp, #(8 * \n)]
    br      x0
.endr
.irp n, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30
    mov     x5, x\n
    br      x0
.endr
    mov     x5, xzr
    br      x0

/* Write x5 into live Xd (d in x6, 31 -> drop) and jump to .Lfast_done. */
.Lwrite_xd:
    adr     x0, .Lwrite_xd_tbl
    add     x0, x0, x6, lsl #3
    br      x0
.Lwrite_xd_tbl:
.irp n, 0, 1, 2, 3, 4, 5, 6, 7
    str     x5, [sp, #(8 * \n)]
    b       .Lfast_done
.endr
.irp n, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30
    mov     x\n, x5
    b       .Lfast_done
.endr
    b       .Lfast_done
