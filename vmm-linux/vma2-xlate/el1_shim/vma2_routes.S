/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

/* Fixed entry jump table, GICv2 interrupt hooks, dynamic CTR_EL0.DminLine
 * cache maintenance trampolines, and sleh_synchronous EC=0 dispatch block
 * for stock vma2 (26B131) on ARMv8.2-A (Cortex-A76) Linux KVM.
 */

/* Fixed 13-slot branch table placed at SHIM_VA so the VMM binds hooks to
 * deterministic offsets (+0x00..+0x30) independent of compiler code layout. */
.section .entry_table, "ax"
.balign 64
.global kido_shim_entry_table
kido_shim_entry_table:
    b       el1_arm64e_shim_entry                  /* +0x00 slot  0 */
    b       el1_el0_sync_fast_path                 /* +0x04 slot  1 */
    b       kido_platform_fiq                      /* +0x08 slot  2 */
    b       kido_platform_irq                      /* +0x0c slot  3 */
    b       kido_platform_ack                      /* +0x10 slot  4 */
    b       kido_platform_finish                   /* +0x14 slot  5 */
    b       kido_gicv2_configure_shared            /* +0x18 slot  6 */
    b       kido_gicv2_configure_banked            /* +0x1c slot  7 */
    b       kido_clean_poc_dcache_region           /* +0x20 slot  8 */
    b       kido_clean_poc_dcache_region_nobarrier /* +0x24 slot  9 */
    b       kido_wimg_to_pte_hook                  /* +0x28 slot 10 */
    b       kido_bzero_phys_post                   /* +0x2c slot 11 */
    b       kido_secondary_reset_poc_clean         /* +0x30 slot 12 */

.section .irq_routes, "ax"
.balign 4
.global kido_platform_fiq, kido_platform_ack, kido_platform_finish, kido_platform_irq

kido_platform_fiq:
    bl      kido_gicv2_pe_fiq_init
    cbnz    w0, 1f
    mrs     x8, mpidr_el1
    b       kido_fiq_resume
1:  b       kido_fiq_done

/* The FIQ path carries the interrupt acknowledge token in x20 across calls.
 * Preserve x0, x1, x8, x9, x30, and NZCV across the C helpers since the hooked
 * mrs/msr instructions clobber neither flags nor other GPRs. */
kido_platform_ack:
    stp     x0, x1, [sp, #-48]!
    stp     x8, x9, [sp, #16]
    mrs     x9, nzcv
    stp     x30, x9, [sp, #32]
    bl      kido_gicv2_read_iar0
    mov     x20, x0
    ldp     x30, x9, [sp, #32]
    msr     nzcv, x9
    ldp     x8, x9, [sp, #16]
    ldp     x0, x1, [sp], #48
    ret

kido_platform_finish:
    stp     x0, x1, [sp, #-48]!
    stp     x8, x9, [sp, #16]
    mrs     x9, nzcv
    stp     x30, x9, [sp, #32]
    mov     x0, x20
    bl      kido_gicv2_write_eoir0
    ldp     x30, x9, [sp, #32]
    msr     nzcv, x9
    ldp     x8, x9, [sp, #16]
    ldp     x0, x1, [sp], #48
    ret

kido_platform_irq:
    bl      kido_gicv2_sleh_irq_hook
    cbnz    x0, 2f
    b       kido_irq_done
2:  b       kido_irq_dispatch

/* Dynamic CTR_EL0.DminLine (64B on Cortex-A76) PoC cache maintenance and
 * non-WB PTE/bzero coherency trampolines. Pure leaf ABI preserving callee
 * and XNU caller-live registers. */
.section .cache_ops, "ax"
.balign 4
.global kido_clean_poc_dcache_region
.global kido_clean_poc_dcache_region_nobarrier
.global kido_wimg_to_pte_hook
.global kido_bzero_phys_post
.global kido_secondary_reset_poc_clean

kido_clean_poc_dcache_region:
    cbz     x1, 2f
    dsb     sy
    mrs     x9, ctr_el0
    ubfx    x9, x9, #16, #4
    mov     x10, #4
    lsl     x10, x10, x9
    sub     x11, x10, #1
    add     x2, x0, x1
    bic     x0, x0, x11
1:  dc      civac, x0
    add     x0, x0, x10
    cmp     x0, x2
    b.lo    1b
2:  dsb     sy
    ret

kido_clean_poc_dcache_region_nobarrier:
    cbz     x1, 2f
    mrs     x9, ctr_el0
    ubfx    x9, x9, #16, #4
    mov     x10, #4
    lsl     x10, x10, x9
    sub     x11, x10, #1
    add     x2, x0, x1
    bic     x0, x0, x11
1:  dc      civac, x0
    add     x0, x0, x10
    cmp     x0, x2
    b.lo    1b
2:  ret

/* Hook for _wimg_to_pte(wimg [x0], pa [x1]): fast-path WB in 2 instructions;
 * clean+invalidate non-WB managed DRAM 16 KiB page via physmap to PoC. */
kido_wimg_to_pte_hook:
    mov     x8, x0
    tst     w8, #0xc
    b.ne    1f
    b       kido_wimg_to_pte_resume
1:  bic     x9, x1, #0x3fff
    mov     x14, #0x4000
    adr     x16, 2f
    b       .Lclean_managed_pa_x16
2:  b       kido_wimg_to_pte_resume

/* Hook for _bzero_phys_internal post-zeroing: clean+invalidate non-WB
 * managed DRAM pages zeroed via cacheable physmap. */
kido_bzero_phys_post:
    cbnz    w25, 1f
    tst     w22, #0xc
    b.eq    2f
    mov     x9, x20
    ldr     x14, [sp, #0x28]
    adr     x16, 2f
    b       .Lclean_managed_pa_x16
1:  b       kido_bzero_phys_unmap
2:  b       kido_bzero_phys_next

/* Leaf helper: x9 = PA, x14 = byte length, x16 = return PC.
 * Preserves x0..x8, x17..x30, sp. Clobbers x9..x15 only. */
.Lclean_managed_pa_x16:
    cbz     x14, .Lclean_ret
    adrp    x10, kido_vm_first_phys
    ldr     x11, [x10, :lo12:kido_vm_first_phys]
    adrp    x10, kido_vm_last_phys
    ldr     x12, [x10, :lo12:kido_vm_last_phys]
    cmp     x9, x11
    ccmp    x9, x12, #2, hs
    b.hs    .Lclean_ret

    adrp    x11, el1_ptov_table
    add     x11, x11, :lo12:el1_ptov_table
    add     x12, x11, #(8 * 24)
.Lptov_scan:
    ldr     x15, [x11, #16]
    cbz     x15, .Lptov_linear
    ldr     x13, [x11, #0]
    subs    x10, x9, x13
    ccmp    x10, x15, #2, hs
    b.lo    .Lptov_match
    add     x11, x11, #24
    cmp     x11, x12
    b.lo    .Lptov_scan
    b       .Lptov_linear
.Lptov_match:
    ldr     x13, [x11, #8]
    add     x10, x13, x10
    b       .Ldo_civac

.Lptov_linear:
    adrp    x11, el1_gphys_base
    ldr     x12, [x11, :lo12:el1_gphys_base]
    adrp    x11, el1_real_phys_size
    ldr     x15, [x11, :lo12:el1_real_phys_size]
    subs    x10, x9, x12
    ccmp    x10, x15, #2, hs
    b.hs    .Lclean_ret
    adrp    x11, el1_gvirt_base
    ldr     x12, [x11, :lo12:el1_gvirt_base]
    cbz     x12, .Lclean_ret
    add     x10, x12, x10

.Ldo_civac:
    dsb     sy
    mrs     x11, ctr_el0
    ubfx    x11, x11, #16, #4
    mov     x12, #4
    lsl     x12, x12, x11
    sub     x13, x12, #1
    add     x15, x10, x14
    bic     x10, x10, x13
.Lcivac_loop:
    dc      civac, x10
    add     x10, x10, x12
    cmp     x10, x15
    b.lo    .Lcivac_loop
    dsb     sy
.Lclean_ret:
    br      x16

/* Secondary CPU MMU-off PoC coherency prologue for hosts without FEAT_S2FWB
 * (e.g. ARMv8.2-A Cortex-A76). Executed at LowResetVectorBase before Stage-1
 * MMU enable so non-cacheable loads observe CPU 0's dirty L1/L2 writes to
 * BootCpuDataTable, CpuDataEntries, cpu_data_t, const_boot_args, and cpu_ttep. */
kido_secondary_reset_poc_clean:
    msr     oslar_el1, xzr
    msr     daifset, #15
    mrs     x11, ctr_el0
    ubfx    x11, x11, #16, #4
    mov     x12, #4
    lsl     x12, x12, x11
    sub     x13, x12, #1

    /* 1. Clean BootCpuDataTable (+0..+128 B) and read CpuDataEntries PA. */
    adrp    x9, kido_boot_cpu_table
    add     x9, x9, :lo12:kido_boot_cpu_table
    mov     x10, x9
    add     x15, x10, #128
    bic     x10, x10, x13
1:  dc      civac, x10
    add     x10, x10, x12
    cmp     x10, x15
    b.lo    1b
    dsb     sy

    ldr     x1, [x9, #8]
    cbz     x1, 4f
    /* 2. Clean CpuDataEntries table (32 entries * 16 B = 512 B). */
    mov     x10, x1
    add     x15, x10, #512
    bic     x10, x10, x13
2:  dc      civac, x10
    add     x10, x10, x12
    cmp     x10, x15
    b.lo    2b
    dsb     sy

    /* 3. Clean every registered cpu_data_t physical page (4 KiB each). */
    add     x3, x1, #512
3:  ldr     x10, [x1]
    cbz     x10, 31f
    add     x15, x10, #0x1000
    bic     x10, x10, x13
30: dc      civac, x10
    add     x10, x10, x12
    cmp     x10, x15
    b.lo    30b
31: add     x1, x1, #16
    cmp     x1, x3
    b.lo    3b

4:  /* 4. Clean const_boot_args (+0..+4096 B) and cpu_ttep (+0..+128 B). */
    adrp    x10, kido_const_boot_args
    add     x10, x10, :lo12:kido_const_boot_args
    add     x15, x10, #0x1000
    bic     x10, x10, x13
5:  dc      civac, x10
    add     x10, x10, x12
    cmp     x10, x15
    b.lo    5b

    adrp    x10, kido_cpu_ttep
    add     x10, x10, :lo12:kido_cpu_ttep
    add     x15, x10, #128
    bic     x10, x10, x13
6:  dc      civac, x10
    add     x10, x10, x12
    cmp     x10, x15
    b.lo    6b

    dsb     sy
    isb
    b       kido_low_reset_resume

/* Ten fixed instruction slots (40 bytes) placed in sleh_synchronous EC=0.
 * x19 = arm_saved_state64_t*, w20 = ESR_EL1, x21 = FAR_EL1. */
.section .dispatch, "ax"
.balign 4
    mov     x0, x19
    mov     w1, w20
    bl      el1_arm64e_shim_entry
    cbz     w0, el1_resume_user
    cmp     w0, #2
    b.ne    el1_dispatch_fault
    ldr     w20, [x19, #0x120]
    ldr     x21, [x19, #0x118]
    b       el1_dispatch_fault
    nop
