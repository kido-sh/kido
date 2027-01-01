/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

/* Linker script placing the Kido vma2 EL1 shim, GICv2 handlers, and cache
 * trampolines into the 16 KiB RX cave at 0xFFFFFE0008D80000 and the 40-byte
 * sleh_synchronous EC=0 dispatch block at 0xFFFFFE000A0A450C (build 26B131). */

ENTRY(kido_shim_entry_table)

MEMORY {
    fault    (rx) : ORIGIN = 0xFFFFFE000A0A450C, LENGTH = 40
    platform (rx) : ORIGIN = 0xFFFFFE0008D80000, LENGTH = 0x4000
}

/* Kernelcache 26B131 symbol bindings. */
PROVIDE(el1_ptov_table         = 0xFFFFFE00078A5110);
PROVIDE(el1_real_phys_size     = 0xFFFFFE00078A51D0);
PROVIDE(el1_gphys_base         = 0xFFFFFE000796D210);
PROVIDE(el1_gvirt_base         = 0xFFFFFE0007969508);
PROVIDE(kido_vm_first_phys     = 0xFFFFFE0007930150);
PROVIDE(kido_vm_last_phys      = 0xFFFFFE0007930158);
PROVIDE(xnu_el0_sync           = 0xFFFFFE0009ECDADC);
PROVIDE(el1_resume_user        = 0xFFFFFE000A0A4C7C);
PROVIDE(el1_dispatch_fault     = 0xFFFFFE000A0A4534);
PROVIDE(kido_fiq_resume        = 0xFFFFFE000A7F7B28);
PROVIDE(kido_fiq_done          = 0xFFFFFE000A7F7C88);
PROVIDE(kido_irq_dispatch      = 0xFFFFFE000A0A7E40);
PROVIDE(kido_irq_done          = 0xFFFFFE000A0A7E64);
PROVIDE(kido_gicd_va_ptr       = 0xFFFFFE000AC7D8F8);
PROVIDE(kido_gicc_va_ptr       = 0xFFFFFE000AC7D900);
PROVIDE(kido_g_int_ctrl        = 0xFFFFFE000AC7D8D0);
PROVIDE(kido_rtclock_intr      = 0xFFFFFE000A0B17E4);
PROVIDE(kido_wimg_to_pte_resume = 0xFFFFFE000A08248C);
PROVIDE(kido_bzero_phys_next   = 0xFFFFFE000A0A3294);
PROVIDE(kido_bzero_phys_unmap  = 0xFFFFFE000A0A3604);
PROVIDE(kido_low_reset_resume  = 0xFFFFFE0009ED0408);
PROVIDE(kido_boot_cpu_table    = 0xFFFFFE0007890000);
PROVIDE(kido_const_boot_args   = 0xFFFFFE00078A4C40);
PROVIDE(kido_cpu_ttep          = 0xFFFFFE0007930010);
PROVIDE(kido_current_proc      = 0xFFFFFE000A657664);
PROVIDE(kido_proc_selfpid      = 0xFFFFFE000A4CE2D0);
PROVIDE(kido_proc_best_name    = 0xFFFFFE000A4CEC10);
/* 8-byte zero-initialized slot in dead FairPlayIOKit __DATA.__common,
 * well above FairPlayIOKit::gMetaClass (ends 0xAD1D090) and 256 B below
 * kext_rw_va (0xAD1E000). */
PROVIDE(kido_fips_gate_state   = 0xFFFFFE000AD1DF00);

SECTIONS {
    .support : {
        KEEP(*(.entry_table))
        *(.text.entry)
        *(.text .text.*)
        *(.irq_routes)
        *(.cache_ops)
        *(.rodata .rodata.*)
        . = ALIGN(64);
    } >platform =0x1f2003d5

    .dispatch : {
        KEEP(*(.dispatch))
    } >fault

    .writable : {
        *(.data* .bss* COMMON .got* .dynamic*)
    } >platform

    .rela_check : {
        *(.rela*)
    } >platform

    /DISCARD/ : {
        *(.comment* .note* .eh_frame* .ARM.*)
    }
}

ASSERT(!SIZEOF(.writable), "EL1 shim must not require writable data")
ASSERT(!SIZEOF(.rela_check), "EL1 shim must not require dynamic relocations")
ASSERT(kido_shim_entry_table == ORIGIN(platform), "entry jump table must sit at SHIM_VA")
ASSERT(SIZEOF(.dispatch) == LENGTH(fault), "dispatch block must be exactly 40 bytes")
