/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

/* Linker script placing the Kido vma2 EL1 shim, GICv2 handlers, and cache
 * trampolines into the 16 KiB RX cave at 0xFFFFFE0008DAC000 and the 40-byte
 * sleh_synchronous EC=0 dispatch block at 0xFFFFFE000A0DF878 (build 26C91). */

ENTRY(kido_shim_entry_table)

MEMORY {
    fault    (rx) : ORIGIN = 0xFFFFFE000A0DF878, LENGTH = 40
    platform (rx) : ORIGIN = 0xFFFFFE0008DAC000, LENGTH = 0x4000
}

/* Kernelcache 26C91 symbol bindings. */
PROVIDE(el1_ptov_table         = 0xFFFFFE00078B1118);
PROVIDE(el1_real_phys_size     = 0xFFFFFE00078B11D8);
PROVIDE(el1_gphys_base         = 0xFFFFFE0007979858);
PROVIDE(el1_gvirt_base         = 0xFFFFFE0007975B50);
PROVIDE(kido_vm_first_phys     = 0xFFFFFE000793C150);
PROVIDE(kido_vm_last_phys      = 0xFFFFFE000793C158);
PROVIDE(xnu_el0_sync           = 0xFFFFFE0009F05ADC);
PROVIDE(el1_resume_user        = 0xFFFFFE000A0DFFE8);
PROVIDE(el1_dispatch_fault     = 0xFFFFFE000A0DF8A0);
PROVIDE(kido_fiq_resume        = 0xFFFFFE000A83ACF4);
PROVIDE(kido_fiq_done          = 0xFFFFFE000A83AE54);
PROVIDE(kido_irq_dispatch      = 0xFFFFFE000A0E31AC);
PROVIDE(kido_irq_done          = 0xFFFFFE000A0E31D0);
PROVIDE(kido_gicd_va_ptr       = 0xFFFFFE000ACE9098);
PROVIDE(kido_gicc_va_ptr       = 0xFFFFFE000ACE90A0);
PROVIDE(kido_g_int_ctrl        = 0xFFFFFE000ACE9070);
PROVIDE(kido_rtclock_intr      = 0xFFFFFE000A0ECB50);
PROVIDE(kido_wimg_to_pte_resume = 0xFFFFFE000A0BD7D4);
PROVIDE(kido_bzero_phys_next   = 0xFFFFFE000A0DE600);
PROVIDE(kido_bzero_phys_unmap  = 0xFFFFFE000A0DE970);
PROVIDE(kido_low_reset_resume  = 0xFFFFFE0009F08408);
PROVIDE(kido_boot_cpu_table    = 0xFFFFFE000789C000);
PROVIDE(kido_const_boot_args   = 0xFFFFFE00078B0C48);
PROVIDE(kido_cpu_ttep          = 0xFFFFFE000793C010);
PROVIDE(kido_current_proc      = 0xFFFFFE000A699D80);
PROVIDE(kido_proc_selfpid      = 0xFFFFFE000A50F318);
PROVIDE(kido_proc_best_name    = 0xFFFFFE000A50FC58);
/* 8-byte zero-initialized slot in dead FairPlayIOKit __DATA.__common,
 * well above FairPlayIOKit::gMetaClass (ends 0xAD8D300). */
PROVIDE(kido_fips_gate_state   = 0xFFFFFE000AD93F00);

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
