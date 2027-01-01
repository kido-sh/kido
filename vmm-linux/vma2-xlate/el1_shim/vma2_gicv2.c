/* Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

/* Clean-room XNU vma2 (26B131) EL1 direct-map helper and GICv2 interrupt
 * controller bindings for non-PAuth ARMv8.2-A (Cortex-A76) Linux KVM hosts.
 *
 * Compiled with -march=armv8.2-a -mgeneral-regs-only -ffixed-x18 -ffreestanding.
 */

#include <stddef.h>
#include <stdint.h>

#include "el1_shim.h"

typedef struct {
    uint64_t pa;
    uint64_t va;
    uint64_t len;
} el1_ptov_entry_t;

typedef struct {
    uint8_t reserved[168];
    uint32_t lines;
    uint8_t gap[36];
    volatile uint32_t *distributor;
    volatile uint32_t *cpu;
} kido_gicv2_ctrl_t;

_Static_assert(offsetof(kido_gicv2_ctrl_t, lines) == 168, "GICv2 lines offset");
_Static_assert(offsetof(kido_gicv2_ctrl_t, distributor) == 208, "GICv2 GICD offset");
_Static_assert(offsetof(kido_gicv2_ctrl_t, cpu) == 216, "GICv2 GICC offset");

/* Linker-defined kernelcache symbol addresses for the target vma2 build. */
extern const el1_ptov_entry_t el1_ptov_table[8];
extern const uint64_t el1_gphys_base;
extern const uint64_t el1_gvirt_base;
extern const uint64_t el1_real_phys_size;
extern volatile uint32_t *volatile kido_gicd_va_ptr;
extern volatile uint32_t *volatile kido_gicc_va_ptr;
extern volatile uint64_t kido_g_int_ctrl;
extern void kido_rtclock_intr(void);
extern const void *kido_current_proc(void);
extern int kido_proc_selfpid(void);
extern const char *kido_proc_best_name(const void *proc);
extern volatile uint32_t kido_fips_gate_state[2];

enum {
    GICD_CTLR = 0x000u / 4u,
    GICD_IGROUPR = 0x080u / 4u,
    GICD_ISENABLER = 0x100u / 4u,
    GICD_ISPENDR = 0x200u / 4u,
    GICD_IPRIORITYR = 0x400u / 4u,
    GICD_ITARGETSR = 0x800u / 4u,
    GICD_SPENDSGIR_BYTE = 0xf20u,

    GICC_CTLR = 0x000u / 4u,
    GICC_PMR = 0x004u / 4u,
    GICC_BPR = 0x008u / 4u,
    GICC_IAR = 0x00cu / 4u,
    GICC_EOIR = 0x010u / 4u,

    GIC_VTIMER_PPI = 27u,
    GIC_MAX_VALID_IRQ = 1019u,
    GIC_IRQ_ID_MASK = 1023u,
    GIC_DEFAULT_PRIO = 0xa0a0a0a0u,
    /* Priority 0x00 for PPI 27 (byte 3 of GICD_IPRIORITYR[6]) so GICC_IAR
     * always acknowledges PPI 27 ahead of simultaneously pending SGIs/SPIs
     * at priority 0xa0. */
    GIC_VTIMER_PRIO_WORD = 0x00a0a0a0u,
};

#ifndef KIDO_EL1_HOST_TEST
uint64_t el1_phystokv(uint64_t pa) {
    for (uint32_t i = 0u; i < 8u; ++i) {
        const uint64_t len = el1_ptov_table[i].len;
        if (len == 0ULL) {
            break;
        }
        const uint64_t off = pa - el1_ptov_table[i].pa;
        if (off < len) {
            return el1_ptov_table[i].va + off;
        }
    }
    const uint64_t off = pa - el1_gphys_base;
    if (off < el1_real_phys_size && el1_gvirt_base != 0ULL) {
        return el1_gvirt_base + off;
    }
    return 0ULL;
}

__attribute__((weak))
int el1_page_veto(const volatile uint32_t *page) {
    (void)page;
    /* Fast path once FIPSPOST_USER has completed and a post-FIPS process has run. */
    if (__atomic_load_n(&kido_fips_gate_state[0], __ATOMIC_ACQUIRE) == EL1_FIPS_GATE_DONE) {
        return 0;
    }
    const void *proc = kido_current_proc();
    const char *name = proc ? kido_proc_best_name(proc) : (const char *)0;
    const int pid = kido_proc_selfpid();
    return el1_fips_gate_veto(kido_fips_gate_state, pid, name);
}
#endif

#ifdef KIDO_EL1_HOST_TEST
extern int kido_host_test_has_gicv3(void);
extern int kido_host_test_vtimer_asserted(void);
extern void kido_host_test_dispatch_vtimer(void);

static inline int kido_has_gicv3_sysregs(void) {
    return kido_host_test_has_gicv3();
}

static inline void kido_gic_barrier(void) {
}
#else
static inline int kido_has_gicv3_sysregs(void) {
    uint64_t pfr0 = 0ULL;
    __asm__ volatile("mrs %0, id_aa64pfr0_el1" : "=r"(pfr0));
    return ((pfr0 >> 24) & 0xfULL) != 0ULL;
}

static inline void kido_gic_barrier(void) {
    __asm__ volatile("dsb sy\nisb" ::: "memory");
}
#endif

static void kido_gicv2_init_shared(volatile uint32_t *gicd, uint32_t lines) {
    if (!gicd) {
        return;
    }
    if (lines > GIC_IRQ_ID_MASK + 1u) {
        lines = GIC_IRQ_ID_MASK + 1u;
    }
    /* Linux KVM vGICv2 only enables Group 0 in GICD_CTLR (bit 0). Keep all
     * SPIs in Group 0 so GICD + GICC (FIQEn=0) deliver them as IRQs. */
    for (uint32_t irq = 32u; irq < lines; irq += 32u) {
        gicd[GICD_IGROUPR + irq / 32u] = 0u;
    }
    for (uint32_t irq = 32u; irq < lines; irq += 4u) {
        gicd[GICD_IPRIORITYR + irq / 4u] = GIC_DEFAULT_PRIO;
        gicd[GICD_ITARGETSR + irq / 4u] = 0x01010101u;
    }
    gicd[GICD_CTLR] = 3u;
}

static void kido_gicv2_init_local(volatile uint32_t *gicd, volatile uint32_t *gicc) {
    if (gicd) {
        /* Keep SGIs and PPI 27 in Group 0 so KVM vGICv2 delivers them. */
        gicd[GICD_IGROUPR] = 0u;
        for (uint32_t i = 0u; i < 8u; ++i) {
            gicd[GICD_IPRIORITYR + i] =
                (i == GIC_VTIMER_PPI / 4u) ? GIC_VTIMER_PRIO_WORD : GIC_DEFAULT_PRIO;
        }
        gicd[GICD_ISENABLER] = (1u << GIC_VTIMER_PPI) | 0xffffu;
    }
    if (gicc) {
        gicc[GICC_BPR] = 0u;
        gicc[GICC_PMR] = 0xf0u;
        gicc[GICC_CTLR] = (gicc[GICC_CTLR] & 0x60u) | 3u;
    }
}

void kido_gicv2_configure_shared(volatile kido_gicv2_ctrl_t *ctrl) {
    if (!ctrl || !ctrl->distributor) {
        return;
    }
    kido_gicv2_init_shared(ctrl->distributor, ctrl->lines);
    kido_gic_barrier();
}

void kido_gicv2_configure_banked(volatile kido_gicv2_ctrl_t *ctrl) {
    if (!ctrl) {
        return;
    }
    kido_gicv2_init_local(ctrl->distributor, ctrl->cpu);
    kido_gic_barrier();
}

int kido_gicv2_pe_fiq_init(void) {
    if (kido_has_gicv3_sysregs()) {
        return 0;
    }
    volatile uint32_t *gicd = kido_gicd_va_ptr;
    volatile uint32_t *gicc = kido_gicc_va_ptr;
    if (gicd && gicc) {
        gicd[GICD_CTLR] = 3u;
        kido_gicv2_init_local(gicd, gicc);
        kido_gic_barrier();
    }
    return 1;
}

uint64_t kido_gicv2_read_iar0(void) {
    /* Only patched into the kernel when the host exposes VGICv2. Avoid
     * trapping on ID_AA64PFR0_EL1 (HCR_EL2.TID3) on the interrupt hot path. */
    volatile uint32_t *gicc = kido_gicc_va_ptr;
    return gicc ? (uint64_t)gicc[GICC_IAR] : (uint64_t)GIC_IRQ_ID_MASK;
}

void kido_gicv2_write_eoir0(uint64_t token) {
    volatile uint32_t *gicc = kido_gicc_va_ptr;
    if (gicc) {
        gicc[GICC_EOIR] = (uint32_t)token;
        kido_gic_barrier();
    }
}

static void kido_dispatch_vtimer(void) {
#ifdef KIDO_EL1_HOST_TEST
    kido_host_test_dispatch_vtimer();
#else
    uint64_t tpidr = 0ULL;
    __asm__ volatile("mrs %0, tpidr_el1" : "=r"(tpidr));
    const uint64_t cpu_data = *(const volatile uint64_t *)(tpidr + 408u);
    if (cpu_data != 0ULL) {
        *(volatile uint32_t *)(cpu_data + 112u) = 0xffffffffu;
    }
    kido_rtclock_intr();
#endif
}

static inline int kido_vtimer_asserted(void) {
#ifdef KIDO_EL1_HOST_TEST
    return kido_host_test_vtimer_asserted();
#else
    uint64_t ctl = 0ULL;
    __asm__ volatile("mrs %0, cntv_ctl_el0" : "=r"(ctl));
    /* ENABLE=1 (bit 0), IMASK=0 (bit 1), ISTATUS=1 (bit 2). */
    return (ctl & 0x7ULL) == 0x5ULL;
#endif
}

static inline int kido_vtimer_gicd_enabled(volatile uint32_t *gicd) {
    return gicd && (gicd[GICD_ISENABLER] & (1u << GIC_VTIMER_PPI)) != 0u;
}

uint64_t kido_gicv2_sleh_irq_hook(void) {
    const uint64_t ctrl = kido_g_int_ctrl;
    volatile uint32_t *gicc = kido_gicc_va_ptr;
    if (!gicc) {
        return ctrl;
    }
    /* Zero-trap fast path: CNTV_CTL_EL0 is read natively at EL1 without
     * trapping to KVM, whereas ID_AA64PFR0_EL1 traps via HCR_EL2.TID3 and
     * GICC_HPPIR traps in HYP (and is RAZ) when VGICv2 uses proxy trapping.
     * Hand non-timer IRQs directly to AppleARMGICv2 without touching GICC. */
    const int vtimer_pending = kido_vtimer_asserted();
    if (ctrl != 0ULL && !vtimer_pending) {
        return ctrl;
    }

    const uint32_t token = gicc[GICC_IAR];
    const uint32_t id = token & GIC_IRQ_ID_MASK;
    if (id == GIC_VTIMER_PPI) {
        kido_dispatch_vtimer();
        gicc[GICC_EOIR] = token;
        kido_gic_barrier();
        return 0ULL;
    }

    volatile uint32_t *gicd = kido_gicd_va_ptr;
    if (id > GIC_MAX_VALID_IRQ) {
        if (vtimer_pending && kido_vtimer_gicd_enabled(gicd)) {
            kido_dispatch_vtimer();
        }
        return 0ULL;
    }

    gicc[GICC_EOIR] = token;
    kido_gic_barrier();
    if (ctrl == 0ULL) {
        if (vtimer_pending && kido_vtimer_gicd_enabled(gicd)) {
            kido_dispatch_vtimer();
        }
        return 0ULL;
    }

    /* A non-timer interrupt was acknowledged ahead of PPI 27; re-pend it in
     * GICD so AppleARMGICv2 handles it. If PPI 27 is enabled in GICD and
     * asserted, dispatch it before returning 0 so level-sensitive PPI 27 is
     * de-asserted and cannot livelock; if PPI 27 is disabled in GICD, hand
     * control back to AppleARMGICv2 directly without dispatching the timer. */
    if (gicd) {
        if (id < 16u) {
            volatile uint8_t *bytes = (volatile uint8_t *)gicd;
            bytes[GICD_SPENDSGIR_BYTE + id] = (uint8_t)(1u << ((token >> 10) & 7u));
        } else {
            gicd[GICD_ISPENDR + id / 32u] = 1u << (id % 32u);
        }
        kido_gic_barrier();
    }
    if (kido_vtimer_gicd_enabled(gicd)) {
        kido_dispatch_vtimer();
        return 0ULL;
    }
    return ctrl;
}
