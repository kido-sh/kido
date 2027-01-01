//! Linux ARM64 KVM vCPU ISA sanitization and `CCSIDR_EL1` cache geometry setup
//! for single-node `vma2` guests.

#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

use kvm_bindings::{
    RegList, KVM_REG_ARM64, KVM_REG_ARM64_SYSREG, KVM_REG_ARM64_SYSREG_CRM_MASK,
    KVM_REG_ARM64_SYSREG_CRM_SHIFT, KVM_REG_ARM64_SYSREG_CRN_MASK, KVM_REG_ARM64_SYSREG_CRN_SHIFT,
    KVM_REG_ARM64_SYSREG_OP0_MASK, KVM_REG_ARM64_SYSREG_OP0_SHIFT, KVM_REG_ARM64_SYSREG_OP1_MASK,
    KVM_REG_ARM64_SYSREG_OP1_SHIFT, KVM_REG_ARM64_SYSREG_OP2_MASK, KVM_REG_ARM64_SYSREG_OP2_SHIFT,
    KVM_REG_ARM_DEMUX, KVM_REG_SIZE_U32, KVM_REG_SIZE_U64,
};
use kvm_ioctls::VcpuFd;

use super::cpu_isa::{Arm64IdRegKind, Arm64IdRegs, Vma2IsaPolicy};
use super::host_info::{
    fill_missing_cache_geometry_from_midr, id_aa64mmfr2_has_ccidx, plan_ccsidr_writes, CacheKind,
    HostCacheGeometry,
};

const KVM_REG_ARM_DEMUX_ID_CCSIDR: u64 = 0x0000;

const fn arm64_sys_reg(op0: u64, op1: u64, crn: u64, crm: u64, op2: u64) -> u64 {
    KVM_REG_ARM64
        | KVM_REG_SIZE_U64
        | (KVM_REG_ARM64_SYSREG as u64)
        | ((op0 << KVM_REG_ARM64_SYSREG_OP0_SHIFT) & (KVM_REG_ARM64_SYSREG_OP0_MASK as u64))
        | ((op1 << KVM_REG_ARM64_SYSREG_OP1_SHIFT) & (KVM_REG_ARM64_SYSREG_OP1_MASK as u64))
        | ((crn << KVM_REG_ARM64_SYSREG_CRN_SHIFT) & (KVM_REG_ARM64_SYSREG_CRN_MASK as u64))
        | ((crm << KVM_REG_ARM64_SYSREG_CRM_SHIFT) & (KVM_REG_ARM64_SYSREG_CRM_MASK as u64))
        | ((op2 << KVM_REG_ARM64_SYSREG_OP2_SHIFT) & (KVM_REG_ARM64_SYSREG_OP2_MASK as u64))
}

const _: () = {
    assert!(KVM_REG_ARM64_SYSREG == 0x0013_0000);
    assert!(arm64_sys_reg(3, 0, 0, 0, 0) == 0x6030_0000_0013_c000);
};

const fn arm64_demux_ccsidr_reg(csselr: u8, is_64bit: bool) -> u64 {
    let size = if is_64bit {
        KVM_REG_SIZE_U64
    } else {
        KVM_REG_SIZE_U32
    };
    KVM_REG_ARM64
        | size
        | (KVM_REG_ARM_DEMUX as u64)
        | KVM_REG_ARM_DEMUX_ID_CCSIDR
        | (csselr as u64)
}

const SYSREG_MIDR_EL1: u64 = arm64_sys_reg(3, 0, 0, 0, 0);
const SYSREG_ID_AA64PFR0_EL1: u64 = arm64_sys_reg(3, 0, 0, 4, 0);
const SYSREG_ID_AA64PFR1_EL1: u64 = arm64_sys_reg(3, 0, 0, 4, 1);
const SYSREG_ID_AA64PFR2_EL1: u64 = arm64_sys_reg(3, 0, 0, 4, 2);
const SYSREG_ID_AA64ZFR0_EL1: u64 = arm64_sys_reg(3, 0, 0, 4, 4);
const SYSREG_ID_AA64ISAR0_EL1: u64 = arm64_sys_reg(3, 0, 0, 6, 0);
const SYSREG_ID_AA64ISAR1_EL1: u64 = arm64_sys_reg(3, 0, 0, 6, 1);
const SYSREG_ID_AA64ISAR2_EL1: u64 = arm64_sys_reg(3, 0, 0, 6, 2);
const SYSREG_ID_AA64MMFR0_EL1: u64 = arm64_sys_reg(3, 0, 0, 7, 0);
const SYSREG_ID_AA64MMFR1_EL1: u64 = arm64_sys_reg(3, 0, 0, 7, 1);
const SYSREG_ID_AA64MMFR2_EL1: u64 = arm64_sys_reg(3, 0, 0, 7, 2);
const SYSREG_CLIDR_EL1: u64 = arm64_sys_reg(3, 1, 0, 0, 1);
const SYSREG_CTR_EL0: u64 = arm64_sys_reg(3, 3, 0, 0, 1);

fn get_reg_u64(vcpu: &VcpuFd, reg_id: u64) -> Result<u64, kvm_ioctls::Error> {
    let mut buf = [0u8; 8];
    vcpu.get_one_reg(reg_id, &mut buf)?;
    Ok(u64::from_ne_bytes(buf))
}

fn set_one_reg_retry(vcpu: &VcpuFd, reg_id: u64, data: &[u8]) -> Result<(), kvm_ioctls::Error> {
    for _ in 0..8 {
        match vcpu.set_one_reg(reg_id, data) {
            Ok(_) => return Ok(()),
            Err(e) if e.errno() == libc::EINTR => continue,
            Err(e) => return Err(e),
        }
    }
    vcpu.set_one_reg(reg_id, data).map(|_| ())
}

fn id_reg_sysreg_id(kind: Arm64IdRegKind) -> u64 {
    match kind {
        Arm64IdRegKind::Pfr0 => SYSREG_ID_AA64PFR0_EL1,
        Arm64IdRegKind::Pfr1 => SYSREG_ID_AA64PFR1_EL1,
        Arm64IdRegKind::Pfr2 => SYSREG_ID_AA64PFR2_EL1,
        Arm64IdRegKind::Zfr0 => SYSREG_ID_AA64ZFR0_EL1,
        Arm64IdRegKind::Isar1 => SYSREG_ID_AA64ISAR1_EL1,
        Arm64IdRegKind::Isar2 => SYSREG_ID_AA64ISAR2_EL1,
        Arm64IdRegKind::Mmfr0 => SYSREG_ID_AA64MMFR0_EL1,
    }
}

fn probe_vcpu_id_regs(vcpu: &VcpuFd) -> Arm64IdRegs {
    Arm64IdRegs {
        pfr0: get_reg_u64(vcpu, SYSREG_ID_AA64PFR0_EL1).unwrap_or(0),
        pfr1: get_reg_u64(vcpu, SYSREG_ID_AA64PFR1_EL1).unwrap_or(0),
        pfr2: get_reg_u64(vcpu, SYSREG_ID_AA64PFR2_EL1).ok(),
        zfr0: get_reg_u64(vcpu, SYSREG_ID_AA64ZFR0_EL1).ok(),
        isar0: get_reg_u64(vcpu, SYSREG_ID_AA64ISAR0_EL1).unwrap_or(0),
        isar1: get_reg_u64(vcpu, SYSREG_ID_AA64ISAR1_EL1).unwrap_or(0),
        isar2: get_reg_u64(vcpu, SYSREG_ID_AA64ISAR2_EL1).ok(),
        mmfr0: get_reg_u64(vcpu, SYSREG_ID_AA64MMFR0_EL1).unwrap_or(0),
        mmfr1: get_reg_u64(vcpu, SYSREG_ID_AA64MMFR1_EL1).unwrap_or(0),
        mmfr2: get_reg_u64(vcpu, SYSREG_ID_AA64MMFR2_EL1).unwrap_or(0),
    }
}

pub(crate) fn apply_vma2_isa_sanitization(
    vcpu: &VcpuFd,
    cpu_idx: usize,
    policy: Vma2IsaPolicy,
) -> Arm64IdRegs {
    let raw = probe_vcpu_id_regs(vcpu);
    let plan = raw.sanitize_for_vma2(policy);
    let mut rejected = 0usize;
    for w in &plan.writes {
        let reg_id = id_reg_sysreg_id(w.kind);
        if let Err(e) = set_one_reg_retry(vcpu, reg_id, &w.new_val.to_ne_bytes()) {
            // Fall back to masking each modified 4-bit nibble independently so a single
            // non-writable KVM field (e.g. APA3/GPA3) does not prevent masking WFxT or MTE.
            let mut cur = w.old_val;
            let diff = w.old_val ^ w.new_val;
            let mut field_rejected = 0usize;
            for shift in (0u32..64u32).step_by(4) {
                let nibble = 0xfu64 << shift;
                if (diff & nibble) == 0 {
                    continue;
                }
                let candidate = (cur & !nibble) | (w.new_val & nibble);
                if set_one_reg_retry(vcpu, reg_id, &candidate.to_ne_bytes()).is_ok() {
                    cur = candidate;
                } else {
                    field_rejected += 1;
                }
            }
            if field_rejected > 0 {
                rejected += field_rejected;
                if cpu_idx == 0 {
                    eprintln!(
                        "kido-vmm: host KVM rejected {} sanitize write ({:#x} -> {:#x}, effective {:#x}): {e}",
                        w.kind.name(),
                        w.old_val,
                        w.new_val,
                        cur
                    );
                }
            }
        }
    }
    let effective = if plan.writes.is_empty() {
        raw
    } else {
        probe_vcpu_id_regs(vcpu)
    };
    if cpu_idx == 0 {
        let exposed = effective.exposed_features();
        eprintln!(
            "kido-vmm: guest ARM64 ISA (ptrauth={} isa_compat={} tb_scaled={} rejected={rejected}): exposed=[{}] masked=[{}]",
            policy.ptrauth_enabled,
            policy.isa_compat,
            policy.timebase_scaled,
            exposed.join(","),
            plan.masked_features.join(",")
        );
    }
    effective
}

pub(crate) fn apply_host_ccsidr_geometry(
    vcpu: &VcpuFd,
    cpu_idx: usize,
    geom: &HostCacheGeometry,
) {
    let id_aa64mmfr2 = match get_reg_u64(vcpu, SYSREG_ID_AA64MMFR2_EL1) {
        Ok(v) => v,
        Err(e) => {
            if cpu_idx == 0 {
                eprintln!("kido-vmm: skip CCSIDR_EL1 setup (read ID_AA64MMFR2_EL1 failed: {e})");
            }
            return;
        }
    };
    let clidr = match get_reg_u64(vcpu, SYSREG_CLIDR_EL1) {
        Ok(v) => v,
        Err(e) => {
            if cpu_idx == 0 {
                eprintln!("kido-vmm: skip CCSIDR_EL1 setup (read CLIDR_EL1 failed: {e})");
            }
            return;
        }
    };
    let ctr = get_reg_u64(vcpu, SYSREG_CTR_EL0).unwrap_or((4 << 16) | 4);
    let mut effective_geom = geom.clone();
    let clidr_has_l3 = matches!((clidr >> 6) & 0x7, 2..=4);
    let needs_fallback = ((clidr & 0x7) != 0
        && (effective_geom.l1d.is_none() || effective_geom.l1i.is_none()))
        || (matches!((clidr >> 3) & 0x7, 2..=4) && effective_geom.l2.is_none())
        || (clidr_has_l3 && effective_geom.l3.is_none());
    let used_vcpu_midr_fallback = if needs_fallback {
        let vcpu_midr = get_reg_u64(vcpu, SYSREG_MIDR_EL1).ok().filter(|&v| v != 0);
        fill_missing_cache_geometry_from_midr(&mut effective_geom, vcpu_midr, ctr, clidr_has_l3)
    } else {
        false
    };
    let plan = plan_ccsidr_writes(&effective_geom, clidr, id_aa64mmfr2, ctr);
    if plan.is_empty() {
        return;
    }

    // Upstream Linux KVM `demux_c15_set` strictly requires `KVM_REG_SIZE_U32`.
    // Only attempt 64-bit `FEAT_CCIDX` demux writes if `KVM_GET_REG_LIST` explicitly
    // advertises those 64-bit demux register IDs.
    let reg_list_u64: Option<Vec<u64>> = if plan.iter().any(|item| item.is_64bit) {
        let mut reg_list = match RegList::new(0) {
            Ok(rl) => rl,
            Err(_) => return,
        };
        let list_ok = match vcpu.get_reg_list(&mut reg_list) {
            Ok(()) => true,
            Err(e) if e.errno() == libc::E2BIG => {
                let count = reg_list.as_fam_struct_ref().n as usize;
                match RegList::new(count) {
                    Ok(mut rl) => {
                        let ok = vcpu.get_reg_list(&mut rl).is_ok();
                        reg_list = rl;
                        ok
                    }
                    Err(_) => false,
                }
            }
            Err(_) => false,
        };
        if list_ok {
            Some(reg_list.as_slice().to_vec())
        } else {
            None
        }
    } else {
        None
    };

    let mut applied = Vec::new();
    let mut rejected = 0usize;
    for item in &plan {
        let reg_id = arm64_demux_ccsidr_reg(item.csselr, item.is_64bit);
        if item.is_64bit
            && !reg_list_u64
                .as_ref()
                .is_some_and(|ids| ids.contains(&reg_id))
        {
            if cpu_idx == 0 {
                eprintln!(
                    "kido-vmm: skip 64-bit FEAT_CCIDX CCSIDR_EL1 write (csselr={} reg={reg_id:#x} not advertised by KVM_GET_REG_LIST)",
                    item.csselr
                );
            }
            continue;
        }
        let res = if item.is_64bit {
            set_one_reg_retry(vcpu, reg_id, &item.value.to_ne_bytes())
        } else {
            set_one_reg_retry(vcpu, reg_id, &(item.value as u32).to_ne_bytes())
        };
        match res {
            Ok(()) => {
                if cpu_idx == 0 {
                    let tag = match item.kind {
                        CacheKind::Data => "D",
                        CacheKind::Instruction => "I",
                        CacheKind::Unified => "U",
                    };
                    applied.push(format!("L{}{tag}={}K", item.level, item.size_bytes / 1024));
                }
            }
            Err(e) => {
                rejected += 1;
                if cpu_idx == 0 {
                    eprintln!(
                        "kido-vmm: host KVM rejected CCSIDR_EL1 write (csselr={} ccidx={} reg={reg_id:#x} val={:#x}): {e}; continuing with kernel default",
                        item.csselr,
                        u8::from(item.is_64bit),
                        item.value
                    );
                }
            }
        }
    }
    if cpu_idx == 0 && !applied.is_empty() {
        eprintln!(
            "kido-vmm: configured KVM CCSIDR_EL1 cache geometry (ccidx={} clidr={clidr:#x} midr_baseline={} rejected={rejected}): {}",
            u8::from(id_aa64mmfr2_has_ccidx(id_aa64mmfr2)),
            u8::from(used_vcpu_midr_fallback || effective_geom.used_midr_baseline()),
            applied.join(" ")
        );
    }
}
