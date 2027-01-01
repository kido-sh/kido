//! Cohesive single-node cold-boot launcher for Apple `vma2` guests.
//!
//! Keeps `vma2` guest payload setup, board-quirk diagnostics, NVRAM opening,
//! and verbose boot-arg formatting out of `main.rs`.

#[cfg(target_arch = "aarch64")]
use std::sync::Arc;

#[cfg(target_arch = "aarch64")]
use crate::boot::{ecam_layout_for_ram, zeroize_bytes, EcamLayout, GicVersion};
#[cfg(target_arch = "aarch64")]
use crate::cli::{resolve_boot_args, CliConfig};
#[cfg(target_arch = "aarch64")]
use crate::memory::GuestMemory;

#[cfg(target_arch = "aarch64")]
use super::boards::{detect_host_board_quirk, RecommendedPinPolicy};
#[cfg(target_arch = "aarch64")]
use super::isa_compat::HostIsaCaps;
#[cfg(target_arch = "aarch64")]
use super::nvram::{Vma2Nvram, VMA2_NVRAM_MMIO_BASE, VMA2_NVRAM_MMIO_SIZE};
#[cfg(target_arch = "aarch64")]
use super::{load_vma2_boot, LoadedVma2, Vma2BootConfig};

/// Appends `serial=3` and `-v` when `--vma2-verbose` is requested without
/// duplicating tokens already present in the guest boot command line.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub(crate) fn apply_vma2_verbose_boot_args(cmdline: &str, verbose: bool) -> String {
    if !verbose {
        return cmdline.to_string();
    }
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    let has_serial = tokens.iter().any(|t| t.starts_with("serial="));
    let has_verbose = tokens.contains(&"-v");
    let mut out = cmdline.to_string();
    if !has_serial {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str("serial=3");
    }
    if !has_verbose {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str("-v");
    }
    out
}

/// Host hardware parameters discovered from KVM or HVF before loading `vma2`.
#[cfg(target_arch = "aarch64")]
pub(crate) struct Vma2GuestHw<'a> {
    pub mpidrs: &'a [u64],
    pub gic_version: GicVersion,
    pub gicr_base: u64,
    pub gicr_size: u64,
    pub pa_bits: u32,
    pub cntfrq_hz: u64,
    pub ptrauth_enabled: bool,
}

/// Loads a single-node `vma2` macOS guest into freshly allocated RAM and logs
/// host hardware and board-quirk diagnostics.
#[cfg(target_arch = "aarch64")]
pub(crate) fn load_vma2_guest(
    cfg: &CliConfig,
    mem: &GuestMemory,
    requested_ram: usize,
    hw: &Vma2GuestHw<'_>,
    tag: &str,
) -> Result<(EcamLayout, LoadedVma2, Option<Arc<Vma2Nvram>>), String> {
    let kernel = cfg
        .kernel
        .as_ref()
        .ok_or_else(|| "--kernel is required".to_string())?;
    let devicetree = cfg
        .vma2
        .devicetree
        .as_ref()
        .ok_or_else(|| "--devicetree is required for --apple-vma2".to_string())?;
    let mut boot_args = apply_vma2_verbose_boot_args(&resolve_boot_args(cfg)?, cfg.vma2.verbose);
    let ecam = ecam_layout_for_ram(hw.pa_bits, mem.end())?;
    let ecam_end = ecam
        .base
        .checked_add(ecam.size)
        .ok_or_else(|| "ECAM address overflow".to_string())?;
    if mem.base() < ecam_end && mem.end() > ecam.base {
        return Err(format!(
            "guest RAM {:#x}..{:#x} overlaps PCIe ECAM {:#x}..{:#x}",
            mem.base(),
            mem.end(),
            ecam.base,
            ecam_end
        ));
    }

    if let Some(board) = detect_host_board_quirk() {
        eprintln!(
            "[{tag}] vma2 board profile: {} ({}) - {}",
            board.label, board.id, board.note
        );
        if board.pin_policy == RecommendedPinPolicy::AutoReserveHostCore
            && cfg.pin_cpus.as_deref() == Some("all-pcores")
        {
            eprintln!(
                "[{tag}] vma2 note: --pin-cpus auto is recommended on {} so host IRQs and GPU workers stay off guest vCPU cores",
                board.label
            );
        }
    }

    let isa_caps = HostIsaCaps {
        has_pauth: hw.ptrauth_enabled,
    };
    let isa_compat = cfg.vma2.isa_compat.unwrap_or(isa_caps.needs_isa_compat());
    let vma2_nvram = match cfg.vma2.nvram {
        Some(ref path) => Some(Vma2Nvram::open(path)?),
        None => None,
    };
    let nvram_bank = vma2_nvram.as_ref().map(|n| n.snapshot_bank());
    let nvram_mmio = vma2_nvram
        .as_ref()
        .map(|_| (VMA2_NVRAM_MMIO_BASE, VMA2_NVRAM_MMIO_SIZE));

    let loaded = load_vma2_boot(
        mem,
        &Vma2BootConfig {
            kernel_path: kernel,
            devicetree_path: devicetree,
            trustcache_paths: &cfg.vma2.trustcaches,
            ramdisk_path: cfg.vma2.ramdisk.as_deref(),
            boot_args: &boot_args,
            cpu_mpidrs: hw.mpidrs,
            gic_version: hw.gic_version,
            gicr_base: hw.gicr_base,
            gicr_size: hw.gicr_size,
            ecam,
            cntfrq_hz: hw.cntfrq_hz,
            sip_config: cfg.vma2.sip,
            guest_profile: cfg.vma2.guest_profile,
            boot_uuid: cfg.vma2.boot_uuid.as_deref(),
            preboot_uuid: cfg.vma2.preboot_uuid.as_deref(),
            os_version: cfg.vma2.os_version.as_deref(),
            apply_kvm_patches: cfg.vma2.patch,
            full_os_patches: cfg.vma2.full_os,
            isa_compat,
            el1_shim_path: cfg.vma2.el1_shim.as_deref(),
            auxkc_path: cfg.vma2.auxkc.as_deref(),
            guest_mac: cfg.mac,
            requested_mem_bytes: requested_ram as u64,
            host_overrides: &cfg.vma2.host_overrides,
            nvram_bank: nvram_bank.as_deref(),
            nvram_mmio,
            vmgenid_mmio: Some((
                crate::vmgenid::VMGENID_MMIO_BASE,
                crate::vmgenid::VMGENID_MMIO_SIZE,
                crate::vmgenid::VMGENID_INTID,
            )),
            use_kc_cache: !cfg.isolation.is_strict(),
        },
    )?;
    unsafe {
        zeroize_bytes(boot_args.as_bytes_mut());
    }
    drop(boot_args);

    eprintln!(
        "[{tag}] vma2 boot: entry_pa={:#x} boot_args_pa={:#x} phys={:#x} virt={:#x} kc={:#x} dt={:#x} top={:#x} dram={} MiB cntfrq={} gic={:?} ipa={} ptrauth={} isa_compat={} profile={} sip={:?}",
        loaded.entry_pa,
        loaded.boot_args_pa,
        loaded.phys_base,
        loaded.virt_base,
        loaded.kc_pa,
        loaded.dt_pa,
        loaded.top_of_kernel_data,
        loaded.dram_size >> 20,
        hw.cntfrq_hz,
        hw.gic_version,
        hw.pa_bits,
        hw.ptrauth_enabled,
        isa_compat,
        cfg.vma2.guest_profile.as_str(),
        cfg.vma2.sip.or_else(|| cfg.vma2.guest_profile.default_sip()),
    );
    if let Some(aux_pa) = loaded.auxkc_pa {
        eprintln!(
            "[{tag}] vma2 AuxKC mapped: pa={aux_pa:#x} len={:#x}",
            loaded.auxkc_len
        );
    }
    let disp_summary = loaded.host_info.display_info.as_ref().map(|d| {
        format!(
            "{} ({}x{}@{}Hz scale={:.1}x tr={})",
            d.product_name,
            d.preferred_w,
            d.preferred_h,
            d.preferred_refresh_mhz / 1000,
            f64::from(d.scale_120) / 120.0,
            d.transport,
        )
    });
    eprintln!(
        "[{tag}] vma2 host: chip='{}' product='{}' dram='{}/{}' l2={:?} gpu_cores={:?} display={:?} cpu_tiers={}P+{}E",
        loaded.host_info.chip_name,
        loaded.host_info.product_name,
        loaded.host_info.dram_type,
        loaded.host_info.dram_vendor,
        loaded.host_info.l2_cache_bytes,
        loaded.host_info.gpu_core_count,
        disp_summary.as_deref(),
        loaded.host_info.cpu_topology.performance_cpus.len(),
        loaded.host_info.cpu_topology.efficiency_cpus.len(),
    );
    if loaded.host_info.cpu_topology.is_heterogeneous() {
        if let Some(ref pin_spec) = cfg.pin_cpus {
            if let Ok(crate::cpu_topology::PinPolicy::Explicit(pinned)) =
                crate::cpu_topology::PinPolicy::parse(pin_spec)
            {
                let (p_cnt, e_cnt) = loaded.host_info.cpu_topology.pinned_tier_counts(&pinned);
                if p_cnt > 0 && e_cnt > 0 {
                    eprintln!(
                        "[{tag}] vma2 note: --pin-cpus mixes {}P+{}E physical cores, \
                         but RELEASE_ARM64_VMAPPLE uses homogeneous sched_clutch \
                         (single cluster, no AMP sched_edge); keeping homogeneous ADT \
                         topology and recommending P-core-only pinning for vCPUs",
                        p_cnt, e_cnt,
                    );
                }
            }
        }
    }
    if let Some(compat) = loaded.isa_compat_summary {
        eprintln!(
            "[{tag}] vma2 isa_compat: text_exec_rewritten={} shim_bytes={} gicv2_hooks={} verified_sites={}",
            compat.text_exec_rewritten,
            compat.shim_support_bytes,
            compat.gicv2_hooks_applied,
            compat.verified_sites,
        );
    }
    Ok((ecam, loaded, vma2_nvram))
}

#[cfg(test)]
mod tests {
    use super::apply_vma2_verbose_boot_args;

    #[test]
    fn verbose_boot_args_helper_appends_missing_tokens_once() {
        assert_eq!(apply_vma2_verbose_boot_args("rd=disk0s1", false), "rd=disk0s1");
        assert_eq!(
            apply_vma2_verbose_boot_args("rd=disk0s1", true),
            "rd=disk0s1 serial=3 -v"
        );
        assert_eq!(
            apply_vma2_verbose_boot_args("serial=3 rd=disk0s1", true),
            "serial=3 rd=disk0s1 -v"
        );
        assert_eq!(
            apply_vma2_verbose_boot_args("serial=3 -v rd=disk0s1", true),
            "serial=3 -v rd=disk0s1"
        );
    }
}
