//! Apple `vma2` (`VirtualMac2,1`) ARM64 boot orchestrator for Linux KVM.
//!
//! Splits responsibilities into focused submodules:
//! - [`host_info`]: Dynamic Linux host hardware auto-probing for ADT branding
//! - [`im4p`]: DER `IMG4`/`IM4P` container unwrapping + LZSS/LZFSE decompression
//! - [`adt`]: Apple DeviceTree (`ADT`) parsing, KVM hardware patching, and CHRP v2 NVRAM
//! - [`profile`]: Dynamic multi-build kernelcache resolver with upfront validation
//! - [`macho`]: 64-bit Mach-O kernelcache parsing, TrustCache v1/v2 merging, and KVM patches
//! - [`isa_compat`]: Capability-driven non-PAuth ARMv8.2-A translator, EL1 shim injector, and GICv2/cache patches
//! - [`pci`]: `pcie,vmapple1` ADT wiring and `vma2` 64-bit BAR4 size cap
//! - [`boards`]: Declarative ARM64 Linux board quirk profiles and launch guidance
//! - [`launch`]: Cohesive single-node cold-boot hardware setup and diagnostics
//! - [`nvram`]: Bounded 64 KiB persistent CHRP-v2 NVRAM backing and MMIO window
//! - [`timebase`]: Rational host-to-24 MHz virtual timebase patcher and AArch64 trampolines

pub mod adt;
pub mod boards;
pub mod cpu_isa;
pub mod host_info;
pub mod im4p;
pub mod isa_compat;
pub mod kc_cache;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(crate) mod kvm_vcpu;
pub mod launch;
pub mod macho;
pub mod nvram;
pub mod pci;
pub mod profile;
pub mod timebase;

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::boot::{EcamLayout, GicVersion};
use crate::memory::GuestMemory;

use self::adt::{patch_adt_for_kvm, AdtKvmPatchParams, AdtNode, Vma2GuestProfile, Vma2Identity};
use self::host_info::{probe_host_info, Vma2HostInfo, Vma2HostOverrides};
use self::im4p::unwrap_im4p_or_raw;
use self::kc_cache::{
    compute_kc_cache_key, kc_cache_dir, store_cached_kc, try_open_cached_kc, CachedKcMeta,
    KcCacheKeyInput, KC_CACHE_HEADER_LEN,
};
use self::macho::{apply_kvm_compat_patches_ex, merge_trustcaches, parse_macho_kernelcache};
use self::profile::{Vma2PatchPlan, Vma2ResolvedProfile};
use self::timebase::{apply_timebase_to_24mhz_patch, APPLE_TIMEBASE_HZ};

const ALIGN_16K: u64 = 0x4000;
const ALIGN_1M: u64 = 0x0010_0000;
const ALIGN_4M: u64 = 0x0040_0000;
const ALIGN_32M: u64 = 0x0200_0000;

/// Extra KVM RAM headroom allocated for `--apple-vma2` so 32 MiB slide alignment
/// plus the 8 MiB fallback framebuffer never shrink guest `dram_size` below the
/// user-requested memory size (e.g. exact 10 GiB = `0x2_8000_0000`).
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub const VMA2_RAM_HEADROOM_BYTES: usize = 48 * 1024 * 1024;

const ADT_SLOT_SIZE: u64 = 0x0008_0000; // 512 KiB reserved for serialized ADT
const BOOT_ARGS_SLOT_SIZE: u64 = 0x0001_0000; // 64 KiB reserved for boot_args page
const MIN_MANAGED_RAM_BYTES: u64 = 256 * 1024 * 1024;
const RANDOM_SEED_LEN: usize = 256;

const PANIC_REGION_SIZE: u64 = 0x0010_0000; // 1 MiB unmanaged /pram region
const FB_WIDTH: u64 = 1920;
const FB_HEIGHT: u64 = 1080;
const FB_STRIDE: u64 = FB_WIDTH * 4;
const FB_DEPTH: u64 = 32;
const FB_DISPLAY_GRAPHICS: u64 = 1;
const FB_RESERVE_SIZE: u64 = 8 * 1024 * 1024; // 8 MiB fallback framebuffer

const BOOT_ARGS_REVISION: u16 = 2;
const BOOT_ARGS_VERSION: u16 = 2;
const BOOT_ARGS_CMDLINE_MAX: usize = 1024;
const BOOT_ARGS_PAGE_SIZE: usize = 4096;

#[inline]
fn align_up(val: u64, align: u64) -> Result<u64, String> {
    val.checked_add(align - 1)
        .map(|v| v & !(align - 1))
        .ok_or_else(|| format!("alignment overflow for {val:#x}"))
}

fn read_urandom_256() -> Result<[u8; RANDOM_SEED_LEN], String> {
    let mut buf = [0u8; RANDOM_SEED_LEN];
    let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    Ok(buf)
}

#[derive(Debug, Clone)]
pub struct Vma2BootArgs {
    pub virt_base: u64,
    pub phys_base: u64,
    pub mem_size: u64,
    pub top_of_kernel_data: u64,
    pub fb_base: u64,
    pub fb_display: u64,
    pub fb_stride: u64,
    pub fb_width: u64,
    pub fb_height: u64,
    pub fb_depth: u64,
    pub dt_virt: u64,
    pub dt_len: u32,
    pub cmdline: String,
    pub boot_flags: u64,
    pub mem_size_actual: u64,
}

impl Vma2BootArgs {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let cmd_bytes = self.cmdline.as_bytes();
        if cmd_bytes.len() >= BOOT_ARGS_CMDLINE_MAX || cmd_bytes.contains(&0) {
            return Err(format!(
                "vma2 boot-args must be < {BOOT_ARGS_CMDLINE_MAX} bytes without NUL"
            ));
        }
        if self.mem_size > self.mem_size_actual {
            return Err("vma2 boot_args mem_size exceeds mem_size_actual".to_string());
        }
        let mut buf = vec![0u8; BOOT_ARGS_PAGE_SIZE];
        buf[0x00..0x02].copy_from_slice(&BOOT_ARGS_REVISION.to_le_bytes());
        buf[0x02..0x04].copy_from_slice(&BOOT_ARGS_VERSION.to_le_bytes());
        buf[0x08..0x10].copy_from_slice(&self.virt_base.to_le_bytes());
        buf[0x10..0x18].copy_from_slice(&self.phys_base.to_le_bytes());
        buf[0x18..0x20].copy_from_slice(&self.mem_size.to_le_bytes());
        buf[0x20..0x28].copy_from_slice(&self.top_of_kernel_data.to_le_bytes());
        buf[0x28..0x30].copy_from_slice(&self.fb_base.to_le_bytes());
        buf[0x30..0x38].copy_from_slice(&self.fb_display.to_le_bytes());
        buf[0x38..0x40].copy_from_slice(&self.fb_stride.to_le_bytes());
        buf[0x40..0x48].copy_from_slice(&self.fb_width.to_le_bytes());
        buf[0x48..0x50].copy_from_slice(&self.fb_height.to_le_bytes());
        buf[0x50..0x58].copy_from_slice(&self.fb_depth.to_le_bytes());
        buf[0x60..0x68].copy_from_slice(&self.dt_virt.to_le_bytes());
        buf[0x68..0x6c].copy_from_slice(&self.dt_len.to_le_bytes());
        buf[0x6c..0x6c + cmd_bytes.len()].copy_from_slice(cmd_bytes);
        buf[0x470..0x478].copy_from_slice(&self.boot_flags.to_le_bytes());
        buf[0x478..0x480].copy_from_slice(&self.mem_size_actual.to_le_bytes());
        Ok(buf)
    }
}

pub struct Vma2BootConfig<'a> {
    pub kernel_path: &'a Path,
    pub devicetree_path: &'a Path,
    pub trustcache_paths: &'a [PathBuf],
    pub ramdisk_path: Option<&'a Path>,
    pub boot_args: &'a str,
    pub cpu_mpidrs: &'a [u64],
    pub gic_version: GicVersion,
    pub gicr_base: u64,
    pub gicr_size: u64,
    pub ecam: EcamLayout,
    pub cntfrq_hz: u64,
    pub sip_config: Option<u64>,
    pub guest_profile: Vma2GuestProfile,
    pub boot_uuid: Option<&'a str>,
    pub preboot_uuid: Option<&'a str>,
    pub os_version: Option<&'a str>,
    pub apply_kvm_patches: bool,
    pub full_os_patches: bool,
    pub isa_compat: bool,
    pub el1_shim_path: Option<&'a Path>,
    pub auxkc_path: Option<&'a Path>,
    pub guest_mac: [u8; 6],
    pub requested_mem_bytes: u64,
    pub host_overrides: &'a Vma2HostOverrides,
    pub nvram_bank: Option<&'a [u8]>,
    pub nvram_mmio: Option<(u64, u64)>,
    pub vmgenid_mmio: Option<(u64, u64, u32)>,
    pub use_kc_cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedVma2 {
    pub entry_pa: u64,
    pub boot_args_pa: u64,
    pub phys_base: u64,
    pub virt_base: u64,
    pub kc_pa: u64,
    pub auxkc_pa: Option<u64>,
    pub auxkc_len: u64,
    pub dt_pa: u64,
    pub top_of_kernel_data: u64,
    pub dram_size: u64,
    pub host_info: Vma2HostInfo,
    pub isa_compat_summary: Option<isa_compat::IsaCompatPatchSummary>,
    pub timebase_patched: bool,
}

#[derive(Debug, Clone, Copy)]
struct Vma2MemoryLayout {
    phys_base: u64,
    virt_base: u64,
    tc_pa: u64,
    auxkc_pa: u64,
    kc_pa: u64,
    dt_pa: u64,
    ba_pa: u64,
    rd_pa: u64,
    top_of_kernel_data: u64,
    panic_pa: u64,
    fb_pa: u64,
    managed_mem: u64,
    dram_size: u64,
}

#[derive(Debug, Clone, Copy)]
struct Vma2LayoutRequest {
    ram_base: u64,
    ram_end: u64,
    requested_mem_bytes: u64,
    kc_virt_base: u64,
    kc_span: u64,
    tc_len: u64,
    auxkc_len: u64,
    rd_len: u64,
}

fn plan_memory_layout(req: Vma2LayoutRequest) -> Result<Vma2MemoryLayout, String> {
    let Vma2LayoutRequest {
        ram_base,
        ram_end,
        requested_mem_bytes,
        kc_virt_base,
        kc_span,
        tc_len,
        auxkc_len,
        rd_len,
    } = req;
    // Align kc_pa to match kc_virt_base modulo 32 MiB so (kc_pa - kc_virt_base) is
    // 16 KiB L2-block aligned, leaving space before kc_pa for phys_base + TrustCache + AuxKC.
    let tc_reserve = if tc_len == 0 {
        ALIGN_1M
    } else {
        align_up(tc_len, ALIGN_1M)?.max(ALIGN_1M)
    };
    let auxkc_aligned = if auxkc_len == 0 {
        0
    } else {
        align_up(auxkc_len, ALIGN_16K)?
    };
    let pre_kc_reserve = align_up(
        tc_reserve
            .checked_add(auxkc_aligned)
            .ok_or_else(|| "pre_kc_reserve overflow".to_string())?,
        ALIGN_1M,
    )?;
    let virt_mod = kc_virt_base & (ALIGN_32M - 1);
    let min_kc_pa = ram_base
        .checked_add(pre_kc_reserve)
        .ok_or_else(|| "kc_pa overflow".to_string())?;
    let base_32m = min_kc_pa & !(ALIGN_32M - 1);
    let kc_pa = if base_32m + virt_mod >= min_kc_pa {
        base_32m + virt_mod
    } else {
        base_32m
            .checked_add(ALIGN_32M + virt_mod)
            .ok_or_else(|| "kc_pa 32 MiB alignment overflow".to_string())?
    };
    let phys_base = kc_pa
        .checked_sub(pre_kc_reserve)
        .ok_or_else(|| "phys_base underflow".to_string())?;
    let virt_base = kc_virt_base
        .checked_sub(pre_kc_reserve)
        .ok_or_else(|| "virt_base underflow".to_string())?;
    // XNU arm_vm_init maps TrustCache first (lowering segLOWEST to tc_va) and then
    // asserts auxkc_base < segLOWEST, so AuxKC must sit below TrustCache at phys_base.
    let (auxkc_pa, tc_pa) = if auxkc_aligned > 0 {
        let tc = phys_base
            .checked_add(auxkc_aligned)
            .ok_or_else(|| "tc_pa overflow".to_string())?;
        (phys_base, tc)
    } else {
        (0, phys_base)
    };

    // When KVM guest RAM was allocated with headroom, pin dram_size == requested_mem_bytes
    // and place the 8 MiB fallback framebuffer immediately above dram_base + dram_size so
    // macOS reports the exact requested RAM size (e.g. "10 GB") while staying inside KVM RAM.
    let avail_after_base = ram_end
        .checked_sub(phys_base)
        .and_then(|v| v.checked_sub(FB_RESERVE_SIZE))
        .ok_or_else(|| "guest RAM too small for framebuffer reservation".to_string())?;
    let dram_size = if requested_mem_bytes >= MIN_MANAGED_RAM_BYTES + PANIC_REGION_SIZE
        && requested_mem_bytes <= avail_after_base
    {
        requested_mem_bytes
    } else {
        avail_after_base
    };
    let fb_pa = phys_base
        .checked_add(dram_size)
        .ok_or_else(|| "fb_pa overflow".to_string())?;
    let panic_pa = fb_pa
        .checked_sub(PANIC_REGION_SIZE)
        .ok_or_else(|| "guest RAM too small for panic region reservation".to_string())?;
    let managed_mem = panic_pa
        .checked_sub(phys_base)
        .filter(|&m| m >= MIN_MANAGED_RAM_BYTES)
        .ok_or_else(|| {
            format!(
                "guest RAM ({} MiB) too small for vma2 (need >= 512 MiB)",
                ram_end.saturating_sub(ram_base) >> 20
            )
        })?;

    let kc_aligned = align_up(kc_span, ALIGN_16K)?;
    let dt_pa = align_up(
        kc_pa
            .checked_add(kc_aligned)
            .ok_or_else(|| "dt_pa overflow".to_string())?,
        ALIGN_16K,
    )?;
    let ba_pa = align_up(
        dt_pa
            .checked_add(ADT_SLOT_SIZE)
            .ok_or_else(|| "ba_pa overflow".to_string())?,
        ALIGN_16K,
    )?;
    let rd_pa = align_up(
        ba_pa
            .checked_add(BOOT_ARGS_SLOT_SIZE)
            .ok_or_else(|| "rd_pa overflow".to_string())?,
        ALIGN_16K,
    )?;
    let raw_top = if rd_len > 0 {
        rd_pa
            .checked_add(rd_len)
            .ok_or_else(|| "ramdisk end overflow".to_string())?
    } else {
        rd_pa
    };
    let top_of_kernel_data = align_up(raw_top, ALIGN_4M)?;
    if top_of_kernel_data >= panic_pa {
        return Err(format!(
            "vma2 boot payloads ({top_of_kernel_data:#x}) exceed managed RAM ({panic_pa:#x})"
        ));
    }

    Ok(Vma2MemoryLayout {
        phys_base,
        virt_base,
        tc_pa,
        auxkc_pa,
        kc_pa,
        dt_pa,
        ba_pa,
        rd_pa,
        top_of_kernel_data,
        panic_pa,
        fb_pa,
        managed_mem,
        dram_size,
    })
}

#[inline]
fn should_patch_timebase(cfg: &Vma2BootConfig<'_>) -> bool {
    cfg.apply_kvm_patches && cfg.full_os_patches && cfg.cntfrq_hz != APPLE_TIMEBASE_HZ
}

fn build_patched_kernelcache(cfg: &Vma2BootConfig<'_>) -> Result<(Vec<u8>, CachedKcMeta), String> {
    let kc_file = std::fs::read(cfg.kernel_path)
        .map_err(|e| format!("read vma2 kernelcache '{}': {e}", cfg.kernel_path.display()))?;
    let mut kc_raw =
        unwrap_im4p_or_raw(&kc_file).map_err(|e| format!("unwrap vma2 kernelcache: {e}"))?;
    let kc_info = parse_macho_kernelcache(&kc_raw)?;

    let need_timebase_patch = cfg.apply_kvm_patches
        && cfg.full_os_patches
        && cfg.cntfrq_hz != APPLE_TIMEBASE_HZ;
    let patch_plan = Vma2PatchPlan {
        apply_kvm_patches: cfg.apply_kvm_patches,
        full_os_patches: cfg.full_os_patches,
        isa_compat: cfg.isa_compat,
        need_timebase_patch,
    };
    let profile = Vma2ResolvedProfile::resolve(&kc_raw, &patch_plan)?;
    profile.validate_before_mutation(&kc_raw, kc_info.virt_base, &patch_plan)?;
    if patch_plan.any_patch() {
        eprintln!(
            "kido-vmm: vma2 resolved kernelcache uuid={} (fairplay={:#x}, tb_cave={:#x}, shim_cave={:#x})",
            profile.uuid_string(),
            profile.caves.fairplay_start_va,
            profile.caves.timebase_cave_va,
            profile.caves.isa_compat_shim_va
        );
    }

    let isa_compat_summary = if cfg.isa_compat {
        Some(isa_compat::apply_isa_compat_vma2_support(
            &mut kc_raw,
            kc_info.virt_base,
            &profile,
            cfg.gic_version,
            cfg.el1_shim_path,
        )?)
    } else {
        None
    };

    if cfg.apply_kvm_patches {
        let _ = apply_kvm_compat_patches_ex(
            &mut kc_raw,
            kc_info.virt_base,
            &profile,
            cfg.full_os_patches,
        )?;
    }

    let effective_cntfrq_hz = if should_patch_timebase(cfg) {
        let tb = apply_timebase_to_24mhz_patch(
            &mut kc_raw,
            kc_info.virt_base,
            &profile,
            cfg.cntfrq_hz,
        )?;
        eprintln!(
            "kido-vmm: vma2 24 MHz virtual timebase active ({} Hz -> 24 MHz [{}/{}]: {} cntvct, {} tval, {} B cave)",
            tb.host_hz, tb.num, tb.den, tb.cntvct_sites, tb.tval_sites, tb.cave_bytes
        );
        if tb.unpatched_cntpct_sites > 0
            || tb.unpatched_cntvctss_sites > 0
            || tb.unpatched_cval_sites > 0
        {
            eprintln!(
                "kido-vmm: WARNING: __TEXT_EXEC contains unpatched timer sysreg sites (cntpct={}, cntvctss={}, cval={})",
                tb.unpatched_cntpct_sites, tb.unpatched_cntvctss_sites, tb.unpatched_cval_sites
            );
        }
        APPLE_TIMEBASE_HZ
    } else {
        cfg.cntfrq_hz
    };

    let meta = CachedKcMeta {
        kc_info,
        kc_payload_len: kc_raw.len() as u64,
        effective_cntfrq_hz,
        payload_crc32c: kido_vmm::crypto::crc32c(&kc_raw),
        isa_compat_summary,
    };
    Ok((kc_raw, meta))
}

pub fn load_vma2_boot(mem: &GuestMemory, cfg: &Vma2BootConfig<'_>) -> Result<LoadedVma2, String> {
    let cache_dir = if cfg.use_kc_cache {
        kc_cache_dir()
    } else {
        None
    };
    load_vma2_boot_inner(mem, cfg, cache_dir)
}

fn load_vma2_boot_inner(
    mem: &GuestMemory,
    cfg: &Vma2BootConfig<'_>,
    cache_dir: Option<std::path::PathBuf>,
) -> Result<LoadedVma2, String> {
    let dt_file = std::fs::read(cfg.devicetree_path).map_err(|e| {
        format!(
            "read vma2 devicetree '{}': {e}",
            cfg.devicetree_path.display()
        )
    })?;
    let dt_raw =
        unwrap_im4p_or_raw(&dt_file).map_err(|e| format!("unwrap vma2 devicetree: {e}"))?;
    let mut dt = AdtNode::parse(&dt_raw).map_err(|e| format!("parse vma2 ADT: {e}"))?;
    dt.resolve_placeholders();

    let tc_blob = merge_trustcaches(cfg.trustcache_paths)?;
    let mut auxkc_blob = match cfg.auxkc_path {
        Some(p) => {
            let raw = std::fs::read(p)
                .map_err(|e| format!("read vma2 AuxKC '{}': {e}", p.display()))?;
            let unwrapped = unwrap_im4p_or_raw(&raw)
                .map_err(|e| format!("unwrap vma2 AuxKC '{}': {e}", p.display()))?;
            if unwrapped.len() < 32 {
                return Err(format!("vma2 AuxKC '{}' is too small ({} bytes)", p.display(), unwrapped.len()));
            }
            let magic = u32::from_le_bytes(unwrapped[0..4].try_into().unwrap());
            let filetype = u32::from_le_bytes(unwrapped[12..16].try_into().unwrap());
            if magic != 0xfeed_facf || filetype != 12 {
                return Err(format!(
                    "vma2 AuxKC '{}' is not a 64-bit MH_FILESET Mach-O (magic={magic:#x}, filetype={filetype})",
                    p.display()
                ));
            }
            Some(unwrapped)
        }
        None => None,
    };
    if cfg.isa_compat {
        if let Some(ref mut auxkc) = auxkc_blob {
            let rewritten = isa_compat::translate_auxkc(auxkc)?;
            eprintln!(
                "kido-vmm: vma2 ISA-compat translated AuxKC ({rewritten} instructions rewritten)"
            );
        }
    }
    let auxkc_len = auxkc_blob.as_ref().map_or(0, |b| b.len() as u64);
    let rd_blob = match cfg.ramdisk_path {
        Some(p) => {
            let raw = std::fs::read(p)
                .map_err(|e| format!("read vma2 ramdisk '{}': {e}", p.display()))?;
            Some(
                unwrap_im4p_or_raw(&raw)
                    .map_err(|e| format!("unwrap vma2 ramdisk '{}': {e}", p.display()))?,
            )
        }
        None => None,
    };
    let rd_len = rd_blob.as_ref().map_or(0, |b| b.len() as u64);

    let cache_key = cache_dir.as_ref().and_then(|_| {
        compute_kc_cache_key(&KcCacheKeyInput {
            kernel_path: cfg.kernel_path,
            el1_shim_path: cfg.el1_shim_path,
            auxkc_path: cfg.auxkc_path,
            host_cntfrq_hz: cfg.cntfrq_hz,
            gic_version: cfg.gic_version,
            apply_kvm_patches: cfg.apply_kvm_patches,
            full_os_patches: cfg.full_os_patches,
            isa_compat: cfg.isa_compat,
            guest_profile: cfg.guest_profile,
        })
    });

    let mut cached_loaded: Option<(Vma2MemoryLayout, CachedKcMeta)> = None;
    if let (Some(ref dir), Some(ref key)) = (&cache_dir, &cache_key) {
        if let Some(hit) = try_open_cached_kc(dir, key) {
            if let Ok(cand_layout) = plan_memory_layout(Vma2LayoutRequest {
                ram_base: mem.base(),
                ram_end: mem.end(),
                requested_mem_bytes: cfg.requested_mem_bytes,
                kc_virt_base: hit.meta.kc_info.virt_base,
                kc_span: hit.meta.kc_payload_len.max(hit.meta.kc_info.virt_span),
                tc_len: tc_blob.len() as u64,
                auxkc_len,
                rd_len,
            }) {
                let len = hit.meta.kc_payload_len as usize;
                let pread_ok = mem
                    .pread_into_guest(&hit.file, KC_CACHE_HEADER_LEN as u64, cand_layout.kc_pa, len)
                    .is_ok();
                let crc_ok = pread_ok
                    && mem
                        .crc32c_range(cand_layout.kc_pa, len)
                        .is_ok_and(|c| c == hit.meta.payload_crc32c);
                if crc_ok {
                    eprintln!(
                        "kido-vmm: vma2 kernelcache cache hit (key={}.. len={} MiB)",
                        &key[..12],
                        len >> 20
                    );
                    cached_loaded = Some((cand_layout, hit.meta));
                } else {
                    let _ = mem.zero_range(cand_layout.kc_pa, len);
                    eprintln!(
                        "kido-vmm: vma2 kernelcache cache checksum mismatch for {}, regenerating",
                        hit.path.display()
                    );
                    let _ = std::fs::remove_file(&hit.path);
                }
            }
        }
    }

    let (layout, meta) = if let Some((l, m)) = cached_loaded {
        (l, m)
    } else {
        let (kc_raw, m) = build_patched_kernelcache(cfg)?;
        if let (Some(ref dir), Some(ref key)) = (&cache_dir, &cache_key) {
            store_cached_kc(dir, key, &m, &kc_raw);
        }
        let l = plan_memory_layout(Vma2LayoutRequest {
            ram_base: mem.base(),
            ram_end: mem.end(),
            requested_mem_bytes: cfg.requested_mem_bytes,
            kc_virt_base: m.kc_info.virt_base,
            kc_span: (kc_raw.len() as u64).max(m.kc_info.virt_span),
            tc_len: tc_blob.len() as u64,
            auxkc_len,
            rd_len,
        })?;
        mem.write_slice(l.kc_pa, &kc_raw)
            .map_err(|e| format!("write vma2 kernelcache to guest RAM: {e}"))?;
        (l, m)
    };

    let kc_info = meta.kc_info;
    let effective_cntfrq_hz = meta.effective_cntfrq_hz;
    let isa_compat_summary = meta.isa_compat_summary;
    let timebase_patched = should_patch_timebase(cfg);

    let random_seed = read_urandom_256()?;
    let identity = Vma2Identity::deterministic(cfg.guest_mac);
    let host_info = probe_host_info(cfg.host_overrides);
    patch_adt_for_kvm(
        &mut dt,
        &AdtKvmPatchParams {
            phys_base: layout.phys_base,
            managed_mem: layout.managed_mem,
            dram_size: layout.dram_size,
            panic_pa: layout.panic_pa,
            panic_size: PANIC_REGION_SIZE,
            fb_pa: layout.fb_pa,
            fb_size: FB_RESERVE_SIZE,
            tc_pa: layout.tc_pa,
            tc_len: tc_blob.len() as u64,
            auxkc_pa: layout.auxkc_pa,
            auxkc_len,
            rd_pa: layout.rd_pa,
            rd_len,
            cpu_mpidrs: cfg.cpu_mpidrs,
            gic_version: cfg.gic_version,
            gicr_base: cfg.gicr_base,
            gicr_size: cfg.gicr_size,
            ecam: cfg.ecam,
            cntfrq_hz: effective_cntfrq_hz,
            random_seed: &random_seed,
            sip_config: cfg.sip_config,
            guest_profile: cfg.guest_profile,
            boot_uuid: cfg.boot_uuid,
            preboot_uuid: cfg.preboot_uuid,
            os_version: cfg.os_version,
            enable_display_subsystem: cfg.auxkc_path.is_some(),
            identity: &identity,
            host_info: &host_info,
            nvram_bank: cfg.nvram_bank,
            nvram_mmio: cfg.nvram_mmio,
            vmgenid_mmio: cfg.vmgenid_mmio,
        },
    )?;

    let dt_blob = dt.serialize()?;
    if dt_blob.len() as u64 > ADT_SLOT_SIZE {
        return Err(format!(
            "serialized vma2 ADT ({} bytes) exceeds {} byte slot",
            dt_blob.len(),
            ADT_SLOT_SIZE
        ));
    }
    let dt_len = u32::try_from(dt_blob.len())
        .map_err(|_| "serialized vma2 ADT length overflows u32".to_string())?;
    let dt_virt = layout
        .virt_base
        .checked_add(layout.dt_pa - layout.phys_base)
        .ok_or_else(|| "dt_virt overflow".to_string())?;

    let boot_args = Vma2BootArgs {
        virt_base: layout.virt_base,
        phys_base: layout.phys_base,
        mem_size: layout.managed_mem,
        top_of_kernel_data: layout.top_of_kernel_data,
        fb_base: layout.fb_pa,
        fb_display: FB_DISPLAY_GRAPHICS,
        fb_stride: FB_STRIDE,
        fb_width: FB_WIDTH,
        fb_height: FB_HEIGHT,
        fb_depth: FB_DEPTH,
        dt_virt,
        dt_len,
        cmdline: cfg.guest_profile.apply_boot_args(cfg.boot_args),
        boot_flags: 0,
        mem_size_actual: layout.dram_size,
    };
    let ba_blob = boot_args.encode()?;

    if !tc_blob.is_empty() {
        mem.write_slice(layout.tc_pa, &tc_blob)
            .map_err(|e| format!("write vma2 TrustCache to guest RAM: {e}"))?;
    }
    if let Some(ref auxkc) = auxkc_blob {
        mem.write_slice(layout.auxkc_pa, auxkc)
            .map_err(|e| format!("write vma2 AuxKC to guest RAM: {e}"))?;
    }
    mem.write_slice(layout.dt_pa, &dt_blob)
        .map_err(|e| format!("write vma2 ADT to guest RAM: {e}"))?;
    mem.write_slice(layout.ba_pa, &ba_blob)
        .map_err(|e| format!("write vma2 boot_args to guest RAM: {e}"))?;
    if let Some(ref rd) = rd_blob {
        mem.write_slice(layout.rd_pa, rd)
            .map_err(|e| format!("write vma2 ramdisk to guest RAM: {e}"))?;
    }

    let entry_pa = layout
        .kc_pa
        .checked_add(kc_info.entry_va - kc_info.virt_base)
        .ok_or_else(|| "entry_pa overflow".to_string())?;
    Ok(LoadedVma2 {
        entry_pa,
        boot_args_pa: layout.ba_pa,
        phys_base: layout.phys_base,
        virt_base: layout.virt_base,
        kc_pa: layout.kc_pa,
        auxkc_pa: if auxkc_len > 0 { Some(layout.auxkc_pa) } else { None },
        auxkc_len,
        dt_pa: layout.dt_pa,
        top_of_kernel_data: layout.top_of_kernel_data,
        dram_size: layout.dram_size,
        host_info,
        isa_compat_summary,
        timebase_patched,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_args_layout_matches_xnu_arm64_abi() {
        let ba = Vma2BootArgs {
            virt_base: 0xffff_fe00_06f0_4000,
            phys_base: 0x42f0_4000,
            mem_size: 0xbb00_0000,
            top_of_kernel_data: 0x4840_0000,
            fb_base: 0xfe70_4000,
            fb_display: FB_DISPLAY_GRAPHICS,
            fb_stride: FB_STRIDE,
            fb_width: FB_WIDTH,
            fb_height: FB_HEIGHT,
            fb_depth: FB_DEPTH,
            dt_virt: 0xffff_fe00_0c20_0000,
            dt_len: 61212,
            cmdline: "-v serial=3 debug=0x14e".to_string(),
            boot_flags: 0,
            mem_size_actual: 0xbb10_0000,
        };
        let enc = ba.encode().unwrap();
        assert_eq!(enc.len(), BOOT_ARGS_PAGE_SIZE);
        assert_eq!(u16::from_le_bytes(enc[0x00..0x02].try_into().unwrap()), 2);
        assert_eq!(u16::from_le_bytes(enc[0x02..0x04].try_into().unwrap()), 2);
        assert_eq!(
            u64::from_le_bytes(enc[0x08..0x10].try_into().unwrap()),
            0xffff_fe00_06f0_4000
        );
        assert_eq!(
            u64::from_le_bytes(enc[0x60..0x68].try_into().unwrap()),
            0xffff_fe00_0c20_0000
        );
        assert_eq!(
            u32::from_le_bytes(enc[0x68..0x6c].try_into().unwrap()),
            61212
        );
        assert!(enc[0x6c..].starts_with(b"-v serial=3 debug=0x14e\0"));
        assert_eq!(
            u64::from_le_bytes(enc[0x478..0x480].try_into().unwrap()),
            0xbb10_0000
        );
    }

    #[test]
    fn memory_layout_enforces_32m_slide_alignment_and_exact_dram_size() {
        let ram_base = 0x4000_0000u64;
        let requested = 2048 * 1024 * 1024u64;
        let ram_end = ram_base + requested + VMA2_RAM_HEADROOM_BYTES as u64;
        let kc_virt = 0xffff_fe00_0700_4000u64;
        let layout = plan_memory_layout(Vma2LayoutRequest {
            ram_base,
            ram_end,
            requested_mem_bytes: requested,
            kc_virt_base: kc_virt,
            kc_span: 0x04de_0000,
            tc_len: 0x8_0000,
            auxkc_len: 0,
            rd_len: 0,
        })
        .unwrap();
        assert_eq!((layout.kc_pa.wrapping_sub(kc_virt)) & (ALIGN_32M - 1), 0);
        assert_eq!(layout.kc_pa - layout.phys_base, kc_virt - layout.virt_base);
        assert_eq!(layout.auxkc_pa, 0);
        assert!(layout.top_of_kernel_data < layout.panic_pa);
        assert_eq!(layout.dram_size, requested);
        assert_eq!(layout.managed_mem, requested - PANIC_REGION_SIZE);
        assert_eq!(layout.fb_pa, layout.phys_base + layout.dram_size);
        assert!(layout.fb_pa + FB_RESERVE_SIZE <= ram_end);

        // With an in-memory AuxKC, place it 16 KiB-aligned at phys_base below TrustCache and kc_pa.
        let aux_layout = plan_memory_layout(Vma2LayoutRequest {
            ram_base,
            ram_end,
            requested_mem_bytes: requested,
            kc_virt_base: kc_virt,
            kc_span: 0x04de_0000,
            tc_len: 0x8_0000,
            auxkc_len: 0x2_4000,
            rd_len: 0,
        })
        .unwrap();
        assert_eq!((aux_layout.kc_pa.wrapping_sub(kc_virt)) & (ALIGN_32M - 1), 0);
        assert_eq!(aux_layout.kc_pa - aux_layout.phys_base, kc_virt - aux_layout.virt_base);
        assert_eq!(aux_layout.auxkc_pa, aux_layout.phys_base);
        assert_eq!(aux_layout.auxkc_pa & (ALIGN_16K - 1), 0);
        assert_eq!(aux_layout.tc_pa, aux_layout.auxkc_pa + 0x2_4000);
        assert!(aux_layout.tc_pa + 0x8_0000 <= aux_layout.kc_pa);

        // Insufficient RAM fails closed.
        assert!(plan_memory_layout(Vma2LayoutRequest {
            ram_base,
            ram_end: ram_base + 128 * 1024 * 1024,
            requested_mem_bytes: 128 * 1024 * 1024,
            kc_virt_base: kc_virt,
            kc_span: 0x04de_0000,
            tc_len: 0,
            auxkc_len: 0,
            rd_len: 0,
        })
        .is_err());
    }

    #[test]
    fn isa_compat_full_os_and_timebase_apply_in_order_without_conflict() {
        let vbase = 0xffff_fe00_0700_4000u64;
        let mut kc = profile::tests::make_synthetic_fileset_kc(vbase, 0);
        let full_plan = Vma2PatchPlan {
            apply_kvm_patches: true,
            full_os_patches: true,
            isa_compat: true,
            need_timebase_patch: true,
        };
        let resolved = Vma2ResolvedProfile::resolve(&kc, &full_plan).unwrap();
        resolved
            .validate_before_mutation(&kc, vbase, &full_plan)
            .unwrap();

        let dir = std::env::temp_dir().join(format!(
            "kido-vmm-vma2-all-steps-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let kshim_path = dir.join("synthetic.kshim");

        // Build a valid v2 13-slot KIDOEL1 shim bound to the synthetic kernel UUID & cave VA.
        let support = vec![0xd503_201fu32; 64]; // 64 NOPs (pure ARMv8.0-A)
        let dispatch = vec![0xd503_201fu32; 10]; // 40 bytes
        let mut kshim_raw = Vec::new();
        kshim_raw.extend_from_slice(b"KIDOEL1\0");
        kshim_raw.extend_from_slice(&2u32.to_le_bytes());
        kshim_raw.extend_from_slice(&13u32.to_le_bytes());
        kshim_raw.extend_from_slice(&resolved.caves.isa_compat_shim_va.to_le_bytes());
        kshim_raw.extend_from_slice(&((support.len() * 4) as u32).to_le_bytes());
        kshim_raw.extend_from_slice(&((dispatch.len() * 4) as u32).to_le_bytes());
        kshim_raw.extend_from_slice(&resolved.uuid.unwrap());
        for w in &support {
            kshim_raw.extend_from_slice(&w.to_le_bytes());
        }
        for w in &dispatch {
            kshim_raw.extend_from_slice(&w.to_le_bytes());
        }
        std::fs::write(&kshim_path, &kshim_raw).unwrap();

        // Wrong kernel UUID in .kshim must fail closed before mutation.
        let bad_kshim_path = dir.join("wrong-uuid.kshim");
        let mut bad_kshim = kshim_raw.clone();
        bad_kshim[32] ^= 0xff;
        std::fs::write(&bad_kshim_path, &bad_kshim).unwrap();
        let mut kc_uuid_check = kc.clone();
        let uuid_err = isa_compat::apply_isa_compat_vma2_support(
            &mut kc_uuid_check,
            vbase,
            &resolved,
            GicVersion::V2,
            Some(&bad_kshim_path),
        )
        .unwrap_err();
        assert!(uuid_err.contains("LC_UUID"), "unexpected err: {uuid_err}");

        // 1. Apply non-PAuth ISA-compat + GICv2 + secondary reset PoC clean + canonical FairPlay stub.
        let compat_sum = isa_compat::apply_isa_compat_vma2_support(
            &mut kc,
            vbase,
            &resolved,
            GicVersion::V2,
            Some(&kshim_path),
        )
        .expect("isa_compat pass must succeed");
        assert!(compat_sum.gicv2_hooks_applied);
        assert_eq!(compat_sum.verified_sites, 25);

        // 2. Apply KVM compat + full-OS service patches (must accept overlapping sites already
        //    stubbed canonically by isa_compat without error).
        let kvm_cnt = apply_kvm_compat_patches_ex(&mut kc, vbase, &resolved, true)
            .expect("kvm compat + full_os pass must succeed after isa_compat");
        assert!(kvm_cnt > 0);

        // 3. Apply 54 MHz -> 24 MHz virtual timebase patch (requires canonical FairPlay +0 stub).
        let tb_sum = apply_timebase_to_24mhz_patch(&mut kc, vbase, &resolved, 54_000_000)
            .expect("timebase pass must succeed after isa_compat + full_os");
        assert_eq!((tb_sum.num, tb_sum.den), (4, 9));
        assert!(tb_sum.cntvct_sites >= 1 && tb_sum.tval_sites >= 1);

        // Verify LowResetVectorBase branches directly to slot 12 (isa_compat_shim_va + 48).
        let reset_va = resolved.isa_compat.unwrap().low_reset_vector_va;
        let reset_fo = (reset_va - vbase) as usize;
        let reset_insn = u32::from_le_bytes(kc[reset_fo..reset_fo + 4].try_into().unwrap());
        let expected_branch = isa_compat::encode_a64_branch(
            reset_va,
            resolved.caves.isa_compat_shim_va + 48,
            false,
        )
        .unwrap();
        assert_eq!(reset_insn, expected_branch);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kc_cache_hit_preserves_timebase_patched_and_recovers_from_crc_mismatch() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "kido-vmm-vma2-kc-cache-tb-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let vbase = 0xffff_fe00_0700_4000u64;
        let kc = profile::tests::make_synthetic_fileset_kc(vbase, 0);
        let kc_path = dir.join("synthetic.kc");
        std::fs::write(&kc_path, &kc).unwrap();

        let dt = AdtNode {
            props: vec![adt::AdtProperty {
                name: "name".to_string(),
                value: b"device-tree\0".to_vec(),
                placeholder: false,
            }],
            children: vec![AdtNode {
                props: vec![adt::AdtProperty {
                    name: "name".to_string(),
                    value: b"arm-io\0".to_vec(),
                    placeholder: false,
                }],
                children: vec![],
            }],
        };
        let dt_path = dir.join("synthetic.adt");
        std::fs::write(&dt_path, dt.serialize().unwrap()).unwrap();

        let ram_base = 0x4000_0000u64;
        let requested_mem_bytes = 256 * 1024 * 1024u64;
        let total_ram = (requested_mem_bytes as usize) + VMA2_RAM_HEADROOM_BYTES;
        let ecam = EcamLayout {
            base: 0x40_1000_0000,
            size: 0x1000_0000,
            max_bus: 255,
            mmio64_base: 0x80_0000_0000,
            mmio64_size: 0x40_0000_0000,
        };
        let overrides = Vma2HostOverrides::default();
        let cfg = Vma2BootConfig {
            kernel_path: &kc_path,
            devicetree_path: &dt_path,
            trustcache_paths: &[],
            auxkc_path: None,
            ramdisk_path: None,
            el1_shim_path: None,
            boot_args: "-v",
            requested_mem_bytes,
            cpu_mpidrs: &[0],
            gic_version: GicVersion::V3,
            gicr_base: 0x080a_0000,
            gicr_size: 0x00f6_0000,
            ecam,
            cntfrq_hz: 54_000_000,
            apply_kvm_patches: true,
            full_os_patches: true,
            isa_compat: false,
            sip_config: Some(0x67),
            guest_profile: Vma2GuestProfile::Stock,
            boot_uuid: None,
            preboot_uuid: None,
            os_version: None,
            guest_mac: [0x02, 0xdc, 0x72, 0x00, 0x00, 0x01],
            host_overrides: &overrides,
            nvram_bank: None,
            nvram_mmio: None,
            vmgenid_mmio: None,
            use_kc_cache: true,
        };

        // 1. Cache miss: builds patched kernelcache, writes cache entry, sets timebase_patched.
        let mem1 = GuestMemory::allocate(ram_base, total_ram).unwrap();
        let loaded_miss = load_vma2_boot_inner(&mem1, &cfg, Some(cache_dir.clone())).unwrap();
        assert!(loaded_miss.timebase_patched);
        let cache_files: Vec<_> = std::fs::read_dir(&cache_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "kc"))
            .collect();
        assert_eq!(cache_files.len(), 1);

        // 2. Cache hit: skips patching, loads payload via pread, and still sets timebase_patched.
        let mem2 = GuestMemory::allocate(ram_base, total_ram).unwrap();
        let loaded_hit = load_vma2_boot_inner(&mem2, &cfg, Some(cache_dir.clone())).unwrap();
        assert!(loaded_hit.timebase_patched);
        assert_eq!(loaded_hit.entry_pa, loaded_miss.entry_pa);
        assert_eq!(loaded_hit.kc_pa, loaded_miss.kc_pa);

        // 3. Corrupt payload byte in cache -> CRC-32C mismatch zeros RAM and regenerates cleanly.
        let mut raw = std::fs::read(&cache_files[0]).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        std::fs::write(&cache_files[0], &raw).unwrap();
        let mem3 = GuestMemory::allocate(ram_base, total_ram).unwrap();
        let loaded_regen = load_vma2_boot_inner(&mem3, &cfg, Some(cache_dir.clone())).unwrap();
        assert!(loaded_regen.timebase_patched);
        assert_eq!(loaded_regen.entry_pa, loaded_miss.entry_pa);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
