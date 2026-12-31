use std::path::Path;

use vm_fdt::FdtWriter;

use crate::memory::{GuestMemory, RAM_BASE};

pub const FDT_GPA: u64 = RAM_BASE;
pub const FDT_MAX_SIZE: usize = 2 * 1024 * 1024;
pub const KERNEL_GPA: u64 = RAM_BASE + 0x0020_0000;
pub const KERNEL_ALIGN: u64 = 0x0020_0000;
pub const MAX_TEXT_OFFSET: u64 = 64 * 1024 * 1024;
pub const INITRD_ALIGN: u64 = 0x1000;

pub const GICD_BASE: u64 = 0x0800_0000;
pub const GICD_SIZE: u64 = 0x0001_0000;
pub const GICC_BASE: u64 = 0x0801_0000;
pub const GICC_SIZE: u64 = 0x0001_0000;
pub const GIC_ITS_BASE: u64 = 0x0808_0000;
pub const GIC_ITS_SIZE: u64 = 0x0002_0000;
pub const GICR_BASE: u64 = 0x080a_0000;
pub const GICR_SIZE: u64 = 0x00f6_0000;
pub const GICR_FRAME_SIZE: u64 = 0x0002_0000;
pub const GICR_MAX_LOW_CPUS: usize = (GICR_SIZE / GICR_FRAME_SIZE) as usize;
// Enlarged Linux KVM GICv3 redistributor window (64 MiB = 512 vCPUs) below PCIe MMIO32.
pub const GICR_HIGH_BASE: u64 = 0x0a00_0000;
pub const GICR_HIGH_SIZE: u64 = 0x0400_0000;
pub const GICR_MAX_HIGH_CPUS: usize = (GICR_HIGH_SIZE / GICR_FRAME_SIZE) as usize;
// macOS HVF requires a 32 MiB GICR region; place at 0x0a00_0000..0x0c00_0000
// so it never overlaps PL011 (0x0900_0000) or PL031 (0x0901_0000).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const HVF_GICR_BASE: u64 = 0x0a00_0000;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const HVF_GICR_SIZE: u64 = 0x0200_0000;

/// Returns the deterministic Linux KVM GICv3 redistributor `(base, size)` window
/// for `num_cpus`, preserving `GICR_BASE..GICR_BASE+GICR_SIZE` for `<= 123` vCPUs.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub fn kvm_gicr_layout(num_cpus: usize) -> (u64, u64) {
    if num_cpus <= GICR_MAX_LOW_CPUS {
        (GICR_BASE, GICR_SIZE)
    } else {
        (GICR_HIGH_BASE, GICR_HIGH_SIZE)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GicVersion {
    V2,
    V3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arm64MsiMode {
    None,
    Gicv2m,
    Gicv3Its,
}

pub const PL011_BASE: u64 = 0x0900_0000;
pub const PL011_SIZE: u64 = 0x1000;
pub const PL011_SPI: u32 = 1;

pub const PL031_BASE: u64 = 0x0901_0000;
pub const PL031_SIZE: u64 = 0x1000;
pub const PL031_SPI: u32 = 2;

pub const PCIE_MMIO32_BASE: u64 = 0x1000_0000;
pub const PCIE_MMIO32_SIZE: u64 = 0x2eff_0000;

pub const PCIE_MMIO64_BASE: u64 = 0x80_0000_0000;
pub const PCIE_MMIO64_SIZE: u64 = 0x40_0000_0000;
pub const PCIE_MMIO64_FULL: u64 = 0x80_0000_0000;
#[cfg(test)]
pub const PCIE_MMIO64_COMPAT_END: u64 = 0x100_0000_0000;

pub const PCIE_ECAM_HIGH_BASE: u64 = 0x40_1000_0000;
pub const PCIE_ECAM_HIGH_SIZE: u64 = 0x1000_0000;
pub const PCIE_ECAM_LOW_BASE: u64 = 0x3f00_0000;
pub const PCIE_ECAM_LOW_SIZE: u64 = 0x0100_0000;

pub const GIC_PHANDLE: u32 = 0x8001;
pub const V2M_PHANDLE: u32 = 0x8002;
pub const ITS_PHANDLE: u32 = 0x8003;
const CLK_PHANDLE: u32 = 0x8000;

const ARM64_IMAGE_MAGIC: u32 = 0x644d_5241;
const ARM64_FLAG_BE: u64 = 1;
const MAX_BOOTARGS_LEN: usize = 1023;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arm64ImageHeader {
    pub text_offset: u64,
    pub image_size: u64,
    pub flags: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedImages {
    pub kernel_gpa: u64,
    pub kernel_reserved_span: u64,
    pub initrd_gpa: u64,
    pub initrd_end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcamLayout {
    pub base: u64,
    pub size: u64,
    pub max_bus: u32,
    pub mmio64_base: u64,
    pub mmio64_size: u64,
}

pub fn decode_pa_bits(id_aa64mmfr0_el1: u64) -> u32 {
    const PA_BITS: [u32; 7] = [32, 36, 40, 42, 44, 48, 52];
    let idx = (id_aa64mmfr0_el1 & 0xf) as usize;
    PA_BITS.get(idx).copied().unwrap_or(52)
}

// Apple IOPCIFamily caps single PCI BARs at MAX_BAR_SIZE (64 GiB) and older
// Darwin kernels fall back to a 512 GiB prefetchable window at
// 0x80_0000_0000..0x100_0000_0000 when FDT ranges are not forwarded.
// Keep default BAR4 sizes <= 64 GiB and inside [0x80_0000_0000, 0x100_0000_0000)
// so both existing and updated Darwin kernels assign BAR4 cleanly.
#[cfg(test)]
pub const GPU_BAR_MAX_DARWIN: u64 = 64u64 << 30;
pub const GPU_BAR_40B: u64 = 2u64 << 30;
pub const GPU_BAR_42B: u64 = 16u64 << 30;
pub const GPU_BAR_44B: u64 = 32u64 << 30;
pub const GPU_BAR_48B: u64 = 64u64 << 30;

pub fn default_gpu_bar_size_for_pa_bits(pa_bits: u32) -> u64 {
    if pa_bits < 40 {
        0
    } else if pa_bits < 42 {
        // Cap 40-bit IPA (e.g. BCM2712) to 2 GiB so Darwin IOPCIFamily
        // assigns BAR4 cleanly inside the 40-bit 64-bit PCIe MMIO window.
        GPU_BAR_40B
    } else if pa_bits < 44 {
        GPU_BAR_42B
    } else if pa_bits < 48 {
        GPU_BAR_44B
    } else {
        GPU_BAR_48B
    }
}

pub fn ecam_layout_for_pa_bits(pa_bits: u32) -> EcamLayout {
    if pa_bits < 40 {
        EcamLayout {
            base: PCIE_ECAM_LOW_BASE,
            size: PCIE_ECAM_LOW_SIZE,
            max_bus: 15,
            mmio64_base: 0,
            mmio64_size: 0,
        }
    } else if pa_bits < 42 {
        EcamLayout {
            base: PCIE_ECAM_HIGH_BASE,
            size: PCIE_ECAM_HIGH_SIZE,
            max_bus: 255,
            mmio64_base: PCIE_MMIO64_BASE,
            mmio64_size: PCIE_MMIO64_SIZE,
        }
    } else {
        // 42/44/48-bit IPA: place the 64-bit prefetchable window at
        // 0x80_0000_0000..0x100_0000_0000 (512 GiB) so both legacy Darwin
        // kernels (PDArmPCI fallback window) and FDT-ranges-aware kernels
        // map VirtioMetal BAR4 with zero bar4=0x0 overflow.
        EcamLayout {
            base: PCIE_ECAM_HIGH_BASE,
            size: PCIE_ECAM_HIGH_SIZE,
            max_bus: 255,
            mmio64_base: PCIE_MMIO64_BASE,
            mmio64_size: PCIE_MMIO64_FULL,
        }
    }
}

/// Computes the ARM64 PCIe ECAM + 64-bit MMIO layout for `(pa_bits, ram_end)`.
/// Preserves the exact legacy layout (`ECAM = 0x40_1000_0000`, `MMIO64 = 0x80_0000_0000`)
/// whenever `ram_end <= PCIE_ECAM_HIGH_BASE`, and cleanly relocates high ECAM +
/// 512 GiB MMIO64 above `ram_end` on 42/44/48-bit IPA hosts when RAM exceeds 255.25 GiB.
pub fn ecam_layout_for_ram(pa_bits: u32, ram_end: u64) -> Result<EcamLayout, String> {
    if pa_bits < 32 {
        return Err(format!("unsupported ARM64 IPA width {pa_bits}-bit"));
    }
    let eff_bits = pa_bits.min(48);
    let ipa_limit = 1u64.checked_shl(eff_bits).unwrap_or(u64::MAX);
    if ram_end > ipa_limit {
        return Err(format!(
            "guest RAM end {ram_end:#x} exceeds {eff_bits}-bit IPA limit {ipa_limit:#x}"
        ));
    }
    if pa_bits < 40 {
        return Ok(ecam_layout_for_pa_bits(pa_bits));
    }
    if ram_end <= PCIE_ECAM_HIGH_BASE {
        return Ok(ecam_layout_for_pa_bits(pa_bits));
    }
    if pa_bits < 42 {
        return Err(format!(
            "guest RAM end {ram_end:#x} exceeds {pa_bits}-bit IPA RAM ceiling {PCIE_ECAM_HIGH_BASE:#x}"
        ));
    }
    let ecam_base = align_up(ram_end, PCIE_ECAM_HIGH_SIZE)?;
    let ecam_end = ecam_base
        .checked_add(PCIE_ECAM_HIGH_SIZE)
        .ok_or_else(|| "ECAM address overflow".to_string())?;
    let mmio64_base = align_up(ecam_end, PCIE_MMIO64_FULL)?;
    let mmio64_end = mmio64_base
        .checked_add(PCIE_MMIO64_FULL)
        .ok_or_else(|| "MMIO64 address overflow".to_string())?;
    if mmio64_end > ipa_limit {
        return Err(format!(
            "guest RAM end {ram_end:#x} leaves insufficient {eff_bits}-bit IPA headroom for ECAM+MMIO64 (need {mmio64_end:#x} <= {ipa_limit:#x})"
        ));
    }
    Ok(EcamLayout {
        base: ecam_base,
        size: PCIE_ECAM_HIGH_SIZE,
        max_bus: 255,
        mmio64_base,
        mmio64_size: PCIE_MMIO64_FULL,
    })
}

pub fn mpidr_to_dt_affinity(mpidr: u64) -> u64 {
    mpidr & 0x00ff_00ff_ffff
}

pub fn parse_arm64_image_header(bytes: &[u8]) -> Result<Arm64ImageHeader, String> {
    if bytes.len() < 64 {
        return Err(format!(
            "ARM64 Image too small: {} bytes (need >= 64)",
            bytes.len()
        ));
    }
    let magic = u32::from_le_bytes(bytes[0x38..0x3c].try_into().unwrap());
    if magic != ARM64_IMAGE_MAGIC {
        return Err(format!(
            "invalid ARM64 Image magic: {magic:#010x} (expected {ARM64_IMAGE_MAGIC:#010x})"
        ));
    }
    let text_offset = u64::from_le_bytes(bytes[0x08..0x10].try_into().unwrap());
    let image_size = u64::from_le_bytes(bytes[0x10..0x18].try_into().unwrap());
    let flags = u64::from_le_bytes(bytes[0x18..0x20].try_into().unwrap());
    Ok(Arm64ImageHeader {
        text_offset,
        image_size,
        flags,
    })
}

#[inline]
fn align_up(val: u64, align: u64) -> Result<u64, String> {
    val.checked_add(align - 1)
        .map(|v| v & !(align - 1))
        .ok_or_else(|| format!("alignment overflow for {val:#x}"))
}

pub fn load_kernel_and_initrd_bytes(
    mem: &GuestMemory,
    kernel_bytes: &[u8],
    initrd_bytes: &[u8],
) -> Result<LoadedImages, String> {
    let hdr = parse_arm64_image_header(kernel_bytes)?;
    if (hdr.flags & ARM64_FLAG_BE) != 0 {
        return Err(format!(
            "unsupported big-endian ARM64 Image (flags={:#x})",
            hdr.flags
        ));
    }
    if hdr.text_offset > MAX_TEXT_OFFSET || (hdr.text_offset & 0xfff) != 0 {
        return Err(format!(
            "unsupported ARM64 Image text_offset {:#x} (must be 4 KiB aligned and <= {MAX_TEXT_OFFSET:#x})",
            hdr.text_offset
        ));
    }
    let kernel_gpa = KERNEL_GPA
        .checked_add(hdr.text_offset)
        .ok_or_else(|| "kernel GPA overflow".to_string())?;
    let file_len = kernel_bytes.len() as u64;
    let effective_len = file_len.max(hdr.image_size);
    let total_span = hdr
        .text_offset
        .checked_add(effective_len)
        .ok_or_else(|| "kernel image span overflow".to_string())?;
    let reserved_span = align_up(total_span.max(KERNEL_ALIGN), KERNEL_ALIGN)?;

    let kernel_end = KERNEL_GPA
        .checked_add(reserved_span)
        .ok_or_else(|| "kernel GPA overflow".to_string())?;
    if kernel_end > mem.end() {
        return Err(format!(
            "kernel image ({effective_len} bytes, text_offset {:#x}, span {reserved_span:#x}) exceeds guest RAM",
            hdr.text_offset
        ));
    }

    mem.write_slice(kernel_gpa, kernel_bytes)
        .map_err(|e| format!("failed to copy kernel into guest RAM: {e}"))?;

    if effective_len > file_len {
        let bss_len = usize::try_from(effective_len - file_len)
            .map_err(|_| "kernel .bss size overflow".to_string())?;
        mem.zero_range(kernel_gpa + file_len, bss_len)
            .map_err(|e| format!("failed to zero kernel .bss: {e}"))?;
    }

    let initrd_gpa = align_up(KERNEL_GPA + reserved_span, INITRD_ALIGN)?;
    let initrd_end = initrd_gpa
        .checked_add(initrd_bytes.len() as u64)
        .ok_or_else(|| "initrd GPA overflow".to_string())?;
    if initrd_end > mem.end() {
        return Err(format!(
            "initrd ({} bytes at {initrd_gpa:#x}) exceeds guest RAM end {:#x}",
            initrd_bytes.len(),
            mem.end()
        ));
    }
    if !initrd_bytes.is_empty() {
        mem.write_slice(initrd_gpa, initrd_bytes)
            .map_err(|e| format!("failed to copy initrd into guest RAM: {e}"))?;
    }

    Ok(LoadedImages {
        kernel_gpa,
        kernel_reserved_span: reserved_span,
        initrd_gpa,
        initrd_end,
    })
}

pub fn load_kernel_and_initrd(
    mem: &GuestMemory,
    kernel_path: &Path,
    initrd_path: Option<&Path>,
) -> Result<LoadedImages, String> {
    let kernel_bytes = std::fs::read(kernel_path)
        .map_err(|e| format!("read kernel '{}': {e}", kernel_path.display()))?;
    let initrd_bytes = match initrd_path {
        Some(p) => std::fs::read(p)
            .map_err(|e| format!("read initrd '{}': {e}", p.display()))?,
        None => Vec::new(),
    };
    load_kernel_and_initrd_bytes(mem, &kernel_bytes, &initrd_bytes)
}

pub struct FdtConfig<'a> {
    pub ram_base: u64,
    pub ram_size: u64,
    pub cpu_mpidrs: &'a [u64],
    pub gic_version: GicVersion,
    pub gicr_base: u64,
    pub gicr_size: u64,
    pub ecam: EcamLayout,
    pub boot_args: &'a str,
    pub initrd_start: u64,
    pub initrd_end: u64,
    pub rng_seed: [u8; 32],
    pub vmgenid: Option<crate::vmgenid::VmGenIdFdtInfo>,
}

pub use kido_vmm::crypto::{read_urandom_seed, zeroize_bytes};

#[allow(dead_code)]
pub fn build_fdt(cfg: &FdtConfig<'_>) -> Result<Vec<u8>, String> {
    build_fdt_with_msi(cfg, Arm64MsiMode::None)
}

pub fn build_fdt_with_msi(
    cfg: &FdtConfig<'_>,
    msi_mode: Arm64MsiMode,
) -> Result<Vec<u8>, String> {
    if cfg.cpu_mpidrs.is_empty() {
        return Err("cannot build FDT with zero CPUs".to_string());
    }
    if msi_mode == Arm64MsiMode::Gicv3Its && cfg.gic_version != GicVersion::V3 {
        return Err("GICv3 ITS requires GicVersion::V3".to_string());
    }
    if cfg.boot_args.len() > MAX_BOOTARGS_LEN {
        return Err(format!(
            "bootargs too long: {} bytes (max {MAX_BOOTARGS_LEN})",
            cfg.boot_args.len()
        ));
    }

    let mut fdt = FdtWriter::new().map_err(|e| format!("FdtWriter::new: {e}"))?;
    let root = fdt.begin_node("").map_err(|e| format!("begin root: {e}"))?;
    fdt.property_u32("#address-cells", 2)
        .map_err(|e| format!("root #address-cells: {e}"))?;
    fdt.property_u32("#size-cells", 2)
        .map_err(|e| format!("root #size-cells: {e}"))?;
    fdt.property_u32("interrupt-parent", GIC_PHANDLE)
        .map_err(|e| format!("root interrupt-parent: {e}"))?;
    fdt.property_string("compatible", "linux,dummy-virt")
        .map_err(|e| format!("root compatible: {e}"))?;

    // /chosen
    let chosen = fdt
        .begin_node("chosen")
        .map_err(|e| format!("begin chosen: {e}"))?;
    fdt.property_string("stdout-path", "/pl011@9000000")
        .map_err(|e| format!("chosen stdout-path: {e}"))?;
    fdt.property_string("bootargs", cfg.boot_args)
        .map_err(|e| format!("chosen bootargs: {e}"))?;
    if cfg.initrd_end > cfg.initrd_start {
        fdt.property_u64("linux,initrd-start", cfg.initrd_start)
            .map_err(|e| format!("chosen initrd-start: {e}"))?;
        fdt.property_u64("linux,initrd-end", cfg.initrd_end)
            .map_err(|e| format!("chosen initrd-end: {e}"))?;
    }
    fdt.property("rng-seed", &cfg.rng_seed)
        .map_err(|e| format!("chosen rng-seed: {e}"))?;
    fdt.end_node(chosen)
        .map_err(|e| format!("end chosen: {e}"))?;

    // /aliases
    let aliases = fdt
        .begin_node("aliases")
        .map_err(|e| format!("begin aliases: {e}"))?;
    fdt.property_string("serial0", "/pl011@9000000")
        .map_err(|e| format!("aliases serial0: {e}"))?;
    fdt.end_node(aliases)
        .map_err(|e| format!("end aliases: {e}"))?;

    // Validate optional VMGenID reserved region before building FDT and round the
    // advertised /memory end down to a 2 MiB boundary so Darwin's xnu-loader never
    // maps a partial final 2 MiB block as Device memory while allocating top-down.
    let usable_ram_size = if let Some(vg) = cfg.vmgenid {
        if vg.size != crate::vmgenid::VMGENID_DEFAULT_REGION_SIZE
            || (vg.gpa & (vg.size - 1)) != 0
        {
            return Err(format!(
                "invalid FDT VMGenID region {:#x}+{:#x}",
                vg.gpa, vg.size
            ));
        }
        if !crate::vmgenid::is_valid_vmgenid_spi(vg.spi) {
            return Err(format!("invalid FDT VMGenID SPI {}", vg.spi));
        }
        let ram_end = cfg
            .ram_base
            .checked_add(cfg.ram_size)
            .ok_or_else(|| "FDT RAM end overflow".to_string())?;
        let vg_end = vg
            .gpa
            .checked_add(vg.size)
            .ok_or_else(|| "FDT VMGenID end overflow".to_string())?;
        if vg.gpa < cfg.ram_base || vg_end != ram_end {
            return Err(format!(
                "FDT VMGenID region {:#x}..{vg_end:#x} must sit at top of RAM {:#x}..{ram_end:#x}",
                vg.gpa, cfg.ram_base
            ));
        }
        let advertised_ram_end = crate::vmgenid::advertised_memory_end_for_vmgenid(vg.gpa);
        if advertised_ram_end <= cfg.ram_base {
            return Err(format!(
                "FDT VMGenID 2 MiB carve {advertised_ram_end:#x} leaves no usable RAM above {:#x}",
                cfg.ram_base
            ));
        }
        let fdt_end = FDT_GPA + FDT_MAX_SIZE as u64;
        if advertised_ram_end < fdt_end {
            return Err(format!(
                "FDT VMGenID 2 MiB carve {advertised_ram_end:#x} overlaps FDT window {FDT_GPA:#x}..{fdt_end:#x}"
            ));
        }
        if cfg.initrd_end > cfg.initrd_start && advertised_ram_end < cfg.initrd_end {
            return Err(format!(
                "FDT VMGenID 2 MiB carve {advertised_ram_end:#x} overlaps initrd ending at {:#x}",
                cfg.initrd_end
            ));
        }
        advertised_ram_end - cfg.ram_base
    } else {
        cfg.ram_size
    };

    // /memory@40000000
    let mem_name = format!("memory@{:x}", cfg.ram_base);
    let memory = fdt
        .begin_node(&mem_name)
        .map_err(|e| format!("begin memory: {e}"))?;
    fdt.property_string("device_type", "memory")
        .map_err(|e| format!("memory device_type: {e}"))?;
    fdt.property_array_u64("reg", &[cfg.ram_base, usable_ram_size])
        .map_err(|e| format!("memory reg: {e}"))?;
    fdt.end_node(memory)
        .map_err(|e| format!("end memory: {e}"))?;

    // /cpus
    let need_64bit_mpidr = cfg
        .cpu_mpidrs
        .iter()
        .any(|&m| mpidr_to_dt_affinity(m) > u32::MAX as u64);
    let cpus = fdt
        .begin_node("cpus")
        .map_err(|e| format!("begin cpus: {e}"))?;
    fdt.property_u32("#address-cells", if need_64bit_mpidr { 2 } else { 1 })
        .map_err(|e| format!("cpus #address-cells: {e}"))?;
    fdt.property_u32("#size-cells", 0)
        .map_err(|e| format!("cpus #size-cells: {e}"))?;
    for &raw_mpidr in cfg.cpu_mpidrs.iter() {
        let aff = mpidr_to_dt_affinity(raw_mpidr);
        let cpu_name = format!("cpu@{aff:x}");
        let cpu = fdt
            .begin_node(&cpu_name)
            .map_err(|e| format!("begin {cpu_name}: {e}"))?;
        fdt.property_string("device_type", "cpu")
            .map_err(|e| format!("cpu device_type: {e}"))?;
        fdt.property_string("compatible", "arm,arm-v8")
            .map_err(|e| format!("cpu compatible: {e}"))?;
        fdt.property_string("enable-method", "psci")
            .map_err(|e| format!("cpu enable-method: {e}"))?;
        if need_64bit_mpidr {
            fdt.property_u64("reg", aff)
                .map_err(|e| format!("cpu reg: {e}"))?;
        } else {
            fdt.property_u32("reg", aff as u32)
                .map_err(|e| format!("cpu reg: {e}"))?;
        }
        fdt.end_node(cpu)
            .map_err(|e| format!("end {cpu_name}: {e}"))?;
    }
    fdt.end_node(cpus).map_err(|e| format!("end cpus: {e}"))?;

    // /psci
    let psci = fdt
        .begin_node("psci")
        .map_err(|e| format!("begin psci: {e}"))?;
    fdt.property_string_list(
        "compatible",
        vec!["arm,psci-1.0".to_string(), "arm,psci-0.2".to_string()],
    )
    .map_err(|e| format!("psci compatible: {e}"))?;
    fdt.property_string("method", "hvc")
        .map_err(|e| format!("psci method: {e}"))?;
    fdt.end_node(psci).map_err(|e| format!("end psci: {e}"))?;

    // /timer
    let ppi_flags = match cfg.gic_version {
        GicVersion::V3 => 0x104,
        GicVersion::V2 => {
            let mask = (1u32 << cfg.cpu_mpidrs.len().min(8)) - 1;
            (mask << 8) | 0x4
        }
    };
    let timer = fdt
        .begin_node("timer")
        .map_err(|e| format!("begin timer: {e}"))?;
    fdt.property_string("compatible", "arm,armv8-timer")
        .map_err(|e| format!("timer compatible: {e}"))?;
    fdt.property_null("always-on")
        .map_err(|e| format!("timer always-on: {e}"))?;
    fdt.property_array_u32(
        "interrupts",
        &[
            1, 13, ppi_flags, // Secure physical timer (PPI 13 -> INTID 29)
            1, 14, ppi_flags, // Non-secure physical timer (PPI 14 -> INTID 30)
            1, 11, ppi_flags, // Virtual timer (PPI 11 -> INTID 27)
            1, 10, ppi_flags, // Hypervisor timer (PPI 10 -> INTID 26)
        ],
    )
    .map_err(|e| format!("timer interrupts: {e}"))?;
    fdt.end_node(timer).map_err(|e| format!("end timer: {e}"))?;

    // /apb-pclk
    let clk = fdt
        .begin_node("apb-pclk")
        .map_err(|e| format!("begin apb-pclk: {e}"))?;
    fdt.property_string("compatible", "fixed-clock")
        .map_err(|e| format!("clk compatible: {e}"))?;
    fdt.property_u32("#clock-cells", 0)
        .map_err(|e| format!("clk #clock-cells: {e}"))?;
    fdt.property_u32("clock-frequency", 24_000_000)
        .map_err(|e| format!("clk clock-frequency: {e}"))?;
    fdt.property_string("clock-output-names", "clk24mhz")
        .map_err(|e| format!("clk clock-output-names: {e}"))?;
    fdt.property_phandle(CLK_PHANDLE)
        .map_err(|e| format!("clk phandle: {e}"))?;
    fdt.end_node(clk).map_err(|e| format!("end apb-pclk: {e}"))?;

    // /intc@8000000
    let intc = fdt
        .begin_node("intc@8000000")
        .map_err(|e| format!("begin intc: {e}"))?;
    match cfg.gic_version {
        GicVersion::V3 => {
            fdt.property_string("compatible", "arm,gic-v3")
                .map_err(|e| format!("intc compatible: {e}"))?;
        }
        GicVersion::V2 => {
            fdt.property_string("compatible", "arm,cortex-a15-gic")
                .map_err(|e| format!("intc compatible: {e}"))?;
        }
    }
    fdt.property_null("interrupt-controller")
        .map_err(|e| format!("intc interrupt-controller: {e}"))?;
    fdt.property_u32("#interrupt-cells", 3)
        .map_err(|e| format!("intc #interrupt-cells: {e}"))?;
    fdt.property_u32("#address-cells", 2)
        .map_err(|e| format!("intc #address-cells: {e}"))?;
    fdt.property_u32("#size-cells", 2)
        .map_err(|e| format!("intc #size-cells: {e}"))?;
    fdt.property_null("ranges")
        .map_err(|e| format!("intc ranges: {e}"))?;
    fdt.property_phandle(GIC_PHANDLE)
        .map_err(|e| format!("intc phandle: {e}"))?;
    match cfg.gic_version {
        GicVersion::V3 => {
            let rbase = if cfg.gicr_size > 0 {
                cfg.gicr_base
            } else {
                GICR_BASE
            };
            let rsize = if cfg.gicr_size > 0 {
                cfg.gicr_size
            } else {
                GICR_SIZE
            };
            fdt.property_array_u64("reg", &[GICD_BASE, GICD_SIZE, rbase, rsize])
                .map_err(|e| format!("intc reg: {e}"))?;
        }
        GicVersion::V2 => {
            fdt.property_array_u64("reg", &[GICD_BASE, GICD_SIZE, GICC_BASE, GICC_SIZE])
                .map_err(|e| format!("intc reg: {e}"))?;
        }
    }
    match msi_mode {
        Arm64MsiMode::None => {}
        Arm64MsiMode::Gicv2m => {
            let v2m_name = format!("v2m@{:x}", crate::pci_msi::GICV2M_BASE);
            let v2m = fdt
                .begin_node(&v2m_name)
                .map_err(|e| format!("begin {v2m_name}: {e}"))?;
            fdt.property_string("compatible", "arm,gic-v2m-frame")
                .map_err(|e| format!("v2m compatible: {e}"))?;
            fdt.property_null("msi-controller")
                .map_err(|e| format!("v2m msi-controller: {e}"))?;
            fdt.property_array_u64(
                "reg",
                &[crate::pci_msi::GICV2M_BASE, crate::pci_msi::GICV2M_SIZE],
            )
            .map_err(|e| format!("v2m reg: {e}"))?;
            fdt.property_phandle(V2M_PHANDLE)
                .map_err(|e| format!("v2m phandle: {e}"))?;
            fdt.end_node(v2m)
                .map_err(|e| format!("end {v2m_name}: {e}"))?;
        }
        Arm64MsiMode::Gicv3Its => {
            let its_name = format!("its@{GIC_ITS_BASE:x}");
            let its = fdt
                .begin_node(&its_name)
                .map_err(|e| format!("begin {its_name}: {e}"))?;
            fdt.property_string("compatible", "arm,gic-v3-its")
                .map_err(|e| format!("its compatible: {e}"))?;
            fdt.property_null("msi-controller")
                .map_err(|e| format!("its msi-controller: {e}"))?;
            fdt.property_u32("#msi-cells", 1)
                .map_err(|e| format!("its #msi-cells: {e}"))?;
            fdt.property_array_u64("reg", &[GIC_ITS_BASE, GIC_ITS_SIZE])
                .map_err(|e| format!("its reg: {e}"))?;
            fdt.property_phandle(ITS_PHANDLE)
                .map_err(|e| format!("its phandle: {e}"))?;
            fdt.end_node(its)
                .map_err(|e| format!("end {its_name}: {e}"))?;
        }
    }
    fdt.end_node(intc).map_err(|e| format!("end intc: {e}"))?;

    // /pl011@9000000
    let pl011 = fdt
        .begin_node("pl011@9000000")
        .map_err(|e| format!("begin pl011: {e}"))?;
    fdt.property_string_list(
        "compatible",
        vec!["arm,pl011".to_string(), "arm,primecell".to_string()],
    )
    .map_err(|e| format!("pl011 compatible: {e}"))?;
    fdt.property_array_u64("reg", &[PL011_BASE, PL011_SIZE])
        .map_err(|e| format!("pl011 reg: {e}"))?;
    fdt.property_array_u32("interrupts", &[0, PL011_SPI, 4])
        .map_err(|e| format!("pl011 interrupts: {e}"))?;
    fdt.property_array_u32("clocks", &[CLK_PHANDLE, CLK_PHANDLE])
        .map_err(|e| format!("pl011 clocks: {e}"))?;
    fdt.property_string_list(
        "clock-names",
        vec!["uartclk".to_string(), "apb_pclk".to_string()],
    )
    .map_err(|e| format!("pl011 clock-names: {e}"))?;
    fdt.end_node(pl011).map_err(|e| format!("end pl011: {e}"))?;

    // /pl031@9010000
    let pl031 = fdt
        .begin_node("pl031@9010000")
        .map_err(|e| format!("begin pl031: {e}"))?;
    fdt.property_string_list(
        "compatible",
        vec!["arm,pl031".to_string(), "arm,primecell".to_string()],
    )
    .map_err(|e| format!("pl031 compatible: {e}"))?;
    fdt.property_array_u64("reg", &[PL031_BASE, PL031_SIZE])
        .map_err(|e| format!("pl031 reg: {e}"))?;
    fdt.property_array_u32("interrupts", &[0, PL031_SPI, 4])
        .map_err(|e| format!("pl031 interrupts: {e}"))?;
    fdt.property_u32("clocks", CLK_PHANDLE)
        .map_err(|e| format!("pl031 clocks: {e}"))?;
    fdt.property_string("clock-names", "apb_pclk")
        .map_err(|e| format!("pl031 clock-names: {e}"))?;
    fdt.end_node(pl031).map_err(|e| format!("end pl031: {e}"))?;

    // /pcie@10000000
    let pcie = fdt
        .begin_node("pcie@10000000")
        .map_err(|e| format!("begin pcie: {e}"))?;
    fdt.property_string("compatible", "pci-host-ecam-generic")
        .map_err(|e| format!("pcie compatible: {e}"))?;
    fdt.property_string("device_type", "pci")
        .map_err(|e| format!("pcie device_type: {e}"))?;
    fdt.property_u32("#address-cells", 3)
        .map_err(|e| format!("pcie #address-cells: {e}"))?;
    fdt.property_u32("#size-cells", 2)
        .map_err(|e| format!("pcie #size-cells: {e}"))?;
    fdt.property_u32("#interrupt-cells", 1)
        .map_err(|e| format!("pcie #interrupt-cells: {e}"))?;
    fdt.property_u32("linux,pci-domain", 0)
        .map_err(|e| format!("pcie domain: {e}"))?;
    fdt.property_array_u32("bus-range", &[0, cfg.ecam.max_bus])
        .map_err(|e| format!("pcie bus-range: {e}"))?;
    fdt.property_array_u64("reg", &[cfg.ecam.base, cfg.ecam.size])
        .map_err(|e| format!("pcie reg: {e}"))?;
    // 32-bit non-prefetchable MMIO window: 0x1000_0000..0x3efe_ffff
    // When PA >= 40 bits (high ECAM), also advertise the 64-bit prefetchable window
    // at 0x80_0000_0000..0xbf_ffff_ffff for large VirtIO shared memory BARs.
    let mut ranges = vec![
        0x0200_0000,
        (PCIE_MMIO32_BASE >> 32) as u32,
        PCIE_MMIO32_BASE as u32,
        (PCIE_MMIO32_BASE >> 32) as u32,
        PCIE_MMIO32_BASE as u32,
        (PCIE_MMIO32_SIZE >> 32) as u32,
        PCIE_MMIO32_SIZE as u32,
    ];
    if cfg.ecam.mmio64_size > 0 {
        ranges.extend_from_slice(&[
            0x4300_0000,
            (cfg.ecam.mmio64_base >> 32) as u32,
            cfg.ecam.mmio64_base as u32,
            (cfg.ecam.mmio64_base >> 32) as u32,
            cfg.ecam.mmio64_base as u32,
            (cfg.ecam.mmio64_size >> 32) as u32,
            cfg.ecam.mmio64_size as u32,
        ]);
    }
    fdt.property_array_u32("ranges", &ranges)
        .map_err(|e| format!("pcie ranges: {e}"))?;
    fdt.property_array_u32("interrupt-map-mask", &[0x1800, 0, 0, 0x7])
        .map_err(|e| format!("pcie interrupt-map-mask: {e}"))?;
    let mut irq_map = Vec::with_capacity(16 * 10);
    for dev in 0u32..4 {
        for pin in 1u32..=4 {
            let spi = 3 + ((dev + pin - 1) % 4);
            irq_map.extend_from_slice(&[
                dev << 11,
                0,
                0,
                pin,
                GIC_PHANDLE,
                0,
                0,
                0,
                spi,
                4,
            ]);
        }
    }
    fdt.property_array_u32("interrupt-map", &irq_map)
        .map_err(|e| format!("pcie interrupt-map: {e}"))?;
    match msi_mode {
        Arm64MsiMode::None => {}
        Arm64MsiMode::Gicv2m => {
            fdt.property_u32("msi-parent", V2M_PHANDLE)
                .map_err(|e| format!("pcie msi-parent: {e}"))?;
        }
        Arm64MsiMode::Gicv3Its => {
            // Identity-map 16-bit PCI requester IDs (bus << 8 | dev << 3 | fn) to ITS DeviceIDs.
            fdt.property_array_u32("msi-map", &[0x0, ITS_PHANDLE, 0x0, 0x1_0000])
                .map_err(|e| format!("pcie msi-map: {e}"))?;
        }
    }
    fdt.end_node(pcie).map_err(|e| format!("end pcie: {e}"))?;

    // Optional /vmgenid@<gpa> standard Linux microsoft,vmgenid DT node (drivers/virt/vmgenid.c).
    if let Some(vg) = cfg.vmgenid {
        let vg_name = format!("vmgenid@{:x}", vg.gpa);
        let vg_node = fdt
            .begin_node(&vg_name)
            .map_err(|e| format!("begin {vg_name}: {e}"))?;
        fdt.property_string("compatible", "microsoft,vmgenid")
            .map_err(|e| format!("vmgenid compatible: {e}"))?;
        fdt.property_array_u64("reg", &[vg.gpa, vg.size])
            .map_err(|e| format!("vmgenid reg: {e}"))?;
        // GIC_SPI (0), vg.spi, IRQ_TYPE_EDGE_RISING (1)
        fdt.property_array_u32("interrupts", &[0, vg.spi, 1])
            .map_err(|e| format!("vmgenid interrupts: {e}"))?;
        fdt.end_node(vg_node)
            .map_err(|e| format!("end {vg_name}: {e}"))?;
    }

    fdt.end_node(root).map_err(|e| format!("end root: {e}"))?;
    let dtb = fdt.finish().map_err(|e| format!("FdtWriter::finish: {e}"))?;
    if dtb.len() > FDT_MAX_SIZE {
        return Err(format!(
            "FDT blob size {} exceeds {FDT_MAX_SIZE} byte limit",
            dtb.len()
        ));
    }
    Ok(dtb)
}

pub fn write_fdt_to_ram(mem: &GuestMemory, dtb: &[u8]) -> Result<(), String> {
    if dtb.len() > FDT_MAX_SIZE {
        return Err(format!("FDT blob too large: {} bytes", dtb.len()));
    }
    mem.write_slice(FDT_GPA, dtb)
        .map_err(|e| format!("failed to write FDT to guest RAM: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn be32(buf: &[u8], off: usize) -> u32 {
        u32::from_be_bytes(buf[off..off + 4].try_into().unwrap())
    }

    fn collect_fdt_paths_and_props(dtb: &[u8]) -> Vec<(String, String, Vec<u8>)> {
        assert_eq!(be32(dtb, 0), 0xd00d_feed);
        let off_struct = be32(dtb, 8) as usize;
        let off_strings = be32(dtb, 12) as usize;
        let mut pos = off_struct;
        let mut stack: Vec<String> = Vec::new();
        let mut out = Vec::new();
        loop {
            let tok = be32(dtb, pos);
            pos += 4;
            match tok {
                1 => {
                    let end = dtb[pos..].iter().position(|&b| b == 0).unwrap();
                    let name = std::str::from_utf8(&dtb[pos..pos + end]).unwrap().to_string();
                    pos += (end + 4) & !3;
                    stack.push(name);
                }
                2 => {
                    stack.pop();
                }
                3 => {
                    let len = be32(dtb, pos) as usize;
                    let nameoff = be32(dtb, pos + 4) as usize;
                    pos += 8;
                    let val = dtb[pos..pos + len].to_vec();
                    pos += (len + 3) & !3;
                    let s_start = off_strings + nameoff;
                    let s_end = dtb[s_start..].iter().position(|&b| b == 0).unwrap();
                    let pname = std::str::from_utf8(&dtb[s_start..s_start + s_end])
                        .unwrap()
                        .to_string();
                    let path = if stack.len() <= 1 {
                        "/".to_string()
                    } else {
                        format!("/{}", stack[1..].join("/"))
                    };
                    out.push((path, pname, val));
                }
                4 => {}
                9 => break,
                other => panic!("unexpected FDT token {other}"),
            }
        }
        out
    }

    #[test]
    fn arm64_image_loader_verifies_magic_and_zeroes_bss() {
        let mut kernel = vec![0xAAu8; 4096];
        kernel[0x08..0x10].copy_from_slice(&0u64.to_le_bytes());
        kernel[0x10..0x18].copy_from_slice(&8192u64.to_le_bytes());
        kernel[0x38..0x3c].copy_from_slice(&ARM64_IMAGE_MAGIC.to_le_bytes());
        let initrd = vec![0x55u8; 2048];

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0xCCu8; 8 * 1024 * 1024]);
        let loaded = load_kernel_and_initrd_bytes(&mem, &kernel, &initrd).unwrap();
        assert_eq!(loaded.kernel_gpa, KERNEL_GPA);
        assert_eq!(loaded.initrd_gpa, KERNEL_GPA + 0x0020_0000);
        assert_eq!(loaded.initrd_end, loaded.initrd_gpa + 2048);

        let mut bss_check = vec![0xFFu8; 4096];
        mem.read_slice(KERNEL_GPA + 4096, &mut bss_check).unwrap();
        assert!(bss_check.iter().all(|&b| b == 0));

        let mut initrd_check = vec![0u8; 2048];
        mem.read_slice(loaded.initrd_gpa, &mut initrd_check).unwrap();
        assert_eq!(initrd_check, initrd);
    }

    #[test]
    fn arm64_image_handles_nonzero_text_offset_and_rejects_bad_headers() {
        let bad = vec![0u8; 128];
        assert!(parse_arm64_image_header(&bad).is_err());

        // Standard Linux ARM64 non-zero text_offset (e.g. 0x80000) loads cleanly at KERNEL_GPA + text_offset.
        let mut nz = vec![0x5Au8; 4096];
        nz[0x08..0x10].copy_from_slice(&0x8_0000u64.to_le_bytes());
        nz[0x10..0x18].copy_from_slice(&8192u64.to_le_bytes());
        nz[0x38..0x3c].copy_from_slice(&ARM64_IMAGE_MAGIC.to_le_bytes());
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0xCCu8; 8 * 1024 * 1024]);
        let loaded = load_kernel_and_initrd_bytes(&mem, &nz, &[]).unwrap();
        assert_eq!(loaded.kernel_gpa, KERNEL_GPA + 0x8_0000);
        assert_eq!(loaded.initrd_gpa, loaded.initrd_end);
        let mut head = [0u8; 4];
        mem.read_slice(loaded.kernel_gpa, &mut head).unwrap();
        assert_eq!(head, [0x5Au8; 4]);
        let mut bss = [0xFFu8; 4096];
        mem.read_slice(loaded.kernel_gpa + 4096, &mut bss).unwrap();
        assert!(bss.iter().all(|&b| b == 0));

        // Empty initrd omits linux,initrd-start/end in FDT.
        let dtb = build_fdt(&FdtConfig {
            ram_base: RAM_BASE,
            ram_size: 8 * 1024 * 1024,
            cpu_mpidrs: &[0x8000_0000],
            gic_version: GicVersion::V2,
            gicr_base: GICR_BASE,
            gicr_size: GICR_SIZE,
            ecam: ecam_layout_for_pa_bits(40),
            boot_args: "console=ttyAMA0,115200",
            initrd_start: loaded.initrd_gpa,
            initrd_end: loaded.initrd_end,
            rng_seed: [0x11; 32],
            vmgenid: None,
        })
        .unwrap();
        let props = collect_fdt_paths_and_props(&dtb);
        assert!(!props.iter().any(|(p, n, _)| p == "/chosen" && n == "linux,initrd-start"));
        assert!(!props.iter().any(|(p, n, _)| p == "/chosen" && n == "linux,initrd-end"));

        // Unaligned or oversized text_offset is rejected.
        let mut unaligned = nz.clone();
        unaligned[0x08..0x10].copy_from_slice(&0x123u64.to_le_bytes());
        assert!(load_kernel_and_initrd_bytes(&mem, &unaligned, &[]).is_err());

        let mut huge = nz.clone();
        huge[0x08..0x10].copy_from_slice(&(MAX_TEXT_OFFSET + 0x1000).to_le_bytes());
        assert!(load_kernel_and_initrd_bytes(&mem, &huge, &[]).is_err());
    }

    #[test]
    fn fdt_matches_guest_hw_contract() {
        let mpidrs = [0x8000_0000u64, 0x8000_0001, 0x8000_0002, 0x8000_0003];
        let dtb = build_fdt(&FdtConfig {
            ram_base: RAM_BASE,
            ram_size: 1024 * 1024 * 1024,
            cpu_mpidrs: &mpidrs,
            gic_version: GicVersion::V3,
            gicr_base: GICR_BASE,
            gicr_size: GICR_SIZE,
            ecam: ecam_layout_for_pa_bits(40),
            boot_args: "serial=3 ext4-uuid=abc",
            initrd_start: 0x4040_0000,
            initrd_end: 0x43b0_0000,
            rng_seed: [0x42; 32],
            vmgenid: None,
        })
        .unwrap();

        let props = collect_fdt_paths_and_props(&dtb);
        let find = |path: &str, name: &str| -> Option<Vec<u8>> {
            props
                .iter()
                .find(|(p, n, _)| p == path && n == name)
                .map(|(_, _, v)| v.clone())
        };

        assert_eq!(find("/", "compatible").unwrap(), b"linux,dummy-virt\0");
        assert_eq!(find("/chosen", "stdout-path").unwrap(), b"/pl011@9000000\0");
        assert_eq!(find("/chosen", "bootargs").unwrap(), b"serial=3 ext4-uuid=abc\0");
        assert_eq!(find("/chosen", "rng-seed").unwrap(), vec![0x42; 32]);
        assert_eq!(
            u64::from_be_bytes(find("/chosen", "linux,initrd-start").unwrap().try_into().unwrap()),
            0x4040_0000
        );
        assert_eq!(
            u64::from_be_bytes(find("/chosen", "linux,initrd-end").unwrap().try_into().unwrap()),
            0x43b0_0000
        );
        // Verify MPIDR bit 31 RES1 was stripped for PSCI CPU_ON compatibility
        for i in 0..4u32 {
            let reg = find(&format!("/cpus/cpu@{i:x}"), "reg").unwrap();
            assert_eq!(u32::from_be_bytes(reg.try_into().unwrap()), i);
        }
        assert_eq!(find("/psci", "method").unwrap(), b"hvc\0");
        let timer_irqs = find("/timer", "interrupts").unwrap();
        assert_eq!(timer_irqs.len(), 48);
        assert_eq!(be32(&timer_irqs, 24), 1);
        assert_eq!(be32(&timer_irqs, 28), 11);

        let pcie_reg = find("/pcie@10000000", "reg").unwrap();
        assert_eq!(
            u64::from_be_bytes(pcie_reg[0..8].try_into().unwrap()),
            PCIE_ECAM_HIGH_BASE
        );
        assert_eq!(
            u64::from_be_bytes(pcie_reg[8..16].try_into().unwrap()),
            PCIE_ECAM_HIGH_SIZE
        );
        let pcie_ranges = find("/pcie@10000000", "ranges").unwrap();
        assert_eq!(pcie_ranges.len(), 56);
        assert_eq!(be32(&pcie_ranges, 28), 0x4300_0000);
        assert_eq!(
            u64::from_be_bytes(pcie_ranges[32..40].try_into().unwrap()),
            PCIE_MMIO64_BASE
        );

        // Low PA < 40 bits switches ECAM to 0x3f00_0000 and omits 64-bit MMIO range
        let dtb_low = build_fdt(&FdtConfig {
            ram_base: RAM_BASE,
            ram_size: 512 * 1024 * 1024,
            cpu_mpidrs: &[0x8000_0000],
            gic_version: GicVersion::V2,
            gicr_base: GICR_BASE,
            gicr_size: GICR_SIZE,
            ecam: ecam_layout_for_pa_bits(36),
            boot_args: "serial=3",
            initrd_start: 0x4040_0000,
            initrd_end: 0x4050_0000,
            rng_seed: [0x11; 32],
            vmgenid: None,
        })
        .unwrap();
        let props_low = collect_fdt_paths_and_props(&dtb_low);
        let gic2_compat = props_low
            .iter()
            .find(|(p, n, _)| p == "/intc@8000000" && n == "compatible")
            .unwrap()
            .2
            .clone();
        assert_eq!(gic2_compat, b"arm,cortex-a15-gic\0");
        let gic2_reg = props_low
            .iter()
            .find(|(p, n, _)| p == "/intc@8000000" && n == "reg")
            .unwrap()
            .2
            .clone();
        assert_eq!(
            u64::from_be_bytes(gic2_reg[16..24].try_into().unwrap()),
            GICC_BASE
        );
        assert_eq!(
            u64::from_be_bytes(gic2_reg[24..32].try_into().unwrap()),
            GICC_SIZE
        );
        let reg_low = props_low
            .iter()
            .find(|(p, n, _)| p == "/pcie@10000000" && n == "reg")
            .unwrap()
            .2
            .clone();
        assert_eq!(
            u64::from_be_bytes(reg_low[0..8].try_into().unwrap()),
            PCIE_ECAM_LOW_BASE
        );
        let ranges_low = props_low
            .iter()
            .find(|(p, n, _)| p == "/pcie@10000000" && n == "ranges")
            .unwrap()
            .2
            .clone();
        assert_eq!(ranges_low.len(), 28);
    }

    #[test]
    fn ipa_adaptive_bar4_and_mmio64_sizing() {
        assert_eq!(default_gpu_bar_size_for_pa_bits(36), 0);
        assert_eq!(default_gpu_bar_size_for_pa_bits(40), GPU_BAR_40B);
        assert_eq!(default_gpu_bar_size_for_pa_bits(40), 2u64 << 30);
        assert_eq!(default_gpu_bar_size_for_pa_bits(42), GPU_BAR_42B);
        assert_eq!(default_gpu_bar_size_for_pa_bits(42), 16u64 << 30);
        assert_eq!(default_gpu_bar_size_for_pa_bits(44), GPU_BAR_44B);
        assert_eq!(default_gpu_bar_size_for_pa_bits(44), 32u64 << 30);
        assert_eq!(default_gpu_bar_size_for_pa_bits(48), GPU_BAR_48B);
        assert_eq!(default_gpu_bar_size_for_pa_bits(48), 64u64 << 30);

        for pa_bits in [40u32, 42, 44, 48] {
            let e = ecam_layout_for_pa_bits(pa_bits);
            let bar = default_gpu_bar_size_for_pa_bits(pa_bits);
            let ipa_limit = 1u64 << pa_bits;

            assert!(bar.is_power_of_two(), "{pa_bits}-bit BAR4 must be power of two");
            assert!(
                bar <= GPU_BAR_MAX_DARWIN,
                "{pa_bits}-bit BAR4 {bar:#x} exceeds Darwin IOPCIFamily 64 GiB cap"
            );
            assert!(bar <= e.mmio64_size, "{pa_bits}-bit BAR4 exceeds mmio64 window");
            assert_eq!(e.mmio64_base, PCIE_MMIO64_BASE);
            assert_eq!(
                e.mmio64_base % bar,
                0,
                "{pa_bits}-bit mmio64_base must be aligned to BAR4 size"
            );
            let win_end = e.mmio64_base.checked_add(e.mmio64_size).unwrap();
            let bar_end = e.mmio64_base.checked_add(bar).unwrap();
            assert!(
                win_end <= PCIE_MMIO64_COMPAT_END,
                "{pa_bits}-bit mmio64 window end {win_end:#x} exceeds 0x100_0000_0000 compat ceiling"
            );
            assert!(
                bar_end <= PCIE_MMIO64_COMPAT_END,
                "{pa_bits}-bit BAR4 end {bar_end:#x} exceeds 0x100_0000_0000 compat ceiling"
            );
            assert!(
                win_end <= ipa_limit,
                "{pa_bits}-bit mmio64 window end {win_end:#x} exceeds IPA limit {ipa_limit:#x}"
            );

            let dtb = build_fdt(&FdtConfig {
                ram_base: RAM_BASE,
                ram_size: 512 * 1024 * 1024,
                cpu_mpidrs: &[0x8000_0000],
                gic_version: GicVersion::V3,
                gicr_base: GICR_BASE,
                gicr_size: GICR_SIZE,
                ecam: e,
                boot_args: "serial=3",
                initrd_start: 0x4040_0000,
                initrd_end: 0x4050_0000,
                rng_seed: [0x22; 32],
                vmgenid: None,
            })
            .unwrap();
            let props = collect_fdt_paths_and_props(&dtb);
            let ranges = props
                .iter()
                .find(|(p, n, _)| p == "/pcie@10000000" && n == "ranges")
                .unwrap()
                .2
                .clone();
            assert_eq!(ranges.len(), 56);
            assert_eq!(be32(&ranges, 28), 0x4300_0000);
            assert_eq!(
                u64::from_be_bytes(ranges[32..40].try_into().unwrap()),
                e.mmio64_base
            );
            assert_eq!(
                u64::from_be_bytes(ranges[40..48].try_into().unwrap()),
                e.mmio64_base
            );
            assert_eq!(
                u64::from_be_bytes(ranges[48..56].try_into().unwrap()),
                e.mmio64_size
            );
        }

        let e40 = ecam_layout_for_pa_bits(40);
        assert_eq!(e40.mmio64_base, 0x80_0000_0000);
        assert_eq!(e40.mmio64_size, 256u64 << 30);

        let e42 = ecam_layout_for_pa_bits(42);
        assert_eq!(e42.mmio64_base, 0x80_0000_0000);
        assert_eq!(e42.mmio64_size, 512u64 << 30);

        let e44 = ecam_layout_for_pa_bits(44);
        assert_eq!(e44.mmio64_base, 0x80_0000_0000);
        assert_eq!(e44.mmio64_size, 512u64 << 30);

        let e48 = ecam_layout_for_pa_bits(48);
        assert_eq!(e48.mmio64_base, 0x80_0000_0000);
        assert_eq!(e48.mmio64_size, 512u64 << 30);
    }

    #[test]
    fn rejects_big_endian_arm64_kernel() {
        let mem = GuestMemory::allocate(RAM_BASE, 64 * 1024 * 1024).unwrap();
        let mut kernel = vec![0u8; 4096];
        kernel[0x18..0x20].copy_from_slice(&ARM64_FLAG_BE.to_le_bytes());
        kernel[0x38..0x3c].copy_from_slice(&ARM64_IMAGE_MAGIC.to_le_bytes());
        let err = load_kernel_and_initrd_bytes(&mem, &kernel, &[]).unwrap_err();
        assert!(err.contains("big-endian"), "unexpected err: {err}");
    }

    #[test]
    fn fdt_hvf_gicr_layout_non_overlapping() {
        const _: () = assert!(HVF_GICR_BASE >= PL031_BASE + PL031_SIZE);
        const _: () = assert!(HVF_GICR_BASE + HVF_GICR_SIZE <= PCIE_MMIO32_BASE);
        let dtb = build_fdt(&FdtConfig {
            ram_base: RAM_BASE,
            ram_size: 512 * 1024 * 1024,
            cpu_mpidrs: &[0x8000_0000, 0x8000_0001],
            gic_version: GicVersion::V3,
            gicr_base: HVF_GICR_BASE,
            gicr_size: HVF_GICR_SIZE,
            ecam: ecam_layout_for_pa_bits(40),
            boot_args: "console=ttyAMA0,115200",
            initrd_start: 0,
            initrd_end: 0,
            rng_seed: [0x77; 32],
            vmgenid: None,
        })
        .unwrap();
        let props = collect_fdt_paths_and_props(&dtb);
        let gic_reg = props
            .iter()
            .find(|(p, n, _)| p == "/intc@8000000" && n == "reg")
            .unwrap()
            .2
            .clone();
        assert_eq!(gic_reg.len(), 32);
        assert_eq!(u64::from_be_bytes(gic_reg[0..8].try_into().unwrap()), GICD_BASE);
        assert_eq!(u64::from_be_bytes(gic_reg[8..16].try_into().unwrap()), GICD_SIZE);
        assert_eq!(u64::from_be_bytes(gic_reg[16..24].try_into().unwrap()), HVF_GICR_BASE);
        assert_eq!(u64::from_be_bytes(gic_reg[24..32].try_into().unwrap()), HVF_GICR_SIZE);
    }

    #[test]
    fn ecam_layout_for_ram_preserves_40bit_and_relocates_high_ipa() {
        // Legacy 40-bit compat: <= 255.25 GiB keeps exact historical ECAM + MMIO64 layout.
        let legacy = ecam_layout_for_ram(40, PCIE_ECAM_HIGH_BASE).unwrap();
        assert_eq!(legacy, ecam_layout_for_pa_bits(40));
        assert!(ecam_layout_for_ram(40, PCIE_ECAM_HIGH_BASE + 0x1000).is_err());

        // 42-bit host with 512 GiB RAM relocates ECAM (256 MiB aligned) + 512 GiB MMIO64 above ram_end.
        let ram512_end = RAM_BASE + (512u64 << 30);
        let l42 = ecam_layout_for_ram(42, ram512_end).unwrap();
        assert!(l42.base >= ram512_end);
        assert_eq!(l42.base % PCIE_ECAM_HIGH_SIZE, 0);
        assert!(l42.mmio64_base >= l42.base + l42.size);
        assert_eq!(l42.mmio64_base % PCIE_MMIO64_FULL, 0);
        assert_eq!(l42.mmio64_size, PCIE_MMIO64_FULL);
        assert!(l42.mmio64_base + l42.mmio64_size <= (1u64 << 42));

        // 44-bit with 4 TiB RAM and 48-bit with 64 TiB RAM both fit cleanly inside IPA.
        let l44 = ecam_layout_for_ram(44, RAM_BASE + (4u64 << 40)).unwrap();
        assert!(l44.base >= RAM_BASE + (4u64 << 40));
        assert!(l44.mmio64_base + l44.mmio64_size <= (1u64 << 44));

        let l48 = ecam_layout_for_ram(48, RAM_BASE + (64u64 << 40)).unwrap();
        assert!(l48.base >= RAM_BASE + (64u64 << 40));
        assert!(l48.mmio64_base + l48.mmio64_size <= (1u64 << 48));

        // Verify FDT encodes the relocated ECAM + MMIO64 ranges without overlap.
        let dtb = build_fdt(&FdtConfig {
            ram_base: RAM_BASE,
            ram_size: 512u64 << 30,
            cpu_mpidrs: &[0x8000_0000],
            gic_version: GicVersion::V3,
            gicr_base: GICR_BASE,
            gicr_size: GICR_SIZE,
            ecam: l42,
            boot_args: "console=ttyAMA0,115200",
            initrd_start: 0,
            initrd_end: 0,
            rng_seed: [0x55; 32],
            vmgenid: None,
        })
        .unwrap();
        let props = collect_fdt_paths_and_props(&dtb);
        let pcie_reg = props
            .iter()
            .find(|(p, n, _)| p == "/pcie@10000000" && n == "reg")
            .unwrap()
            .2
            .clone();
        assert_eq!(
            u64::from_be_bytes(pcie_reg[0..8].try_into().unwrap()),
            l42.base
        );
        assert_eq!(
            u64::from_be_bytes(pcie_reg[8..16].try_into().unwrap()),
            l42.size
        );
        let pcie_ranges = props
            .iter()
            .find(|(p, n, _)| p == "/pcie@10000000" && n == "ranges")
            .unwrap()
            .2
            .clone();
        // Second 28-byte ranges entry is 64-bit MMIO: phys(4..12), cpu(12..20), size(20..28).
        assert_eq!(
            u64::from_be_bytes(pcie_ranges[28 + 12..28 + 20].try_into().unwrap()),
            l42.mmio64_base
        );
        assert_eq!(
            u64::from_be_bytes(pcie_ranges[28 + 20..28 + 28].try_into().unwrap()),
            l42.mmio64_size
        );

        // KVM GICv3 redistributor window switches cleanly for >123 CPUs without overlapping MMIO32.
        assert_eq!(kvm_gicr_layout(1), (GICR_BASE, GICR_SIZE));
        assert_eq!(kvm_gicr_layout(GICR_MAX_LOW_CPUS), (GICR_BASE, GICR_SIZE));
        assert_eq!(
            kvm_gicr_layout(GICR_MAX_LOW_CPUS + 1),
            (GICR_HIGH_BASE, GICR_HIGH_SIZE)
        );
        assert_eq!(
            kvm_gicr_layout(GICR_MAX_HIGH_CPUS),
            (GICR_HIGH_BASE, GICR_HIGH_SIZE)
        );
        const _: () = assert!(GICR_HIGH_BASE + GICR_HIGH_SIZE <= PCIE_MMIO32_BASE);
    }

    #[test]
    fn fdt_emits_microsoft_vmgenid_and_carves_reserved_ram_top() {
        use crate::vmgenid::{
            plan_vmgenid_ram_region, VmGenIdFdtInfo, FDT_MEMORY_BLOCK_ALIGN,
            VMGENID_DEFAULT_REGION_SIZE, VMGENID_SPI,
        };

        let ram_size = 512 * 1024 * 1024u64;
        let region = plan_vmgenid_ram_region(RAM_BASE, ram_size, RAM_BASE + 0x0100_0000, 16384)
            .unwrap();
        let dtb = build_fdt(&FdtConfig {
            ram_base: RAM_BASE,
            ram_size,
            cpu_mpidrs: &[0x8000_0000],
            gic_version: GicVersion::V3,
            gicr_base: GICR_BASE,
            gicr_size: GICR_SIZE,
            ecam: ecam_layout_for_pa_bits(40),
            boot_args: "console=ttyAMA0,115200",
            initrd_start: 0,
            initrd_end: 0,
            rng_seed: [0x99; 32],
            vmgenid: Some(VmGenIdFdtInfo {
                gpa: region.gpa,
                size: region.size,
                spi: VMGENID_SPI,
            }),
        })
        .unwrap();

        let props = collect_fdt_paths_and_props(&dtb);
        let find = |path: &str, name: &str| -> Option<Vec<u8>> {
            props
                .iter()
                .find(|(p, n, _)| p == path && n == name)
                .map(|(_, _, v)| v.clone())
        };

        let mem_reg = find("/memory@40000000", "reg").unwrap();
        let advertised_size = u64::from_be_bytes(mem_reg[8..16].try_into().unwrap());
        assert_eq!(
            u64::from_be_bytes(mem_reg[0..8].try_into().unwrap()),
            RAM_BASE
        );
        // /memory end must stay 2 MiB-aligned for Darwin xnu-loader while excluding the 64 KiB VMGenID page.
        assert_eq!(advertised_size, ram_size - FDT_MEMORY_BLOCK_ALIGN);
        assert_eq!((RAM_BASE + advertised_size) % FDT_MEMORY_BLOCK_ALIGN, 0);
        assert!(RAM_BASE + advertised_size <= region.gpa);

        // Initrd extending past the 2 MiB carve boundary must fail closed.
        let overlap = build_fdt(&FdtConfig {
            ram_base: RAM_BASE,
            ram_size,
            cpu_mpidrs: &[0x8000_0000],
            gic_version: GicVersion::V3,
            gicr_base: GICR_BASE,
            gicr_size: GICR_SIZE,
            ecam: ecam_layout_for_pa_bits(40),
            boot_args: "console=ttyAMA0,115200",
            initrd_start: RAM_BASE + 0x0100_0000,
            initrd_end: RAM_BASE + ram_size - FDT_MEMORY_BLOCK_ALIGN + 0x1000,
            rng_seed: [0x99; 32],
            vmgenid: Some(VmGenIdFdtInfo {
                gpa: region.gpa,
                size: region.size,
                spi: VMGENID_SPI,
            }),
        });
        assert!(overlap.is_err());

        let vg_path = format!("/vmgenid@{:x}", region.gpa);
        assert_eq!(
            find(&vg_path, "compatible").unwrap(),
            b"microsoft,vmgenid\0"
        );
        let vg_reg = find(&vg_path, "reg").unwrap();
        assert_eq!(
            u64::from_be_bytes(vg_reg[0..8].try_into().unwrap()),
            region.gpa
        );
        assert_eq!(
            u64::from_be_bytes(vg_reg[8..16].try_into().unwrap()),
            VMGENID_DEFAULT_REGION_SIZE
        );
        let vg_irq = find(&vg_path, "interrupts").unwrap();
        assert_eq!(be32(&vg_irq, 0), 0); // GIC_SPI
        assert_eq!(be32(&vg_irq, 4), VMGENID_SPI);
        assert_eq!(be32(&vg_irq, 8), 1); // IRQ_TYPE_EDGE_RISING

        // Invalid VMGenID SPI fails closed.
        assert!(build_fdt(&FdtConfig {
            ram_base: RAM_BASE,
            ram_size,
            cpu_mpidrs: &[0x8000_0000],
            gic_version: GicVersion::V3,
            gicr_base: GICR_BASE,
            gicr_size: GICR_SIZE,
            ecam: ecam_layout_for_pa_bits(40),
            boot_args: "console=ttyAMA0,115200",
            initrd_start: 0,
            initrd_end: 0,
            rng_seed: [0x99; 32],
            vmgenid: Some(VmGenIdFdtInfo {
                gpa: region.gpa,
                size: region.size,
                spi: PL011_SPI,
            }),
        })
        .is_err());
    }

    #[test]
    fn fdt_emits_gicv2m_and_gicv3_its_msi_bindings() {
        let base_v2 = FdtConfig {
            ram_base: RAM_BASE,
            ram_size: 256 * 1024 * 1024,
            cpu_mpidrs: &[0x8000_0000, 0x8000_0001],
            gic_version: GicVersion::V2,
            gicr_base: GICR_BASE,
            gicr_size: GICR_SIZE,
            ecam: ecam_layout_for_pa_bits(40),
            boot_args: "console=ttyAMA0,115200",
            initrd_start: 0,
            initrd_end: 0,
            rng_seed: [0x33; 32],
            vmgenid: None,
        };
        let dtb_v2m = build_fdt_with_msi(&base_v2, Arm64MsiMode::Gicv2m).unwrap();
        let props_v2m = collect_fdt_paths_and_props(&dtb_v2m);
        let find_v2m = |path: &str, name: &str| {
            props_v2m
                .iter()
                .find(|(p, n, _)| p == path && n == name)
                .map(|(_, _, v)| v.clone())
        };
        let v2m_path = format!("/intc@8000000/v2m@{:x}", crate::pci_msi::GICV2M_BASE);
        assert_eq!(
            find_v2m(&v2m_path, "compatible").unwrap(),
            b"arm,gic-v2m-frame\0"
        );
        assert!(find_v2m(&v2m_path, "msi-controller").is_some());
        let v2m_reg = find_v2m(&v2m_path, "reg").unwrap();
        assert_eq!(
            u64::from_be_bytes(v2m_reg[0..8].try_into().unwrap()),
            crate::pci_msi::GICV2M_BASE
        );
        assert_eq!(
            u64::from_be_bytes(v2m_reg[8..16].try_into().unwrap()),
            crate::pci_msi::GICV2M_SIZE
        );
        assert_eq!(be32(&find_v2m("/pcie@10000000", "msi-parent").unwrap(), 0), V2M_PHANDLE);
        assert!(find_v2m("/pcie@10000000", "msi-map").is_none());

        // GICv3 ITS must fail closed on GICv2.
        assert!(build_fdt_with_msi(&base_v2, Arm64MsiMode::Gicv3Its).is_err());

        let base_v3 = FdtConfig {
            gic_version: GicVersion::V3,
            ..base_v2
        };
        let dtb_its = build_fdt_with_msi(&base_v3, Arm64MsiMode::Gicv3Its).unwrap();
        let props_its = collect_fdt_paths_and_props(&dtb_its);
        let find_its = |path: &str, name: &str| {
            props_its
                .iter()
                .find(|(p, n, _)| p == path && n == name)
                .map(|(_, _, v)| v.clone())
        };
        let its_path = format!("/intc@8000000/its@{GIC_ITS_BASE:x}");
        assert_eq!(
            find_its(&its_path, "compatible").unwrap(),
            b"arm,gic-v3-its\0"
        );
        assert!(find_its(&its_path, "msi-controller").is_some());
        assert_eq!(be32(&find_its(&its_path, "#msi-cells").unwrap(), 0), 1);
        let its_reg = find_its(&its_path, "reg").unwrap();
        assert_eq!(
            u64::from_be_bytes(its_reg[0..8].try_into().unwrap()),
            GIC_ITS_BASE
        );
        assert_eq!(
            u64::from_be_bytes(its_reg[8..16].try_into().unwrap()),
            GIC_ITS_SIZE
        );
        let msi_map = find_its("/pcie@10000000", "msi-map").unwrap();
        assert_eq!(be32(&msi_map, 0), 0);
        assert_eq!(be32(&msi_map, 4), ITS_PHANDLE);
        assert_eq!(be32(&msi_map, 8), 0);
        assert_eq!(be32(&msi_map, 12), 0x1_0000);
        assert!(find_its("/pcie@10000000", "msi-parent").is_none());
    }
}
