//! Apple `vma2` (`pcie,vmapple1`) PCIe ADT patching.

use crate::boot::{EcamLayout, GICD_BASE, PCIE_MMIO32_BASE, PCIE_MMIO32_SIZE};
use crate::memory::RAM_BASE;
use crate::pci_msi::{GICV2M_BASE, GICV2M_SIZE, GICV2M_SPI_BASE_INTID};

use super::adt::AdtNode;

/// Maximum single 64-bit BAR size accepted by Apple `vma2` `IOPCIConfigurator::probeBaseAddressRegister`
/// without clearing `kIOPCIRangeFlagSupports64Bit` (1 GiB = `0x4000_0000`).
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub const VMA2_MAX_BAR4_SIZE: u64 = 1u64 << 30;

const PCI_RANGE_MMIO32: u32 = 0x0200_0000;
const PCI_RANGE_MMIO64_PREFETCH: u32 = 0x4300_0000;

/// Patches `/arm-io/ranges`, appends the GICv2m frame as entry 2 of `/arm-io/gic/reg`,
/// and configures `/arm-io/pcie` (`compatible = "pcie,vmapple1"`) to match Kido's ECAM and MMIO windows.
pub fn patch_arm_io_pcie(arm_io: &mut AdtNode, ecam: EcamLayout) -> Result<(), String> {
    let arm_io_base = GICD_BASE;
    let low_size = RAM_BASE
        .checked_sub(arm_io_base)
        .ok_or_else(|| "arm-io base exceeds RAM_BASE".to_string())?;
    let rel = |pa: u64| -> Result<u64, String> {
        pa.checked_sub(arm_io_base)
            .ok_or_else(|| format!("MMIO address {pa:#x} below arm-io base {arm_io_base:#x}"))
    };

    // Entry 0: low MMIO window [GICD_BASE .. RAM_BASE) anchored at child address 0.
    // Additional 1:1 entries expose high ECAM (>= 4 GiB) and 64-bit PCIe prefetchable MMIO.
    let mut arm_ranges = Vec::with_capacity(24 * 3);
    arm_ranges.extend_from_slice(&0u64.to_le_bytes());
    arm_ranges.extend_from_slice(&arm_io_base.to_le_bytes());
    arm_ranges.extend_from_slice(&low_size.to_le_bytes());

    let ecam_child_addr = if ecam.base >= RAM_BASE {
        arm_ranges.extend_from_slice(&ecam.base.to_le_bytes());
        arm_ranges.extend_from_slice(&ecam.base.to_le_bytes());
        arm_ranges.extend_from_slice(&ecam.size.to_le_bytes());
        ecam.base
    } else {
        rel(ecam.base)?
    };

    if ecam.mmio64_size > 0 {
        arm_ranges.extend_from_slice(&ecam.mmio64_base.to_le_bytes());
        arm_ranges.extend_from_slice(&ecam.mmio64_base.to_le_bytes());
        arm_ranges.extend_from_slice(&ecam.mmio64_size.to_le_bytes());
    }
    arm_io.set_prop("ranges", arm_ranges);

    // Append GICv2m frame as entry 2 of `/arm-io/gic/reg` (indexed by `msi-frame-index = 2`)
    // and capture `/arm-io/gic`'s phandle for `device-interrupt-parent`.
    let gic_phandle = if let Some(gic) = arm_io.child_mut("gic") {
        let mut reg = gic
            .props
            .iter()
            .find(|p| p.name == "reg")
            .map(|p| p.value.clone())
            .unwrap_or_default();
        if reg.len() >= 32 {
            reg.truncate(32);
            reg.extend_from_slice(&rel(GICV2M_BASE)?.to_le_bytes());
            reg.extend_from_slice(&GICV2M_SIZE.to_le_bytes());
            gic.set_prop("reg", reg);
        }
        gic.props
            .iter()
            .find(|p| p.name == "AAPL,phandle")
            .map(|p| p.value.clone())
    } else {
        None
    };

    // Build `/arm-io/pcie` `ranges`: each IEEE 1275 / Apple ADT entry is 28 bytes
    // (`pci_flags: u32`, `pci_addr: u64`, `arm_io_addr: u64`, `size: u64`).
    let mut pcie_ranges = Vec::with_capacity(28 * 2);
    pcie_ranges.extend_from_slice(&PCI_RANGE_MMIO32.to_le_bytes());
    pcie_ranges.extend_from_slice(&PCIE_MMIO32_BASE.to_le_bytes());
    pcie_ranges.extend_from_slice(&rel(PCIE_MMIO32_BASE)?.to_le_bytes());
    pcie_ranges.extend_from_slice(&PCIE_MMIO32_SIZE.to_le_bytes());
    if ecam.mmio64_size > 0 {
        pcie_ranges.extend_from_slice(&PCI_RANGE_MMIO64_PREFETCH.to_le_bytes());
        pcie_ranges.extend_from_slice(&ecam.mmio64_base.to_le_bytes());
        pcie_ranges.extend_from_slice(&ecam.mmio64_base.to_le_bytes());
        pcie_ranges.extend_from_slice(&ecam.mmio64_size.to_le_bytes());
    }

    let pcie = arm_io.ensure_child_mut("pcie");
    pcie.set_prop("compatible", b"pcie,vmapple1\0".to_vec());
    pcie.set_prop("device_type", b"pci\0".to_vec());
    pcie.set_u32("#address-cells", 3);
    pcie.set_u32("#size-cells", 2);
    pcie.set_u64_pair("reg", ecam_child_addr, ecam.size);
    pcie.set_prop("ranges", pcie_ranges);
    let mut bus_range = Vec::with_capacity(8);
    bus_range.extend_from_slice(&0u32.to_le_bytes());
    bus_range.extend_from_slice(&ecam.max_bus.min(8).to_le_bytes());
    pcie.set_prop("bus-range", bus_range);
    let mut dev_range = Vec::with_capacity(8);
    dev_range.extend_from_slice(&0u32.to_le_bytes());
    dev_range.extend_from_slice(&0xffu32.to_le_bytes());
    pcie.set_prop("dev-range", dev_range);
    pcie.set_u32("interrupt-base", GICV2M_SPI_BASE_INTID);
    pcie.set_u32("msi-frame-index", 2);
    if let Some(ph) = gic_phandle {
        pcie.set_prop("device-interrupt-parent", ph);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::ecam_layout_for_pa_bits;

    #[test]
    fn patch_arm_io_pcie_sets_gicv2m_and_ranges_for_40bit_ipa() {
        let mut root = AdtNode {
            props: vec![],
            children: vec![],
        };
        let arm_io = root.ensure_child_mut("arm-io");
        {
            let gic = arm_io.ensure_child_mut("gic");
            gic.set_u32("AAPL,phandle", 0x39);
            let mut reg = Vec::new();
            reg.extend_from_slice(&0u64.to_le_bytes());
            reg.extend_from_slice(&0x10000u64.to_le_bytes());
            reg.extend_from_slice(&0xa0000u64.to_le_bytes());
            reg.extend_from_slice(&0xf60000u64.to_le_bytes());
            gic.set_prop("reg", reg);
        }

        let ecam = ecam_layout_for_pa_bits(40);
        patch_arm_io_pcie(arm_io, ecam).unwrap();

        let ranges = arm_io
            .props
            .iter()
            .find(|p| p.name == "ranges")
            .unwrap()
            .value
            .clone();
        assert_eq!(ranges.len(), 24 * 3);

        let gic_reg = arm_io
            .child_mut("gic")
            .unwrap()
            .props
            .iter()
            .find(|p| p.name == "reg")
            .unwrap()
            .value
            .clone();
        assert_eq!(gic_reg.len(), 48);
        assert_eq!(
            u64::from_le_bytes(gic_reg[32..40].try_into().unwrap()),
            GICV2M_BASE - GICD_BASE
        );
        assert_eq!(
            u64::from_le_bytes(gic_reg[40..48].try_into().unwrap()),
            GICV2M_SIZE
        );

        let pcie = arm_io.child_mut("pcie").unwrap();
        assert_eq!(
            pcie.props.iter().find(|p| p.name == "compatible").unwrap().value,
            b"pcie,vmapple1\0"
        );
        let pcie_ranges = &pcie.props.iter().find(|p| p.name == "ranges").unwrap().value;
        assert_eq!(pcie_ranges.len(), 28 * 2);
        assert_eq!(
            u32::from_le_bytes(pcie_ranges[0..4].try_into().unwrap()),
            PCI_RANGE_MMIO32
        );
        assert_eq!(
            u32::from_le_bytes(pcie_ranges[28..32].try_into().unwrap()),
            PCI_RANGE_MMIO64_PREFETCH
        );
    }
}
