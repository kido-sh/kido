//! Virtual Machine Generation ID (`VMGenID`) device and post-fork identity/entropy reset.
//!
//! Provides two synchronized surfaces for guest OS notification on every CoW fork restore:
//! 1. **Reserved CoW Guest RAM region** (64 KiB aligned/sized at the top of guest RAM,
//!    cleanly aligned to 4 KiB, 16 KiB, and 64 KiB host and guest page sizes, inside a
//!    2 MiB-aligned carve-out from `/memory`) exposed to ARM64 Linux guests via the
//!    standard `microsoft,vmgenid` DeviceTree binding (`drivers/virt/vmgenid.c`).
//! 2. **Read-only MMIO register aperture** (`VMGENID_MMIO_BASE`, 4 KiB) exposing the same
//!    128-bit generation ID plus Kido's structured post-fork identity descriptor (monotonic
//!    fork epoch, per-instance MAC, vsock CID, and domain-separated 128-bit instance nonce)
//!    for Darwin and paravirtualized guests without mutating reserved guest RAM geometry.
//!
//! On every CoW fork restore, fresh 256-bit CSPRNG entropy (split into 128-bit generation ID
//! and 128-bit domain-separated instance nonce) is drawn fail-closed from the host CSPRNG,
//! written into the child's private `MAP_PRIVATE` CoW RAM page (never mutating the golden
//! parent snapshot), and signaled via an edge-triggered dedicated GIC SPI before vCPU resume.

use crate::boot::{
    FDT_GPA, FDT_MAX_SIZE, GICR_HIGH_BASE, HVF_GICR_BASE, PCIE_MMIO32_BASE, PL011_SPI, PL031_SPI,
};
use crate::irq::MAX_SPIS;
use crate::memory::{GuestMemory, RamBackingKind, MAX_HOST_PAGE_SIZE, MIN_HOST_PAGE_SIZE};
use crate::pci_msi::GICV2M_SPI_BASE_INTID;
use crate::virtio::rng::fill_host_csprng;
use kido_vmm::crypto::zeroize_bytes;

/// Size in bytes of the standard Microsoft VMGenID 128-bit generation identifier.
pub const VMGENID_GUID_LEN: usize = 16;

/// Size in bytes of the domain-separated 128-bit per-instance identity nonce.
pub const VMGENID_NONCE_LEN: usize = 16;

/// Magic identifying Kido's extended post-fork identity descriptor at offset `0x40`.
pub const VMGENID_DESC_MAGIC: [u8; 8] = *b"KIDOVGID";

/// Wire version of the guest-visible extended identity descriptor (`0x40..0x80`).
pub const VMGENID_DESC_VERSION: u32 = 1;

/// Wire version of the `SNAP_EXT_TAG_VMGENID` (`0x0007`) snapshot TLV payload.
pub const VMGENID_TLV_VERSION: u32 = 1;

/// Byte offset of the Kido extended identity descriptor (isolated on its own 64 B cache line).
pub const VMGENID_DESC_OFFSET: usize = 0x40;

/// Total size in bytes of the structured VMGenID page prefix (`0x00..0x80`).
pub const VMGENID_DESC_LEN: usize = 0x80;

/// Minimum supported host/guest page size (4 KiB).
pub const VMGENID_MIN_PAGE_SIZE: u64 = MIN_HOST_PAGE_SIZE as u64;

/// Canonical reserved RAM region size and alignment (64 KiB: exact multiple of 4K, 16K, and 64K).
pub const VMGENID_DEFAULT_REGION_SIZE: u64 = MAX_HOST_PAGE_SIZE as u64;

/// 2 MiB L2 block alignment for `/memory` end carve-outs so Darwin's `xnu-loader` never
/// maps a partially-populated final 2 MiB block as Device memory while allocating top-down.
pub const FDT_MEMORY_BLOCK_ALIGN: u64 = 2 * 1024 * 1024;

/// Read-only MMIO aperture base for VMGenID registers (64 KiB aligned, below GICR_HIGH/HVF_GICR).
pub const VMGENID_MMIO_BASE: u64 = 0x0907_0000;

/// Read-only MMIO aperture size (4 KiB).
pub const VMGENID_MMIO_SIZE: u64 = 0x1000;

/// Dedicated unshared GIC SPI used for edge-triggered VMGenID fork notifications.
pub const VMGENID_SPI: u32 = 8;

/// Corresponding GIC INTID (`32 + VMGENID_SPI = 40`).
#[allow(dead_code)]
pub const VMGENID_INTID: u32 = 32 + VMGENID_SPI;

/// Descriptor/snapshot bitflags.
pub const VMGENID_FLAG_HAS_RAM_PAGE: u32 = 1 << 0;
pub const VMGENID_FLAG_HAS_MAC: u32 = 1 << 1;
pub const VMGENID_FLAG_HAS_VSOCK_CID: u32 = 1 << 2;
pub const VMGENID_FLAG_HAS_NONCE: u32 = 1 << 3;
pub const VMGENID_FLAG_FORKED: u32 = 1 << 4;
pub const VMGENID_KNOWN_FLAGS_MASK: u32 = VMGENID_FLAG_HAS_RAM_PAGE
    | VMGENID_FLAG_HAS_MAC
    | VMGENID_FLAG_HAS_VSOCK_CID
    | VMGENID_FLAG_HAS_NONCE
    | VMGENID_FLAG_FORKED;

/// Fixed binary payload size for `SNAP_EXT_TAG_VMGENID` TLV.
pub const VMGENID_TLV_LEN: usize = 72;

const MAX_CSPRNG_UNIQUE_ATTEMPTS: usize = 8;

// Compile-time guarantees that VMGenID MMIO and SPI allocations never overlap existing devices.
const _: () = assert!(VMGENID_MMIO_BASE + VMGENID_MMIO_SIZE <= GICR_HIGH_BASE);
const _: () = assert!(VMGENID_MMIO_BASE + VMGENID_MMIO_SIZE <= HVF_GICR_BASE);
const _: () = assert!(VMGENID_MMIO_BASE + VMGENID_MMIO_SIZE <= PCIE_MMIO32_BASE);
const _: () = assert!(VMGENID_SPI != PL011_SPI && VMGENID_SPI != PL031_SPI);
const _: () = assert!(VMGENID_SPI < 3 || VMGENID_SPI > 6);
const _: () = assert!(VMGENID_SPI + 32 < GICV2M_SPI_BASE_INTID);
const _: () = assert!((VMGENID_SPI as usize) < MAX_SPIS);
const _: () = assert!(VMGENID_DEFAULT_REGION_SIZE >= VMGENID_MIN_PAGE_SIZE);
const _: () = assert!(FDT_MEMORY_BLOCK_ALIGN.is_power_of_two());
const _: () = assert!(FDT_MEMORY_BLOCK_ALIGN >= VMGENID_DEFAULT_REGION_SIZE);

/// Fallible edge-triggered SPI injection backend used by `VmGenId::notify_guest`.
pub trait VmGenIdIrqBackend {
    fn inject_edge_spi(&self, spi: u32) -> Result<(), String>;
}

/// Reserved guest physical RAM region backing the VMGenID page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmGenIdRamRegion {
    pub gpa: u64,
    pub size: u64,
}

/// FDT advertisement parameters for `/vmgenid@<gpa>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmGenIdFdtInfo {
    pub gpa: u64,
    pub size: u64,
    pub spi: u32,
}

/// Serializable VMGenID state persisted in `SNAP_EXT_TAG_VMGENID` (`0x0007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmGenIdSnapshot {
    pub version: u32,
    pub flags: u32,
    pub spi: u32,
    pub ram_gpa: u64,
    pub ram_size: u64,
    pub fork_epoch: u64,
    pub gen_id: [u8; VMGENID_GUID_LEN],
    pub instance_nonce: [u8; VMGENID_NONCE_LEN],
}

impl Drop for VmGenIdSnapshot {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.gen_id);
        zeroize_bytes(&mut self.instance_nonce);
    }
}

/// Returns `true` when `spi` matches the canonical v1 dedicated VMGenID SPI.
pub const fn is_valid_vmgenid_spi(spi: u32) -> bool {
    spi == VMGENID_SPI
}

/// Computes the 2 MiB-aligned `/memory` end GPA below a reserved VMGenID region.
pub const fn advertised_memory_end_for_vmgenid(vg_gpa: u64) -> u64 {
    vg_gpa & !(FDT_MEMORY_BLOCK_ALIGN - 1)
}

/// Plans the canonical reserved top-of-RAM GPA for the VMGenID page.
///
/// The region occupies the final 64 KiB of guest RAM (aligned for 4 KiB, 16 KiB, and
/// 64 KiB host and guest page sizes). The FDT `/memory` end is rounded down to a 2 MiB
/// boundary (`advertised_memory_end_for_vmgenid(gpa)`), so `reserved_low_end` and the FDT
/// window must lie strictly below that 2 MiB boundary.
pub fn plan_vmgenid_ram_region(
    ram_base: u64,
    ram_size: u64,
    reserved_low_end: u64,
    page_size: u64,
) -> Result<VmGenIdRamRegion, String> {
    if !matches!(page_size, 4096 | 16384 | 65536) {
        return Err(format!("unsupported page_size {page_size} for VMGenID"));
    }
    let region_size = VMGENID_DEFAULT_REGION_SIZE;
    let ram_end = ram_base
        .checked_add(ram_size)
        .ok_or_else(|| "guest RAM end overflow planning VMGenID region".to_string())?;
    if ram_size < FDT_MEMORY_BLOCK_ALIGN + region_size || (ram_end & (region_size - 1)) != 0 {
        return Err(format!(
            "guest RAM {ram_base:#x}+{ram_size:#x} invalid for VMGenID region ({region_size:#x})"
        ));
    }
    let gpa = ram_end - region_size;
    let advertised_end = advertised_memory_end_for_vmgenid(gpa);
    if advertised_end <= ram_base {
        return Err(format!(
            "VMGenID 2 MiB memory carve {advertised_end:#x} leaves no usable RAM above {ram_base:#x}"
        ));
    }
    let min_gpa = reserved_low_end.max(
        FDT_GPA
            .checked_add(FDT_MAX_SIZE as u64)
            .ok_or_else(|| "FDT end overflow".to_string())?,
    );
    if advertised_end < min_gpa {
        return Err(format!(
            "VMGenID 2 MiB memory carve {advertised_end:#x} overlaps boot payloads ending at {min_gpa:#x}"
        ));
    }
    Ok(VmGenIdRamRegion {
        gpa,
        size: region_size,
    })
}

/// Validates wire-level header and semantic invariants of a `VmGenIdSnapshot`.
pub fn validate_vmgenid_header(snap: &VmGenIdSnapshot) -> Result<(), String> {
    if snap.version != VMGENID_TLV_VERSION {
        return Err(format!(
            "unsupported VMGenID snapshot version {} (expected {VMGENID_TLV_VERSION})",
            snap.version
        ));
    }
    if (snap.flags & !VMGENID_KNOWN_FLAGS_MASK) != 0 {
        return Err(format!(
            "VMGenID snapshot contains unknown flag bits {:#x}",
            snap.flags & !VMGENID_KNOWN_FLAGS_MASK
        ));
    }
    if !is_valid_vmgenid_spi(snap.spi) {
        return Err(format!(
            "invalid VMGenID snapshot SPI {} (expected {VMGENID_SPI})",
            snap.spi
        ));
    }
    if (snap.flags & VMGENID_FLAG_HAS_NONCE) == 0 {
        return Err("VMGenID snapshot missing required HAS_NONCE flag".to_string());
    }
    let has_forked_flag = (snap.flags & VMGENID_FLAG_FORKED) != 0;
    if has_forked_flag != (snap.fork_epoch > 0) {
        return Err(format!(
            "VMGenID snapshot FORKED flag ({has_forked_flag}) disagrees with fork_epoch ({})",
            snap.fork_epoch
        ));
    }
    if snap.gen_id == [0u8; VMGENID_GUID_LEN] {
        return Err("VMGenID snapshot contains all-zero generation ID".to_string());
    }
    if snap.instance_nonce == [0u8; VMGENID_NONCE_LEN] {
        return Err("VMGenID snapshot contains all-zero instance nonce".to_string());
    }
    if snap.instance_nonce == snap.gen_id {
        return Err("VMGenID snapshot instance nonce duplicates generation ID".to_string());
    }
    Ok(())
}

/// Validates a decoded `VmGenIdSnapshot` against the restored VM's RAM geometry, page size,
/// and guest mode (`mmio_only_required`).
///
/// Enforces the canonical v1 layout:
/// - Guests requiring MMIO-only mode MUST have `ram_gpa == 0`, `ram_size == 0`.
/// - RAM-backed snapshots MUST occupy the canonical top-of-RAM 64 KiB region
///   (`ram_gpa == ram_base + ram_size - VMGENID_DEFAULT_REGION_SIZE`), preventing a
///   corrupted or hostile snapshot from directing post-fork writes into ordinary guest RAM.
pub fn validate_vmgenid_snapshot(
    snap: &VmGenIdSnapshot,
    ram_base: u64,
    ram_size: u64,
    host_page_size: u32,
    mmio_only_required: bool,
) -> Result<(), String> {
    validate_vmgenid_header(snap)?;
    let has_ram_flag = (snap.flags & VMGENID_FLAG_HAS_RAM_PAGE) != 0;
    if snap.ram_size == 0 {
        if snap.ram_gpa != 0 || has_ram_flag {
            return Err("inconsistent MMIO-only VMGenID snapshot RAM metadata".to_string());
        }
        return Ok(());
    }
    if mmio_only_required {
        return Err(
            "MMIO-only guest VMGenID snapshot must not specify a RAM page (ram_size == 0)"
                .to_string(),
        );
    }
    if !has_ram_flag {
        return Err("VMGenID snapshot specifies ram_size without HAS_RAM_PAGE flag".to_string());
    }
    let page = u64::from(host_page_size);
    if !matches!(page, 4096 | 16384 | 65536) {
        return Err(format!("invalid host_page_size {host_page_size} for VMGenID"));
    }
    if snap.ram_size != VMGENID_DEFAULT_REGION_SIZE {
        return Err(format!(
            "non-canonical VMGenID snapshot ram_size {:#x} (expected {VMGENID_DEFAULT_REGION_SIZE:#x})",
            snap.ram_size
        ));
    }
    let ram_end = ram_base
        .checked_add(ram_size)
        .ok_or_else(|| "RAM end overflow validating VMGenID".to_string())?;
    let expected_gpa = ram_end
        .checked_sub(VMGENID_DEFAULT_REGION_SIZE)
        .ok_or_else(|| "guest RAM too small for VMGenID region".to_string())?;
    if snap.ram_gpa != expected_gpa {
        return Err(format!(
            "non-canonical VMGenID snapshot GPA {:#x} (expected top-of-RAM {expected_gpa:#x})",
            snap.ram_gpa
        ));
    }
    if (snap.ram_gpa & (page - 1)) != 0 || (snap.ram_gpa & (snap.ram_size - 1)) != 0 {
        return Err(format!(
            "misaligned VMGenID snapshot GPA {:#x} (size {:#x}, page {page:#x})",
            snap.ram_gpa, snap.ram_size
        ));
    }
    let advertised_end = advertised_memory_end_for_vmgenid(snap.ram_gpa);
    if advertised_end <= ram_base {
        return Err(format!(
            "VMGenID snapshot 2 MiB memory carve {advertised_end:#x} leaves no usable RAM above {ram_base:#x}"
        ));
    }
    if ram_base == FDT_GPA {
        let fdt_end = FDT_GPA + FDT_MAX_SIZE as u64;
        if advertised_end < fdt_end {
            return Err(format!(
                "VMGenID snapshot 2 MiB carve {advertised_end:#x} overlaps FDT window {FDT_GPA:#x}..{fdt_end:#x}"
            ));
        }
    }
    Ok(())
}

/// Draws a fresh pair `(gen_id, instance_nonce)` in a single 32-byte host CSPRNG read.
/// Fails closed on CSPRNG error, all-zero output, parent collision, or self-collision.
fn draw_unique_pair_with<F>(
    parent_gen_id: Option<[u8; VMGENID_GUID_LEN]>,
    parent_nonce: Option<[u8; VMGENID_NONCE_LEN]>,
    mut rng: F,
) -> Result<([u8; VMGENID_GUID_LEN], [u8; VMGENID_NONCE_LEN]), String>
where
    F: FnMut(&mut [u8]) -> Result<(), String>,
{
    let mut raw = [0u8; VMGENID_GUID_LEN + VMGENID_NONCE_LEN];
    for _ in 0..MAX_CSPRNG_UNIQUE_ATTEMPTS {
        let draw_res = rng(&mut raw);
        if let Err(e) = draw_res {
            zeroize_bytes(&mut raw);
            return Err(format!("VMGenID host CSPRNG failure: {e}"));
        }
        let mut gen_id = [0u8; VMGENID_GUID_LEN];
        let mut nonce = [0u8; VMGENID_NONCE_LEN];
        gen_id.copy_from_slice(&raw[..VMGENID_GUID_LEN]);
        nonce.copy_from_slice(&raw[VMGENID_GUID_LEN..]);
        zeroize_bytes(&mut raw);

        let valid = gen_id != [0u8; VMGENID_GUID_LEN]
            && nonce != [0u8; VMGENID_NONCE_LEN]
            && gen_id != nonce
            && parent_gen_id != Some(gen_id)
            && parent_nonce != Some(nonce);
        if valid {
            return Ok((gen_id, nonce));
        }
        zeroize_bytes(&mut gen_id);
        zeroize_bytes(&mut nonce);
    }
    Err("VMGenID host CSPRNG failed to produce unique non-zero 256-bit identity".to_string())
}

/// Derives a cryptographically fresh locally-administered unicast MAC address distinct from
/// `parent_mac`. Fails closed if host CSPRNG fails, returns all-zero raw bytes, or collides.
pub fn derive_unique_fork_mac(parent_mac: [u8; 6]) -> Result<[u8; 6], String> {
    derive_unique_fork_mac_with(parent_mac, fill_host_csprng)
}

fn derive_unique_fork_mac_with<F>(parent_mac: [u8; 6], mut rng: F) -> Result<[u8; 6], String>
where
    F: FnMut(&mut [u8]) -> Result<(), String>,
{
    let mut mac = [0u8; 6];
    for _ in 0..MAX_CSPRNG_UNIQUE_ATTEMPTS {
        if let Err(e) = rng(&mut mac) {
            zeroize_bytes(&mut mac);
            return Err(format!("fork MAC host CSPRNG failure: {e}"));
        }
        // Reject degenerate all-zero raw RNG output BEFORE setting the local-admin bit.
        if mac == [0u8; 6] {
            continue;
        }
        // Locally administered (bit 1 = 1), unicast (bit 0 = 0).
        mac[0] = (mac[0] & 0xfe) | 0x02;
        if mac != parent_mac {
            return Ok(mac);
        }
    }
    zeroize_bytes(&mut mac);
    Err("fork MAC host CSPRNG failed to produce unique locally-administered MAC".to_string())
}

fn encode_descriptor(
    gen_id: &[u8; VMGENID_GUID_LEN],
    flags: u32,
    fork_epoch: u64,
    guest_mac: [u8; 6],
    vsock_cid: Option<u64>,
    instance_nonce: &[u8; VMGENID_NONCE_LEN],
    ram_gpa: u64,
) -> [u8; VMGENID_DESC_LEN] {
    let mut img = [0u8; VMGENID_DESC_LEN];
    // 0x00..0x10: standard Microsoft VMGenID 128-bit generation ID (two LE u64 words).
    img[0x00..0x10].copy_from_slice(gen_id);
    // 0x10..0x40: zero padding (isolates Kido descriptor onto the second 64 B cache line).
    // 0x40..0x80: Kido structured post-fork identity descriptor.
    let base = VMGENID_DESC_OFFSET;
    img[base..base + 8].copy_from_slice(&VMGENID_DESC_MAGIC);
    img[base + 0x08..base + 0x0c].copy_from_slice(&VMGENID_DESC_VERSION.to_le_bytes());
    img[base + 0x0c..base + 0x10].copy_from_slice(&flags.to_le_bytes());
    img[base + 0x10..base + 0x18].copy_from_slice(&fork_epoch.to_le_bytes());
    img[base + 0x18..base + 0x1e].copy_from_slice(&guest_mac);
    // base + 0x1e..base + 0x20: reserved zero padding.
    img[base + 0x20..base + 0x28].copy_from_slice(&vsock_cid.unwrap_or(0).to_le_bytes());
    img[base + 0x28..base + 0x38].copy_from_slice(instance_nonce);
    img[base + 0x38..base + 0x40].copy_from_slice(&ram_gpa.to_le_bytes());
    img
}

fn compute_flags(
    ram_region: Option<VmGenIdRamRegion>,
    guest_mac: [u8; 6],
    vsock_cid: Option<u64>,
    fork_epoch: u64,
) -> u32 {
    let mut flags = VMGENID_FLAG_HAS_NONCE;
    if ram_region.is_some() {
        flags |= VMGENID_FLAG_HAS_RAM_PAGE;
    }
    if guest_mac != [0u8; 6] {
        flags |= VMGENID_FLAG_HAS_MAC;
    }
    if vsock_cid.is_some_and(|c| c != 0) {
        flags |= VMGENID_FLAG_HAS_VSOCK_CID;
    }
    if fork_epoch > 0 {
        flags |= VMGENID_FLAG_FORKED;
    }
    flags
}

/// Immutable, lock-free live VMGenID device backing both the reserved CoW guest RAM page
/// and the read-only MMIO register window.
pub struct VmGenId {
    spi: u32,
    ram_region: Option<VmGenIdRamRegion>,
    flags: u32,
    fork_epoch: u64,
    gen_id: [u8; VMGENID_GUID_LEN],
    instance_nonce: [u8; VMGENID_NONCE_LEN],
    image: [u8; VMGENID_DESC_LEN],
}

impl Drop for VmGenId {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.gen_id);
        zeroize_bytes(&mut self.instance_nonce);
        zeroize_bytes(&mut self.image);
    }
}

impl VmGenId {
    /// Creates a new cold-boot VMGenID device (`fork_epoch = 0`) using fresh host CSPRNG bytes.
    pub fn new_cold_boot(
        ram_region: Option<VmGenIdRamRegion>,
        guest_mac: [u8; 6],
        vsock_cid: Option<u64>,
    ) -> Result<Self, String> {
        Self::new_cold_boot_with_rng(ram_region, guest_mac, vsock_cid, fill_host_csprng)
    }

    fn new_cold_boot_with_rng<F>(
        ram_region: Option<VmGenIdRamRegion>,
        guest_mac: [u8; 6],
        vsock_cid: Option<u64>,
        rng: F,
    ) -> Result<Self, String>
    where
        F: FnMut(&mut [u8]) -> Result<(), String>,
    {
        let (gen_id, instance_nonce) = draw_unique_pair_with(None, None, rng)?;
        let fork_epoch = 0u64;
        let flags = compute_flags(ram_region, guest_mac, vsock_cid, fork_epoch);
        let ram_gpa = ram_region.map_or(0, |r| r.gpa);
        let image = encode_descriptor(
            &gen_id,
            flags,
            fork_epoch,
            guest_mac,
            vsock_cid,
            &instance_nonce,
            ram_gpa,
        );
        Ok(Self {
            spi: VMGENID_SPI,
            ram_region,
            flags,
            fork_epoch,
            gen_id,
            instance_nonce,
            image,
        })
    }

    /// Writes the initial cold-boot 128-byte descriptor into the reserved guest RAM region.
    pub fn write_to_guest_ram(&self, mem: &GuestMemory) -> Result<(), String> {
        if let Some(region) = self.ram_region {
            mem.write_slice(region.gpa, &self.image)
                .map_err(|e| format!("write cold-boot VMGenID page at {:#x}: {e}", region.gpa))?;
        }
        Ok(())
    }

    /// Restores a VMGenID device from a snapshot and immediately rotates its 128-bit generation
    /// ID and domain-separated instance nonce using host CSPRNG.
    ///
    /// When backed by a reserved guest RAM region, writes the rotated descriptor into the child's
    /// private CoW RAM mapping (never touching shared parent RAM backing) before vCPUs resume.
    pub fn from_snapshot_and_rotate(
        snap: &VmGenIdSnapshot,
        mem: &GuestMemory,
        host_page_size: u32,
        guest_mac: [u8; 6],
        vsock_cid: Option<u64>,
        mmio_only_required: bool,
    ) -> Result<Self, String> {
        Self::from_snapshot_and_rotate_with_rng(
            snap,
            mem,
            host_page_size,
            guest_mac,
            vsock_cid,
            mmio_only_required,
            fill_host_csprng,
        )
    }

    fn from_snapshot_and_rotate_with_rng<F>(
        snap: &VmGenIdSnapshot,
        mem: &GuestMemory,
        host_page_size: u32,
        guest_mac: [u8; 6],
        vsock_cid: Option<u64>,
        mmio_only_required: bool,
        rng: F,
    ) -> Result<Self, String>
    where
        F: FnMut(&mut [u8]) -> Result<(), String>,
    {
        validate_vmgenid_snapshot(
            snap,
            mem.base(),
            mem.len() as u64,
            host_page_size,
            mmio_only_required,
        )?;
        let ram_region = if snap.ram_size > 0 {
            if mem.backing_kind() == RamBackingKind::SharedMemfd {
                return Err(
                    "refusing to write post-fork VMGenID into shared-memfd guest RAM".to_string(),
                );
            }
            Some(VmGenIdRamRegion {
                gpa: snap.ram_gpa,
                size: snap.ram_size,
            })
        } else {
            None
        };
        let next_epoch = snap
            .fork_epoch
            .checked_add(1)
            .ok_or_else(|| "VMGenID fork_epoch overflow".to_string())?;
        let (gen_id, instance_nonce) =
            draw_unique_pair_with(Some(snap.gen_id), Some(snap.instance_nonce), rng)?;
        let flags = compute_flags(ram_region, guest_mac, vsock_cid, next_epoch);
        let ram_gpa = ram_region.map_or(0, |r| r.gpa);
        let image = encode_descriptor(
            &gen_id,
            flags,
            next_epoch,
            guest_mac,
            vsock_cid,
            &instance_nonce,
            ram_gpa,
        );

        if let Some(region) = ram_region {
            mem.write_slice(region.gpa, &image)
                .map_err(|e| format!("write post-fork VMGenID page at {:#x}: {e}", region.gpa))?;
        }

        Ok(Self {
            spi: snap.spi,
            ram_region,
            flags,
            fork_epoch: next_epoch,
            gen_id,
            instance_nonce,
            image,
        })
    }

    /// Returns the FDT advertisement info when backed by a reserved guest RAM region.
    pub fn fdt_info(&self) -> Option<VmGenIdFdtInfo> {
        self.ram_region.map(|r| VmGenIdFdtInfo {
            gpa: r.gpa,
            size: r.size,
            spi: self.spi,
        })
    }

    /// Pulses the edge-triggered VMGenID GIC SPI strictly after vGIC restore and before vCPU resume.
    /// Fails closed if the hypervisor backend rejects interrupt injection.
    pub fn notify_guest(&self, irq: &dyn VmGenIdIrqBackend) -> Result<(), String> {
        irq.inject_edge_spi(self.spi)
    }

    /// Captures the current VMGenID state for `SNAP_EXT_TAG_VMGENID`.
    pub fn snapshot(&self) -> VmGenIdSnapshot {
        VmGenIdSnapshot {
            version: VMGENID_TLV_VERSION,
            flags: self.flags,
            spi: self.spi,
            ram_gpa: self.ram_region.map_or(0, |r| r.gpa),
            ram_size: self.ram_region.map_or(0, |r| r.size),
            fork_epoch: self.fork_epoch,
            gen_id: self.gen_id,
            instance_nonce: self.instance_nonce,
        }
    }

    /// Lock-free read-only MMIO handler serving offsets `0x00..0x80`; bytes beyond `0x80` read as 0.
    pub fn mmio_read(&self, offset: u64, data: &mut [u8]) {
        data.fill(0);
        let Ok(off) = usize::try_from(offset) else {
            return;
        };
        if off >= self.image.len() {
            return;
        }
        let avail = (self.image.len() - off).min(data.len());
        data[..avail].copy_from_slice(&self.image[off..off + avail]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::RAM_BASE;
    use std::collections::HashSet;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempFileGuard(PathBuf);

    impl TempFileGuard {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "kido-vmgenid-{label}-{}-{n}.bin",
                std::process::id()
            ));
            Self(p)
        }
    }

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    struct RecordingIrq {
        spis: std::sync::Mutex<Vec<u32>>,
        fail: bool,
    }

    impl VmGenIdIrqBackend for RecordingIrq {
        fn inject_edge_spi(&self, spi: u32) -> Result<(), String> {
            if self.fail {
                return Err(format!("simulated IRQ injection failure for SPI {spi}"));
            }
            self.spis.lock().unwrap().push(spi);
            Ok(())
        }
    }

    #[test]
    fn ram_region_alignment_works_for_4k_16k_and_64k_pages() {
        let ram_size = 512 * 1024 * 1024u64;
        for page_size in [4096u64, 16384, 65536] {
            let r = plan_vmgenid_ram_region(RAM_BASE, ram_size, RAM_BASE + 0x0100_0000, page_size)
                .unwrap();
            assert_eq!(r.size, VMGENID_DEFAULT_REGION_SIZE);
            assert_eq!(r.gpa + r.size, RAM_BASE + ram_size);
            assert_eq!(r.gpa % page_size, 0);
            assert_eq!(r.gpa % 4096, 0);
            assert_eq!(r.gpa % 16384, 0);
            assert_eq!(r.gpa % 65536, 0);
            assert_eq!(
                advertised_memory_end_for_vmgenid(r.gpa),
                RAM_BASE + ram_size - FDT_MEMORY_BLOCK_ALIGN
            );
        }
        assert!(plan_vmgenid_ram_region(RAM_BASE, ram_size, RAM_BASE + 0x0100_0000, 8192).is_err());
        assert!(plan_vmgenid_ram_region(RAM_BASE, 2 * 1024 * 1024, RAM_BASE, 4096).is_err());
        assert!(plan_vmgenid_ram_region(
            RAM_BASE,
            4 * 1024 * 1024,
            RAM_BASE + 2 * 1024 * 1024 + 0x1000,
            4096
        )
        .is_err());
    }

    #[test]
    fn csprng_and_epoch_overflow_fail_closed() {
        let region = VmGenIdRamRegion {
            gpa: RAM_BASE + 4 * 1024 * 1024 - VMGENID_DEFAULT_REGION_SIZE,
            size: VMGENID_DEFAULT_REGION_SIZE,
        };
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];

        // Propagated CSPRNG error fails closed.
        let err = VmGenId::new_cold_boot_with_rng(Some(region), mac, None, |_| {
            Err("simulated getrandom EIO".to_string())
        });
        assert!(err.is_err());

        // Repeated all-zero CSPRNG output fails closed.
        let err = VmGenId::new_cold_boot_with_rng(Some(region), mac, None, |buf| {
            buf.fill(0);
            Ok(())
        });
        assert!(err.is_err());

        // Self-collision (gen_id == instance_nonce) fails closed.
        let err = VmGenId::new_cold_boot_with_rng(Some(region), mac, None, |buf| {
            buf.fill(0x5a);
            Ok(())
        });
        assert!(err.is_err());

        // Parent UUID collision fails closed.
        let parent = VmGenId::new_cold_boot(Some(region), mac, None).unwrap();
        let parent_snap = parent.snapshot();
        let mem = GuestMemory::allocate(RAM_BASE, 4 * 1024 * 1024).unwrap();
        let err = VmGenId::from_snapshot_and_rotate_with_rng(
            &parent_snap,
            &mem,
            4096,
            mac,
            None,
            false,
            |buf| {
                buf[..16].copy_from_slice(&parent_snap.gen_id);
                buf[16..].fill(0x77);
                Ok(())
            },
        );
        assert!(err.is_err());

        // Epoch u64::MAX fails closed with overflow error.
        let mut max_epoch_snap = parent_snap.clone();
        max_epoch_snap.fork_epoch = u64::MAX;
        max_epoch_snap.flags |= VMGENID_FLAG_FORKED;
        let err = VmGenId::from_snapshot_and_rotate(&max_epoch_snap, &mem, 4096, mac, None, false);
        assert!(err.is_err());
    }

    #[test]
    fn derive_unique_fork_mac_rejects_all_zero_rng_before_normalization() {
        let parent = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        // All-zero raw RNG must be rejected rather than normalized to 02:00:00:00:00:00.
        let err = derive_unique_fork_mac_with(parent, |buf| {
            buf.fill(0);
            Ok(())
        });
        assert!(err.is_err());

        // Valid CSPRNG returns locally-administered unicast MAC distinct from parent.
        let mut seen = HashSet::new();
        for _ in 0..32 {
            let m = derive_unique_fork_mac(parent).unwrap();
            assert_ne!(m, parent);
            assert_eq!(m[0] & 0x03, 0x02);
            assert!(seen.insert(m));
        }
    }

    #[test]
    fn sixteen_cow_forks_diverge_without_dirtying_parent_ram() {
        let ram_size = 4 * 1024 * 1024usize;
        let region = plan_vmgenid_ram_region(RAM_BASE, ram_size as u64, RAM_BASE + 0x10_0000, 16384)
            .unwrap();
        let parent_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let parent_mem = GuestMemory::allocate(RAM_BASE, ram_size).unwrap();
        let parent_vg = VmGenId::new_cold_boot(Some(region), parent_mac, Some(3)).unwrap();
        parent_vg.write_to_guest_ram(&parent_mem).unwrap();
        let parent_snap = parent_vg.snapshot();

        let guard = TempFileGuard::new("cow16");
        let mut raw_ram = vec![0u8; ram_size];
        parent_mem.read_slice(RAM_BASE, &mut raw_ram).unwrap();
        std::fs::write(&guard.0, &raw_ram).unwrap();

        let mut parent_page_before = [0u8; VMGENID_DESC_LEN];
        parent_mem
            .read_slice(region.gpa, &mut parent_page_before)
            .unwrap();

        let mut seen_guids = HashSet::new();
        let mut seen_nonces = HashSet::new();
        let mut seen_macs = HashSet::new();
        seen_guids.insert(parent_snap.gen_id);
        seen_nonces.insert(parent_snap.instance_nonce);
        seen_macs.insert(parent_mac);

        for i in 0..16u64 {
            let child_mem = GuestMemory::map_private_file(RAM_BASE, &guard.0, ram_size).unwrap();
            let child_mac = derive_unique_fork_mac(parent_mac).unwrap();
            let child_vg = VmGenId::from_snapshot_and_rotate(
                &parent_snap,
                &child_mem,
                16384,
                child_mac,
                Some(100 + i),
                false,
            )
            .unwrap();

            let irq = RecordingIrq {
                spis: std::sync::Mutex::new(Vec::new()),
                fail: false,
            };
            child_vg.notify_guest(&irq).unwrap();
            assert_eq!(*irq.spis.lock().unwrap(), vec![VMGENID_SPI]);

            let child_snap = child_vg.snapshot();
            assert_eq!(child_snap.fork_epoch, 1);
            assert!(seen_guids.insert(child_snap.gen_id));
            assert!(seen_nonces.insert(child_snap.instance_nonce));
            assert!(seen_macs.insert(child_mac));

            // CoW RAM page and MMIO window must match byte-for-byte.
            let mut ram_desc = [0u8; VMGENID_DESC_LEN];
            child_mem.read_slice(region.gpa, &mut ram_desc).unwrap();
            let mut mmio_desc = [0u8; VMGENID_DESC_LEN];
            child_vg.mmio_read(0, &mut mmio_desc);
            assert_eq!(ram_desc, mmio_desc);
            assert_eq!(&ram_desc[0x00..0x10], &child_snap.gen_id);
            assert_eq!(&ram_desc[0x40..0x48], &VMGENID_DESC_MAGIC);
            assert_eq!(&ram_desc[0x58..0x5e], &child_mac);
        }

        // Golden parent snapshot file on disk must remain byte-for-byte untouched.
        let disk_after = std::fs::read(&guard.0).unwrap();
        let off = (region.gpa - RAM_BASE) as usize;
        assert_eq!(&disk_after[off..off + VMGENID_DESC_LEN], &parent_page_before);
    }

    #[test]
    fn nested_fork_recaptures_child_snapshot_and_increments_epoch() {
        let ram_size = 4 * 1024 * 1024usize;
        let region = plan_vmgenid_ram_region(RAM_BASE, ram_size as u64, RAM_BASE + 0x10_0000, 4096)
            .unwrap();
        let parent_mac = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
        let parent_mem = GuestMemory::allocate(RAM_BASE, ram_size).unwrap();
        let parent_vg = VmGenId::new_cold_boot(Some(region), parent_mac, Some(3)).unwrap();
        parent_vg.write_to_guest_ram(&parent_mem).unwrap();
        let parent_snap = parent_vg.snapshot();

        let parent_file = TempFileGuard::new("nested-parent");
        let mut buf = vec![0u8; ram_size];
        parent_mem.read_slice(RAM_BASE, &mut buf).unwrap();
        std::fs::write(&parent_file.0, &buf).unwrap();

        // Fork child (epoch 0 -> 1) and persist child's own snapshot RAM file.
        let child_mem = GuestMemory::map_private_file(RAM_BASE, &parent_file.0, ram_size).unwrap();
        let child_mac = derive_unique_fork_mac(parent_mac).unwrap();
        let child_vg = VmGenId::from_snapshot_and_rotate(
            &parent_snap,
            &child_mem,
            4096,
            child_mac,
            Some(4),
            false,
        )
        .unwrap();
        let child_snap = child_vg.snapshot();
        assert_eq!(child_snap.fork_epoch, 1);

        let child_file = TempFileGuard::new("nested-child");
        child_mem.read_slice(RAM_BASE, &mut buf).unwrap();
        std::fs::write(&child_file.0, &buf).unwrap();
        let child_page_before = buf[(region.gpa - RAM_BASE) as usize
            ..(region.gpa - RAM_BASE) as usize + VMGENID_DESC_LEN]
            .to_vec();

        // Fork grandchild from child's recaptured snapshot (epoch 1 -> 2).
        let grand_mem = GuestMemory::map_private_file(RAM_BASE, &child_file.0, ram_size).unwrap();
        let grand_mac = derive_unique_fork_mac(child_mac).unwrap();
        let grand_vg = VmGenId::from_snapshot_and_rotate(
            &child_snap,
            &grand_mem,
            4096,
            grand_mac,
            Some(5),
            false,
        )
        .unwrap();
        let grand_snap = grand_vg.snapshot();
        assert_eq!(grand_snap.fork_epoch, 2);
        assert_ne!(grand_snap.gen_id, child_snap.gen_id);
        assert_ne!(grand_snap.gen_id, parent_snap.gen_id);
        assert_ne!(grand_snap.instance_nonce, child_snap.instance_nonce);
        assert_ne!(grand_mac, child_mac);

        // Neither parent nor child snapshot files were mutated by grandchild fork.
        let child_disk_after = std::fs::read(&child_file.0).unwrap();
        let off = (region.gpa - RAM_BASE) as usize;
        assert_eq!(
            &child_disk_after[off..off + VMGENID_DESC_LEN],
            child_page_before.as_slice()
        );
    }

    #[test]
    fn mmio_only_mode_and_validation_reject_invalid_layouts() {
        let mem = GuestMemory::allocate(RAM_BASE, 4 * 1024 * 1024).unwrap();
        let mac = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];
        let parent = VmGenId::new_cold_boot(None, mac, None).unwrap();
        let snap0 = parent.snapshot();
        assert_eq!(snap0.ram_gpa, 0);
        assert_eq!(snap0.ram_size, 0);
        assert_eq!(snap0.flags & VMGENID_FLAG_HAS_RAM_PAGE, 0);

        let child = VmGenId::from_snapshot_and_rotate(&snap0, &mem, 16384, mac, None, true).unwrap();
        let snap1 = child.snapshot();
        assert_eq!(snap1.fork_epoch, 1);
        assert_ne!(snap1.gen_id, snap0.gen_id);
        assert_ne!(snap1.instance_nonce, snap0.instance_nonce);

        let mut mmio_id = [0u8; 16];
        child.mmio_read(0, &mut mmio_id);
        assert_eq!(mmio_id, snap1.gen_id);

        // Fail-closed IRQ backend error propagation.
        let failing_irq = RecordingIrq {
            spis: std::sync::Mutex::new(Vec::new()),
            fail: true,
        };
        assert!(child.notify_guest(&failing_irq).is_err());

        // Non-canonical GPA inside ordinary guest RAM (e.g. KERNEL_GPA) must be rejected.
        let mut bad_gpa = snap1.clone();
        bad_gpa.flags |= VMGENID_FLAG_HAS_RAM_PAGE;
        bad_gpa.ram_gpa = RAM_BASE + 0x0020_0000;
        bad_gpa.ram_size = VMGENID_DEFAULT_REGION_SIZE;
        assert!(
            validate_vmgenid_snapshot(&bad_gpa, RAM_BASE, 4 * 1024 * 1024, 4096, false).is_err()
        );

        // MMIO-only guest snapshot with RAM-backed VMGenID must be rejected.
        let mut mmio_only_ram = bad_gpa.clone();
        mmio_only_ram.ram_gpa = RAM_BASE + 4 * 1024 * 1024 - VMGENID_DEFAULT_REGION_SIZE;
        assert!(
            validate_vmgenid_snapshot(&mmio_only_ram, RAM_BASE, 4 * 1024 * 1024, 4096, true)
                .is_err()
        );
        // Same canonical top-of-RAM layout passes when RAM-backed mode is permitted.
        assert!(
            validate_vmgenid_snapshot(&mmio_only_ram, RAM_BASE, 4 * 1024 * 1024, 4096, false)
                .is_ok()
        );

        // Non-canonical SPI (e.g. SPI 9) must be rejected.
        let mut bad_spi = mmio_only_ram.clone();
        bad_spi.spi = VMGENID_SPI + 1;
        assert!(
            validate_vmgenid_snapshot(&bad_spi, RAM_BASE, 4 * 1024 * 1024, 4096, false).is_err()
        );

        // Semantic flag/epoch mismatches must be rejected.
        let mut bad_forked = mmio_only_ram.clone();
        bad_forked.flags &= !VMGENID_FLAG_FORKED;
        assert!(validate_vmgenid_header(&bad_forked).is_err());

        let mut bad_nonce_flag = mmio_only_ram.clone();
        bad_nonce_flag.flags &= !VMGENID_FLAG_HAS_NONCE;
        assert!(validate_vmgenid_header(&bad_nonce_flag).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_memfd_backing_is_refused_for_ram_backed_rotation() {
        let ram_size = 4 * 1024 * 1024usize;
        let region = plan_vmgenid_ram_region(RAM_BASE, ram_size as u64, RAM_BASE + 0x10_0000, 4096)
            .unwrap();
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let parent = VmGenId::new_cold_boot(Some(region), mac, None).unwrap();
        let snap = parent.snapshot();

        let shared_mem = GuestMemory::try_allocate_shared_memfd(
            RAM_BASE,
            ram_size,
            crate::memory::MemoryMappingOptions::cold_boot(
                kido_vmm::cow_io::IsolationProfile::Standard,
            ),
        )
        .unwrap();
        assert_eq!(shared_mem.backing_kind(), RamBackingKind::SharedMemfd);
        let err = VmGenId::from_snapshot_and_rotate(&snap, &shared_mem, 4096, mac, None, false);
        assert!(err.is_err());
    }
}
