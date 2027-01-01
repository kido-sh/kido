//! Apple DeviceTree (`ADT`) parser, KVM hardware patcher, serializer, and CHRP v2 NVRAM builder.

use crate::boot::{
    EcamLayout, GicVersion, GICC_BASE, GICC_SIZE, GICD_BASE, GICD_SIZE, PL011_BASE, PL011_SIZE,
    PL031_BASE, PL031_SIZE,
};

use super::host_info::Vma2HostInfo;
pub use super::im4p::{validate_os_version_str, validate_uuid_str};
#[cfg(test)]
use super::im4p::VMA2_OS_VERSION_MAX_LEN;
use super::pci::patch_arm_io_pcie;

const ADT_PLACEHOLDER_BIT: u32 = 0x8000_0000;
const ADT_PROP_NAME_LEN: usize = 32;
const ADT_PROP_HEADER_LEN: usize = ADT_PROP_NAME_LEN + 4;
const ADT_MAX_DEPTH: usize = 64;
const ADT_MAX_PROPS_PER_NODE: usize = 4096;
const ADT_MAX_CHILDREN_PER_NODE: usize = 4096;
const ADT_MAX_TOTAL_NODES: usize = 16_384;

const NVRAM_BANK_SIZE: usize = 0x4000;
const NVRAM_MIN_BANK_SIZE: usize = 0x1000;
const NVRAM_MAX_BANK_SIZE: usize = 0x1_0000;
const CHRP_SIG_NVRAM: u8 = 0x5a;
const CHRP_SIG_PARTITION: u8 = 0x70;
const CHRP_BLOCK_BYTES: usize = 16;
const ADLER32_MOD: u32 = 65_521;

pub const VMA2_BOARD_ID: u32 = 0x0000_0020;
pub const VMA2_CHIP_ID: u32 = 0x0000_fe00;
pub const VMA2_SECURITY_DOMAIN: u32 = 1;
const VMA2_DEFAULT_MODEL_NUMBER: &str = "VMA2000";
const VMA2_DEFAULT_REGION_INFO: &str = "LL/A";
const VMA2_DEFAULT_HARDWARE_MODEL: &str = "VMA2MACOSAP";

/// Sealed-System-preserving CSR mask for `--guest-profile=dev-fast`:
/// enables `UNTRUSTED_KEXTS (0x1)`, `UNRESTRICTED_FS (0x2)`, `TASK_FOR_PID (0x4)`,
/// `KERNEL_DEBUGGER (0x8)`, `UNRESTRICTED_DTRACE (0x20)`, and `UNRESTRICTED_NVRAM (0x40)`
/// while keeping `UNAUTHENTICATED_ROOT (0x800)` cleared so sealed APFS System volumes
/// remain intact and read-only. Bit `0x2` (`UNRESTRICTED_FS`) is required on macOS 27 so
/// `launchd` honors Data-volume `disabled*.plist` overrides and XNU allows unsigned ARM64
/// binaries under `amfi_get_out_of_my_way=1`.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub const VMA2_DEV_FAST_SIP: u64 = 0x6f;

/// Kernel boot-args appended by `--guest-profile=dev-fast` to allow unsigned or
/// ad-hoc userland binaries and `task_for_pid` attachment without kernel patches.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub const VMA2_DEV_FAST_BOOT_ARGS: &[&str] = &[
    "amfi_get_out_of_my_way=1",
    "amfi_unrestrict_task_for_pid=1",
];

/// Guest security and CI profile for `--apple-vma2` boots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Vma2GuestProfile {
    /// Default stock macOS behavior with no profile-injected SIP or AMFI overrides.
    #[default]
    Stock,
    /// Fast developer/CI profile: writes `/chosen/asmb/lp-sip0 = 0x6F` (keeping
    /// `CSR_ALLOW_UNAUTHENTICATED_ROOT = 0x800` cleared so the APFS System volume
    /// stays sealed/read-only) and appends AMFI developer boot-args.
    DevFast,
}

impl Vma2GuestProfile {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "stock" => Ok(Self::Stock),
            "dev-fast" => Ok(Self::DevFast),
            other => Err(format!(
                "invalid --guest-profile '{other}' (expected stock|dev-fast)"
            )),
        }
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stock => "stock",
            Self::DevFast => "dev-fast",
        }
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub const fn default_sip(self) -> Option<u64> {
        match self {
            Self::Stock => None,
            Self::DevFast => Some(VMA2_DEV_FAST_SIP),
        }
    }

    /// Appends profile-specific kernel boot-args without duplicating existing keys.
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn apply_boot_args(self, cmdline: &str) -> String {
        match self {
            Self::Stock => cmdline.to_string(),
            Self::DevFast => {
                let mut out = cmdline.trim().to_string();
                for &arg in VMA2_DEV_FAST_BOOT_ARGS {
                    let key = arg.split_once('=').map_or(arg, |(k, _)| k);
                    let present = out.split_whitespace().any(|tok| {
                        tok == arg || tok.split_once('=').is_some_and(|(tk, _)| tk == key)
                    });
                    if !present {
                        if !out.is_empty() {
                            out.push(' ');
                        }
                        out.push_str(arg);
                    }
                }
                out
            }
        }
    }
}

const DEBUG_ACK_TIMEOUT_PS: u64 = 1_000_000_000_000; // 1 second in picoseconds
const DEBUG_ACK_SCALE: u32 = 1;
const DEFAULT_CPU_CLOCK_HZ: u64 = 2_400_000_000;

/// Absent Apple Virtual Platform MMIO nodes detached when running under Linux KVM.
const ABSENT_ARM_IO_NODES: &[&str] = &[
    "aes",
    "avp-ctrr",
    "avp-rtc",
    "avp-sealed-registers",
    "gfx",
    "iosurface-mapper",
    "pl061-buttons",
    "pvpanic",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdtProperty {
    pub name: String,
    pub value: Vec<u8>,
    pub placeholder: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdtNode {
    pub props: Vec<AdtProperty>,
    pub children: Vec<AdtNode>,
}

impl AdtNode {
    pub fn parse(buf: &[u8]) -> Result<Self, String> {
        let mut off = 0usize;
        let mut total_nodes = 0usize;
        let root = Self::parse_rec(buf, &mut off, 0, &mut total_nodes)?;
        if off < buf.len() && buf[off..].iter().any(|&b| b != 0) {
            return Err(format!("non-zero trailing bytes after ADT at {off:#x}"));
        }
        Ok(root)
    }

    fn parse_rec(
        buf: &[u8],
        off: &mut usize,
        depth: usize,
        total_nodes: &mut usize,
    ) -> Result<Self, String> {
        if depth > ADT_MAX_DEPTH {
            return Err(format!("ADT exceeds maximum depth ({ADT_MAX_DEPTH})"));
        }
        *total_nodes += 1;
        if *total_nodes > ADT_MAX_TOTAL_NODES {
            return Err(format!(
                "ADT exceeds maximum node count ({ADT_MAX_TOTAL_NODES})"
            ));
        }
        if off.checked_add(8).is_none_or(|end| end > buf.len()) {
            return Err("truncated ADT node header".to_string());
        }
        let nprops = u32::from_le_bytes(buf[*off..*off + 4].try_into().unwrap()) as usize;
        let nchildren = u32::from_le_bytes(buf[*off + 4..*off + 8].try_into().unwrap()) as usize;
        *off += 8;

        if nprops > ADT_MAX_PROPS_PER_NODE {
            return Err(format!(
                "ADT node property count {nprops} exceeds limit {ADT_MAX_PROPS_PER_NODE}"
            ));
        }
        if nchildren > ADT_MAX_CHILDREN_PER_NODE {
            return Err(format!(
                "ADT node child count {nchildren} exceeds limit {ADT_MAX_CHILDREN_PER_NODE}"
            ));
        }

        let mut props = Vec::with_capacity(nprops.min(256));
        for _ in 0..nprops {
            if off
                .checked_add(ADT_PROP_HEADER_LEN)
                .is_none_or(|end| end > buf.len())
            {
                return Err("truncated ADT property header".to_string());
            }
            let name_raw = &buf[*off..*off + ADT_PROP_NAME_LEN];
            let name_end = name_raw
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(ADT_PROP_NAME_LEN);
            let name = String::from_utf8_lossy(&name_raw[..name_end]).into_owned();
            let raw_size = u32::from_le_bytes(
                buf[*off + ADT_PROP_NAME_LEN..*off + ADT_PROP_HEADER_LEN]
                    .try_into()
                    .unwrap(),
            );
            *off += ADT_PROP_HEADER_LEN;

            let placeholder = (raw_size & ADT_PLACEHOLDER_BIT) != 0;
            let len = (raw_size & !ADT_PLACEHOLDER_BIT) as usize;
            let padded = len
                .checked_add(3)
                .map(|v| v & !3)
                .ok_or_else(|| format!("ADT property '{name}' length overflow"))?;
            if off.checked_add(padded).is_none_or(|end| end > buf.len()) {
                return Err(format!("truncated ADT property '{name}' ({len} bytes)"));
            }
            let value = buf[*off..*off + len].to_vec();
            *off += padded;
            props.push(AdtProperty {
                name,
                value,
                placeholder,
            });
        }

        let mut children = Vec::with_capacity(nchildren.min(64));
        for _ in 0..nchildren {
            children.push(Self::parse_rec(buf, off, depth + 1, total_nodes)?);
        }
        Ok(Self { props, children })
    }

    pub fn serialize(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        self.serialize_rec(&mut out)?;
        Ok(out)
    }

    fn serialize_rec(&self, out: &mut Vec<u8>) -> Result<(), String> {
        let nprops = u32::try_from(self.props.len())
            .map_err(|_| "ADT property count overflows u32".to_string())?;
        let nchildren = u32::try_from(self.children.len())
            .map_err(|_| "ADT child count overflows u32".to_string())?;
        out.extend_from_slice(&nprops.to_le_bytes());
        out.extend_from_slice(&nchildren.to_le_bytes());
        for p in &self.props {
            let nb = p.name.as_bytes();
            if nb.len() >= ADT_PROP_NAME_LEN {
                return Err(format!("ADT property name too long: '{}'", p.name));
            }
            let len_u32 = u32::try_from(p.value.len())
                .map_err(|_| format!("ADT property '{}' length overflows u32", p.name))?;
            if (len_u32 & ADT_PLACEHOLDER_BIT) != 0 {
                return Err(format!(
                    "ADT property '{}' length exceeds 31-bit wire limit",
                    p.name
                ));
            }
            let mut name_buf = [0u8; ADT_PROP_NAME_LEN];
            name_buf[..nb.len()].copy_from_slice(nb);
            out.extend_from_slice(&name_buf);
            let raw_size = len_u32
                | if p.placeholder {
                    ADT_PLACEHOLDER_BIT
                } else {
                    0
                };
            out.extend_from_slice(&raw_size.to_le_bytes());
            out.extend_from_slice(&p.value);
            let pad = (4 - (p.value.len() & 3)) & 3;
            out.resize(out.len() + pad, 0);
        }
        for c in &self.children {
            c.serialize_rec(out)?;
        }
        Ok(())
    }

    pub fn node_name(&self) -> Option<&str> {
        self.props.iter().find(|p| p.name == "name").map(|p| {
            let end = p.value.iter().position(|&b| b == 0).unwrap_or(p.value.len());
            std::str::from_utf8(&p.value[..end]).unwrap_or("")
        })
    }

    /// Resolves iBoot-style placeholder properties: replaces `zeroes/N` alternatives
    /// with N zero bytes and drops unresolved placeholders.
    pub fn resolve_placeholders(&mut self) {
        let mut kept = Vec::with_capacity(self.props.len());
        for p in self.props.drain(..) {
            if !p.placeholder {
                kept.push(p);
                continue;
            }
            let end = p.value.iter().position(|&b| b == 0).unwrap_or(p.value.len());
            let spec = String::from_utf8_lossy(&p.value[..end]);
            let mut resolved = None;
            for alt in spec.split(',') {
                if let Some(arg) = alt.strip_prefix("zeroes/") {
                    let count = if let Some(hex) =
                        arg.strip_prefix("0x").or_else(|| arg.strip_prefix("0X"))
                    {
                        usize::from_str_radix(hex, 16).ok()
                    } else {
                        arg.parse::<usize>().ok()
                    };
                    if let Some(n) = count.filter(|&n| n <= 64 * 1024) {
                        resolved = Some(vec![0u8; n]);
                        break;
                    }
                }
            }
            if let Some(val) = resolved {
                kept.push(AdtProperty {
                    name: p.name,
                    value: val,
                    placeholder: false,
                });
            }
        }
        self.props = kept;
        for c in &mut self.children {
            c.resolve_placeholders();
        }
    }

    pub fn child_mut(&mut self, name: &str) -> Option<&mut AdtNode> {
        self.children.iter_mut().find(|c| c.node_name() == Some(name))
    }

    pub fn ensure_child_mut(&mut self, name: &str) -> &mut AdtNode {
        if let Some(idx) = self.children.iter().position(|c| c.node_name() == Some(name)) {
            return &mut self.children[idx];
        }
        let mut name_val = name.as_bytes().to_vec();
        name_val.push(0);
        self.children.push(AdtNode {
            props: vec![AdtProperty {
                name: "name".to_string(),
                value: name_val,
                placeholder: false,
            }],
            children: Vec::new(),
        });
        self.children.last_mut().unwrap()
    }

    pub fn ensure_path_mut(&mut self, segments: &[&str]) -> &mut AdtNode {
        let mut cur = self;
        for &seg in segments {
            cur = cur.ensure_child_mut(seg);
        }
        cur
    }

    pub fn find_path_mut(&mut self, segments: &[&str]) -> Option<&mut AdtNode> {
        let mut cur = self;
        for &seg in segments {
            cur = cur.child_mut(seg)?;
        }
        Some(cur)
    }

    pub fn detach_child(&mut self, name: &str) -> bool {
        if let Some(idx) = self.children.iter().position(|c| c.node_name() == Some(name)) {
            self.children.remove(idx);
            true
        } else {
            false
        }
    }

    pub fn set_prop(&mut self, name: &str, value: Vec<u8>) {
        if let Some(p) = self.props.iter_mut().find(|p| p.name == name) {
            p.value = value;
            p.placeholder = false;
        } else {
            self.props.push(AdtProperty {
                name: name.to_string(),
                value,
                placeholder: false,
            });
        }
    }

    pub fn set_u32(&mut self, name: &str, v: u32) {
        self.set_prop(name, v.to_le_bytes().to_vec());
    }

    pub fn set_u64(&mut self, name: &str, v: u64) {
        self.set_prop(name, v.to_le_bytes().to_vec());
    }

    pub fn set_u64_pair(&mut self, name: &str, a: u64, b: u64) {
        let mut v = Vec::with_capacity(16);
        v.extend_from_slice(&a.to_le_bytes());
        v.extend_from_slice(&b.to_le_bytes());
        self.set_prop(name, v);
    }

    pub fn remove_prop(&mut self, name: &str) {
        self.props.retain(|p| p.name != name);
    }
}

// ---------------------------------------------------------------------------
// Empty CHRP v2 NVRAM bank
// ---------------------------------------------------------------------------

fn chrp_checksum(hdr: &[u8; 16]) -> u8 {
    let mut sum: u32 = hdr[0] as u32;
    for &b in &hdr[2..16] {
        sum += b as u32;
    }
    while sum > 0xff {
        sum = (sum & 0xff) + (sum >> 8);
    }
    sum as u8
}

fn make_chrp_header(sig: u8, length_bytes: usize, name: &str) -> [u8; 16] {
    debug_assert_eq!(length_bytes % CHRP_BLOCK_BYTES, 0);
    let mut hdr = [0u8; 16];
    hdr[0] = sig;
    let blocks = (length_bytes / CHRP_BLOCK_BYTES) as u16;
    hdr[2..4].copy_from_slice(&blocks.to_le_bytes());
    let nb = name.as_bytes();
    let n = nb.len().min(12);
    hdr[4..4 + n].copy_from_slice(&nb[..n]);
    hdr[1] = chrp_checksum(&hdr);
    hdr
}

fn adler32(data: &[u8]) -> u32 {
    let mut lo: u32 = 1;
    let mut hi: u32 = 0;
    for &b in data {
        lo = (lo + b as u32) % ADLER32_MOD;
        hi = (hi + lo) % ADLER32_MOD;
    }
    (hi << 16) | lo
}

/// Builds a valid empty CHRP v2 NVRAM bank of `bank_size` bytes (`0x1000..=0x10000`,
/// 32-byte aligned) for `/chosen/nvram-proxy-data`.
pub fn build_chrp_v2_nvram(bank_size: usize) -> Result<Vec<u8>, String> {
    if !(NVRAM_MIN_BANK_SIZE..=NVRAM_MAX_BANK_SIZE).contains(&bank_size) || (bank_size & 0x1f) != 0 {
        return Err(format!(
            "invalid CHRP v2 NVRAM bank size {bank_size:#x} (expected 0x1000..=0x10000, 32B aligned)"
        ));
    }
    let common_end = bank_size / 2;
    let mut buf = vec![0u8; bank_size];
    buf[0..16].copy_from_slice(&make_chrp_header(CHRP_SIG_NVRAM, 0x20, "2nvram"));
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // generation = 1
    buf[0x20..0x30].copy_from_slice(&make_chrp_header(
        CHRP_SIG_PARTITION,
        common_end - 0x20,
        "2common",
    ));
    buf[common_end..common_end + 16].copy_from_slice(&make_chrp_header(
        CHRP_SIG_PARTITION,
        bank_size - common_end,
        "2system",
    ));
    let csum = adler32(&buf[20..]);
    buf[16..20].copy_from_slice(&csum.to_le_bytes());
    Ok(buf)
}

/// Builds a valid empty 16 KiB CHRP v2 NVRAM bank for `/chosen/nvram-proxy-data`.
pub fn build_empty_chrp_v2_nvram() -> Vec<u8> {
    build_chrp_v2_nvram(NVRAM_BANK_SIZE).expect("default CHRP v2 bank size is valid")
}

/// Deterministic synthetic hardware identity published in the `vma2` ADT root and `/chosen`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vma2Identity {
    pub serial_number: String,
    pub mlb_serial_number: String,
    pub model_number: String,
    pub region_info: String,
    pub hardware_model: String,
    pub board_id: u32,
    pub chip_id: u32,
    pub ecid: u64,
    pub unique_device_id: [u8; 16],
    pub mac_ethernet0: [u8; 6],
}

impl Vma2Identity {
    /// Derives a deterministic, synthetic `VirtualMac2,1` hardware identity from the guest MAC.
    pub fn deterministic(mac: [u8; 6]) -> Self {
        let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in b"kido-vma2-ecid:" {
            h1 ^= u64::from(b);
            h1 = h1.wrapping_mul(0x0100_0000_01b3);
        }
        for &b in &mac {
            h1 ^= u64::from(b);
            h1 = h1.wrapping_mul(0x0100_0000_01b3);
        }
        let ecid = 0x0000_0100_0000_0000u64 | (h1 & 0x0000_ffff_ffff_ffffu64);

        let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
        for &b in b"kido-vma2-udid:" {
            h2 ^= u64::from(b);
            h2 = h2.wrapping_mul(0x0100_0000_01b3);
        }
        for &b in &ecid.to_le_bytes() {
            h2 ^= u64::from(b);
            h2 = h2.wrapping_mul(0x0100_0000_01b3);
        }
        let mut udid = [0u8; 16];
        udid[0..8].copy_from_slice(&h1.to_le_bytes());
        udid[8..16].copy_from_slice(&h2.to_le_bytes());
        // RFC 4122 version 4 / variant 1 framing.
        udid[6] = (udid[6] & 0x0f) | 0x40;
        udid[8] = (udid[8] & 0x3f) | 0x80;

        Self {
            serial_number: format!("KDVM{:08X}", (ecid & 0xffff_ffff) as u32),
            mlb_serial_number: format!("KDMLB{:012X}", ecid & 0x0000_ffff_ffff_ffff),
            model_number: VMA2_DEFAULT_MODEL_NUMBER.to_string(),
            region_info: VMA2_DEFAULT_REGION_INFO.to_string(),
            hardware_model: VMA2_DEFAULT_HARDWARE_MODEL.to_string(),
            board_id: VMA2_BOARD_ID,
            chip_id: VMA2_CHIP_ID,
            ecid,
            unique_device_id: udid,
            mac_ethernet0: mac,
        }
    }
}

// ---------------------------------------------------------------------------
// KVM DeviceTree patching helpers
// ---------------------------------------------------------------------------

pub struct AdtKvmPatchParams<'a> {
    pub phys_base: u64,
    pub managed_mem: u64,
    pub dram_size: u64,
    pub panic_pa: u64,
    pub panic_size: u64,
    pub fb_pa: u64,
    pub fb_size: u64,
    pub tc_pa: u64,
    pub tc_len: u64,
    pub auxkc_pa: u64,
    pub auxkc_len: u64,
    pub rd_pa: u64,
    pub rd_len: u64,
    pub cpu_mpidrs: &'a [u64],
    pub gic_version: GicVersion,
    pub gicr_base: u64,
    pub gicr_size: u64,
    pub ecam: EcamLayout,
    pub cntfrq_hz: u64,
    pub random_seed: &'a [u8],
    pub sip_config: Option<u64>,
    pub guest_profile: Vma2GuestProfile,
    pub boot_uuid: Option<&'a str>,
    pub preboot_uuid: Option<&'a str>,
    pub os_version: Option<&'a str>,
    pub enable_display_subsystem: bool,
    pub identity: &'a Vma2Identity,
    pub host_info: &'a Vma2HostInfo,
    pub nvram_bank: Option<&'a [u8]>,
    pub nvram_mmio: Option<(u64, u64)>,
    pub vmgenid_mmio: Option<(u64, u64, u32)>,
}

fn cstr_bytes(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

pub fn patch_adt_for_kvm(dt: &mut AdtNode, p: &AdtKvmPatchParams<'_>) -> Result<(), String> {
    let freq_u32 = u32::try_from(p.cntfrq_hz).unwrap_or(u32::MAX);
    dt.set_u32("clock-frequency", freq_u32);
    dt.set_prop("platform-name", b"vma2macos\0".to_vec());
    dt.set_prop("serial-number", cstr_bytes(&p.identity.serial_number));
    dt.set_prop("mlb-serial-number", cstr_bytes(&p.identity.mlb_serial_number));
    dt.set_prop("model-number", cstr_bytes(&p.identity.model_number));
    dt.set_prop("region-info", cstr_bytes(&p.identity.region_info));
    dt.set_prop("hardware-model", cstr_bytes(&p.identity.hardware_model));
    dt.detach_child("port-virtual-1");

    {
        let prod = dt.ensure_path_mut(&["product"]);
        prod.detach_child("util");
        prod.set_prop("product-soc-name", cstr_bytes(&p.host_info.chip_name));
        prod.set_prop("product-name", cstr_bytes(&p.host_info.product_name));
    }
    {
        let defs = dt.ensure_path_mut(&["defaults"]);
        defs.remove_prop("has-xart");
        defs.remove_prop("force-sep-nonce");
        // XNU ARM64 reads /defaults/vmm-present for kern.hv_vmm_present and PE_vmm_present.
        defs.set_u32("vmm-present", 1);
    }
    if let Some(fsp) = dt.find_path_mut(&["filesystems-props"]) {
        fsp.remove_prop("isc_size");
    }

    patch_chosen(dt, p)?;
    patch_memory_nodes(dt, p);
    patch_cpus(dt, p.cpu_mpidrs, p.cntfrq_hz, p.host_info.l2_cache_bytes);
    patch_arm_io(
        dt,
        p.gic_version,
        p.gicr_base,
        p.gicr_size,
        p.ecam,
        p.enable_display_subsystem,
    )?;
    Ok(())
}

fn patch_chosen(dt: &mut AdtNode, p: &AdtKvmPatchParams<'_>) -> Result<(), String> {
    let boot_uuid = match p.boot_uuid {
        Some(u) => Some(validate_uuid_str(u)?),
        None => None,
    };
    let preboot_uuid = match p.preboot_uuid {
        Some(u) => Some(validate_uuid_str(u)?),
        None => None,
    };
    let os_version = match p.os_version {
        Some(v) => Some(validate_os_version_str(v)?),
        None => None,
    };
    let nvram_bank = match p.nvram_bank {
        Some(bank) => {
            if !(NVRAM_MIN_BANK_SIZE..=NVRAM_MAX_BANK_SIZE).contains(&bank.len())
                || (bank.len() & 0x1f) != 0
            {
                return Err(format!(
                    "vma2 NVRAM bank size {:#x} out of valid range",
                    bank.len()
                ));
            }
            bank.to_vec()
        }
        None => build_empty_chrp_v2_nvram(),
    };
    let nvram_size_u32 = nvram_bank.len() as u32;
    {
        let chosen = dt.ensure_path_mut(&["chosen"]);
        chosen.set_u64("dram-base", p.phys_base);
        chosen.set_u64("dram-size", p.dram_size);
        chosen.set_prop("dram-type", cstr_bytes(&p.host_info.dram_type));
        chosen.set_prop("dram-vendor", cstr_bytes(&p.host_info.dram_vendor));
        chosen.set_prop(
            "system-firmware-version",
            cstr_bytes(&p.host_info.firmware_version),
        );
        chosen.set_prop("firmware-version", cstr_bytes(&p.host_info.firmware_version));
        if let Some(ref disp) = p.host_info.display_info {
            chosen.set_prop("kido-display-info", disp.encode_v1().to_vec());
            chosen.set_prop("kido-display-info-v2", disp.encode().to_vec());
        } else {
            chosen.remove_prop("kido-display-info");
            chosen.remove_prop("kido-display-info-v2");
        }
        if let Some(gpu_cores) = p.host_info.gpu_core_count {
            chosen.set_u32("kido-gpu-cores", gpu_cores);
        } else {
            chosen.remove_prop("kido-gpu-cores");
        }
        chosen.set_prop("random-seed", p.random_seed.to_vec());
        chosen.set_u32("board-id", p.identity.board_id);
        chosen.set_u32("chip-id", p.identity.chip_id);
        chosen.set_u32("security-domain", VMA2_SECURITY_DOMAIN);
        chosen.set_u64("unique-chip-id", p.identity.ecid);
        chosen.set_u64("die-id", p.identity.ecid);
        chosen.set_prop("unique-device-id", p.identity.unique_device_id.to_vec());
        chosen.set_prop("mac-address-ethernet0", p.identity.mac_ethernet0.to_vec());
        chosen.set_u32("protected-data-access", 0);
        chosen.set_u32("sepfw-load-at-boot", 0);
        chosen.set_u32("embedded-panic-log-size", p.panic_size as u32);
        chosen.set_prop("nvram-proxy-data", nvram_bank);
        chosen.set_u32("nvram-bank-size", nvram_size_u32);
        chosen.set_u32("nvram-bank-count", 1);
        chosen.set_u32("nvram-current-bank", 0);
        chosen.set_u32("nvram-total-size", nvram_size_u32);
        if let Some((mmio_base, mmio_size)) = p.nvram_mmio {
            chosen.set_u64_pair("kido-nvram-mmio", mmio_base, mmio_size);
        } else {
            chosen.remove_prop("kido-nvram-mmio");
        }
        if let Some((vg_base, vg_size, vg_intid)) = p.vmgenid_mmio {
            chosen.set_u64_pair("kido-vmgenid-mmio", vg_base, vg_size);
            chosen.set_u32("kido-vmgenid-irq", vg_intid);
        } else {
            chosen.remove_prop("kido-vmgenid-mmio");
            chosen.remove_prop("kido-vmgenid-irq");
        }
        let effective_boot_uuid = boot_uuid.as_deref().or(preboot_uuid.as_deref());
        let effective_preboot_uuid = preboot_uuid.as_deref().or(boot_uuid.as_deref());
        if let Some(uuid) = effective_boot_uuid {
            chosen.set_prop("boot-uuid", cstr_bytes(uuid));
        }
        if let Some(uuid) = effective_preboot_uuid {
            chosen.set_prop("apfs-preboot-uuid", cstr_bytes(uuid));
        }
        if p.rd_len > 0 {
            chosen.set_u64("boot-ramdmg-size", p.rd_len);
            chosen.set_u64_pair("boot-ramdmg-extents", p.rd_pa, p.rd_len);
        }
    }
    if let Some(ver) = os_version {
        dt.ensure_path_mut(&["chosen", "manifest-properties"])
            .set_prop("love", ver.as_bytes().to_vec());
        // Select Reduced Security Local Policy so AppleImage4 evaluates
        // global Cryptex1 tickets without disabling SIP (/chosen/asmb/lp-sip0).
        dt.ensure_path_mut(&["chosen", "asmb"])
            .set_u32("lp-smb0", 1);
    }
    {
        let mt = dt.ensure_path_mut(&["chosen", "machine-timeouts"]);
        mt.set_u64("debug-ack", DEBUG_ACK_TIMEOUT_PS);
        mt.set_u32("debug-ack-scale", DEBUG_ACK_SCALE);
    }
    if let Some(sip) = p.sip_config.or_else(|| p.guest_profile.default_sip()) {
        dt.ensure_path_mut(&["chosen", "asmb"])
            .set_u64("lp-sip0", sip);
    }
    {
        let mm = dt.ensure_path_mut(&["chosen", "memory-map"]);
        if p.tc_len > 0 {
            mm.set_u64_pair("TrustCache", p.tc_pa, p.tc_len);
        }
        if p.auxkc_len > 0 {
            mm.set_u64_pair("AuxKC", p.auxkc_pa, p.auxkc_len);
            mm.set_u64_pair("AuxKC-mach_header", p.auxkc_pa, 0x4000);
        }
        if p.rd_len > 0 {
            mm.set_u64_pair("RAMDisk", p.rd_pa, p.rd_len);
        }
        mm.set_u64_pair("Framebuffer", p.fb_pa, p.fb_size);
    }
    Ok(())
}

fn patch_memory_nodes(dt: &mut AdtNode, p: &AdtKvmPatchParams<'_>) {
    dt.ensure_path_mut(&["memory"])
        .set_u64_pair("reg", p.phys_base, p.managed_mem);
    dt.ensure_path_mut(&["pram"])
        .set_u64_pair("reg", p.panic_pa, p.panic_size);
}

fn patch_cpus(dt: &mut AdtNode, cpu_mpidrs: &[u64], cntfrq_hz: u64, l2_cache_bytes: Option<u32>) {
    let num_cpus = cpu_mpidrs.len().max(1);
    let Some(cpus) = dt.find_path_mut(&["cpus"]) else {
        return;
    };
    cpus.children.retain(|c| {
        let Some(nm) = c.node_name() else {
            return true;
        };
        if let Some(rest) = nm.strip_prefix("cpu") {
            if let Ok(idx) = rest.parse::<usize>() {
                return idx < num_cpus;
            }
        }
        true
    });
    for (idx, &mpidr) in cpu_mpidrs.iter().enumerate() {
        let name = format!("cpu{idx}");
        if let Some(cpu) = cpus.child_mut(&name) {
            let aff = (mpidr & 0x00ff_ffff) as u32;
            cpu.set_u32("reg", aff);
            cpu.set_u32("cpu-id", idx as u32);
            cpu.set_u64("timebase-frequency", cntfrq_hz);
            cpu.set_u64("fixed-frequency", cntfrq_hz);
            cpu.set_u64("clock-frequency", cntfrq_hz.max(DEFAULT_CPU_CLOCK_HZ));
            if let Some(l2_bytes) = l2_cache_bytes {
                cpu.set_u32("l2-cache-size", l2_bytes);
            }
            let state = if idx == 0 {
                b"running\0".to_vec()
            } else {
                b"waiting\0".to_vec()
            };
            cpu.set_prop("state", state);
        }
    }
}

fn patch_arm_io(
    dt: &mut AdtNode,
    gic_version: GicVersion,
    gicr_base: u64,
    gicr_size: u64,
    ecam: EcamLayout,
    enable_display_subsystem: bool,
) -> Result<(), String> {
    let Some(arm_io) = dt.find_path_mut(&["arm-io"]) else {
        return Err("vma2 ADT missing /arm-io node".to_string());
    };
    // XNU PE_arm_get_soc_base_phys() returns ranges[1] and treats 0 as a missing SoC,
    // so anchor arm-io at GICD_BASE and express child reg properties as relative offsets.
    let arm_io_base = GICD_BASE;
    let rel = |pa: u64| -> Result<u64, String> {
        pa.checked_sub(arm_io_base)
            .ok_or_else(|| format!("MMIO address {pa:#x} below arm-io base {arm_io_base:#x}"))
    };

    if let Some(gic) = arm_io.child_mut("gic") {
        let mut reg = Vec::with_capacity(48);
        match gic_version {
            GicVersion::V3 => {
                reg.extend_from_slice(&rel(GICD_BASE)?.to_le_bytes());
                reg.extend_from_slice(&GICD_SIZE.to_le_bytes());
                reg.extend_from_slice(&rel(gicr_base)?.to_le_bytes());
                reg.extend_from_slice(&gicr_size.to_le_bytes());
            }
            GicVersion::V2 => {
                gic.set_prop("compatible", b"ARM,gicv2\0".to_vec());
                reg.extend_from_slice(&rel(GICD_BASE)?.to_le_bytes());
                reg.extend_from_slice(&GICD_SIZE.to_le_bytes());
                reg.extend_from_slice(&rel(GICC_BASE)?.to_le_bytes());
                reg.extend_from_slice(&GICC_SIZE.to_le_bytes());
            }
        }
        gic.set_prop("reg", reg);
    }
    if let Some(uart0) = arm_io.child_mut("uart0") {
        uart0.set_u64_pair("reg", rel(PL011_BASE)?, PL011_SIZE);
    }
    if let Some(rtc) = arm_io.child_mut("pl031-rtc") {
        rtc.set_u64_pair("reg", rel(PL031_BASE)?, PL031_SIZE);
    }
    patch_arm_io_pcie(arm_io, ecam)?;
    for absent in ABSENT_ARM_IO_NODES {
        arm_io.detach_child(absent);
    }
    if enable_display_subsystem {
        // IOMobileFramebuffer.framework counts /arm-io children with
        // device_type == "display-subsystem" before matching framebuffer services.
        let disp0 = arm_io.ensure_child_mut("disp0");
        disp0.set_prop("device_type", b"display-subsystem\0".to_vec());
        disp0.set_prop("compatible", b"kido,virtio-display\0".to_vec());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adt_roundtrip_and_placeholder_resolution() {
        let mut root = AdtNode {
            props: vec![
                AdtProperty {
                    name: "name".to_string(),
                    value: b"device-tree\0".to_vec(),
                    placeholder: false,
                },
                AdtProperty {
                    name: "serial-number".to_string(),
                    value: b"syscfg/SrNm/0x20,zeroes/0x20\0".to_vec(),
                    placeholder: true,
                },
                AdtProperty {
                    name: "country-of-origin".to_string(),
                    value: b"syscfg/Coor\0".to_vec(),
                    placeholder: true,
                },
            ],
            children: vec![AdtNode {
                props: vec![AdtProperty {
                    name: "name".to_string(),
                    value: b"chosen\0".to_vec(),
                    placeholder: false,
                }],
                children: vec![],
            }],
        };

        let bytes = root.serialize().unwrap();
        let mut parsed = AdtNode::parse(&bytes).unwrap();
        assert_eq!(parsed, root);

        parsed.resolve_placeholders();
        assert_eq!(parsed.props.len(), 2);
        let sn = parsed
            .props
            .iter()
            .find(|p| p.name == "serial-number")
            .unwrap();
        assert!(!sn.placeholder);
        assert_eq!(sn.value, vec![0u8; 0x20]);
        assert!(parsed.props.iter().all(|p| p.name != "country-of-origin"));

        root.resolve_placeholders();
        assert_eq!(parsed, root);
    }

    #[test]
    fn adt_rejects_excessive_property_counts() {
        let mut bad = Vec::new();
        bad.extend_from_slice(&((ADT_MAX_PROPS_PER_NODE as u32) + 1).to_le_bytes());
        bad.extend_from_slice(&0u32.to_le_bytes());
        assert!(AdtNode::parse(&bad).is_err());
    }

    #[test]
    fn chrp_v2_nvram_has_valid_header_and_adler32() {
        let bank = build_empty_chrp_v2_nvram();
        assert_eq!(bank.len(), NVRAM_BANK_SIZE);
        assert_eq!(bank[0], CHRP_SIG_NVRAM);
        assert_eq!(&bank[4..10], b"2nvram");
        let stored_adler = u32::from_le_bytes(bank[16..20].try_into().unwrap());
        assert_eq!(stored_adler, adler32(&bank[20..]));
    }

    #[test]
    fn arm_io_disp0_display_subsystem_node_is_gated_by_flag() {
        let make_dt = || AdtNode {
            props: vec![AdtProperty {
                name: "name".to_string(),
                value: b"device-tree\0".to_vec(),
                placeholder: false,
            }],
            children: vec![AdtNode {
                props: vec![AdtProperty {
                    name: "name".to_string(),
                    value: b"arm-io\0".to_vec(),
                    placeholder: false,
                }],
                children: vec![],
            }],
        };
        let ecam = EcamLayout {
            base: 0x40_1000_0000,
            size: 0x1000_0000,
            max_bus: 255,
            mmio64_base: 0x80_0000_0000,
            mmio64_size: 0x40_0000_0000,
        };

        let mut dt_off = make_dt();
        patch_arm_io(&mut dt_off, GicVersion::V3, 0x080a_0000, 0x00f6_0000, ecam, false).unwrap();
        assert!(dt_off.find_path_mut(&["arm-io", "disp0"]).is_none());

        let mut dt_on = make_dt();
        patch_arm_io(&mut dt_on, GicVersion::V3, 0x080a_0000, 0x00f6_0000, ecam, true).unwrap();
        let disp0 = dt_on.find_path_mut(&["arm-io", "disp0"]).unwrap();
        let dt_prop = disp0.props.iter().find(|p| p.name == "device_type").unwrap();
        assert_eq!(dt_prop.value, b"display-subsystem\0");
    }

    #[test]
    fn identity_and_persistent_nvram_properties_are_populated_in_adt() {
        let id = Vma2Identity::deterministic([0x02, 0xdc, 0x72, 0x00, 0x00, 0x01]);
        assert_eq!(id, Vma2Identity::deterministic([0x02, 0xdc, 0x72, 0x00, 0x00, 0x01]));
        assert!(id.serial_number.starts_with("KDVM"));
        assert_eq!(id.serial_number.len(), 12);
        assert_ne!(id.ecid, 0);
        assert_eq!(id.unique_device_id[6] >> 4, 4);

        let bank64 = build_chrp_v2_nvram(0x1_0000).unwrap();
        assert_eq!(bank64.len(), 0x1_0000);
        assert_eq!(
            u32::from_le_bytes(bank64[16..20].try_into().unwrap()),
            adler32(&bank64[20..])
        );

        let mut dt = AdtNode {
            props: vec![AdtProperty {
                name: "name".to_string(),
                value: b"device-tree\0".to_vec(),
                placeholder: false,
            }],
            children: vec![AdtNode {
                props: vec![AdtProperty {
                    name: "name".to_string(),
                    value: b"arm-io\0".to_vec(),
                    placeholder: false,
                }],
                children: vec![],
            }],
        };
        let ecam = EcamLayout {
            base: 0x40_1000_0000,
            size: 0x1000_0000,
            max_bus: 255,
            mmio64_base: 0x80_0000_0000,
            mmio64_size: 0x40_0000_0000,
        };
        let seed = [0x42u8; 32];
        let host_info = Vma2HostInfo {
            chip_name: "Test SoC".to_string(),
            product_name: "Kido Virtual Mac (Test Board)".to_string(),
            dram_type: "LPDDR5".to_string(),
            dram_vendor: "TestVendor".to_string(),
            firmware_version: "Kido VMA2 1.0".to_string(),
            l2_cache_bytes: Some(512 * 1024),
            gpu_core_count: Some(10),
            display_info: None,
            ..Vma2HostInfo::default()
        };
        patch_adt_for_kvm(
            &mut dt,
            &AdtKvmPatchParams {
                phys_base: 0x4000_0000,
                managed_mem: 0x4000_0000,
                dram_size: 0x4010_0000,
                panic_pa: 0x8000_0000,
                panic_size: 0x10_0000,
                fb_pa: 0x8010_0000,
                fb_size: 0x80_0000,
                tc_pa: 0,
                tc_len: 0,
                auxkc_pa: 0x4020_0000,
                auxkc_len: 0x2_4000,
                rd_pa: 0,
                rd_len: 0,
                cpu_mpidrs: &[0],
                gic_version: GicVersion::V3,
                gicr_base: 0x080a_0000,
                gicr_size: 0x00f6_0000,
                ecam,
                cntfrq_hz: 24_000_000,
                random_seed: &seed,
                sip_config: None,
                guest_profile: Vma2GuestProfile::Stock,
                boot_uuid: None,
                preboot_uuid: None,
                os_version: None,
                enable_display_subsystem: false,
                identity: &id,
                host_info: &host_info,
                nvram_bank: Some(&bank64),
                nvram_mmio: Some((0x0904_0000, 0x0002_0000)),
                vmgenid_mmio: None,
            },
        )
        .unwrap();

        let root_prop = |name: &str| {
            dt.props
                .iter()
                .find(|p| p.name == name)
                .map(|p| p.value.clone())
        };
        assert_eq!(root_prop("serial-number"), Some(cstr_bytes(&id.serial_number)));
        assert_eq!(root_prop("model-number"), Some(b"VMA2000\0".to_vec()));
        assert_eq!(root_prop("region-info"), Some(b"LL/A\0".to_vec()));
        assert_eq!(root_prop("hardware-model"), Some(b"VMA2MACOSAP\0".to_vec()));

        let prod = dt.find_path_mut(&["product"]).unwrap();
        assert_eq!(
            prod.props.iter().find(|p| p.name == "product-soc-name").map(|p| p.value.clone()),
            Some(b"Test SoC\0".to_vec())
        );
        assert_eq!(
            prod.props.iter().find(|p| p.name == "product-name").map(|p| p.value.clone()),
            Some(b"Kido Virtual Mac (Test Board)\0".to_vec())
        );

        let chosen = dt.find_path_mut(&["chosen"]).unwrap();
        let chosen_prop = |name: &str| {
            chosen
                .props
                .iter()
                .find(|p| p.name == name)
                .map(|p| p.value.clone())
        };
        assert_eq!(chosen_prop("dram-type"), Some(b"LPDDR5\0".to_vec()));
        assert_eq!(chosen_prop("dram-vendor"), Some(b"TestVendor\0".to_vec()));
        assert_eq!(
            chosen_prop("system-firmware-version"),
            Some(b"Kido VMA2 1.0\0".to_vec())
        );
        assert_eq!(
            chosen_prop("kido-gpu-cores"),
            Some(10u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            chosen_prop("board-id"),
            Some(VMA2_BOARD_ID.to_le_bytes().to_vec())
        );
        assert_eq!(
            chosen_prop("unique-chip-id"),
            Some(id.ecid.to_le_bytes().to_vec())
        );
        assert_eq!(
            chosen_prop("nvram-bank-size"),
            Some((0x1_0000u32).to_le_bytes().to_vec())
        );
        assert_eq!(chosen_prop("nvram-proxy-data").unwrap().len(), 0x1_0000);
        let mmio_prop = chosen_prop("kido-nvram-mmio").unwrap();
        assert_eq!(u64::from_le_bytes(mmio_prop[0..8].try_into().unwrap()), 0x0904_0000);
        assert_eq!(u64::from_le_bytes(mmio_prop[8..16].try_into().unwrap()), 0x0002_0000);

        let mm = dt.find_path_mut(&["chosen", "memory-map"]).unwrap();
        let aux = mm.props.iter().find(|p| p.name == "AuxKC").unwrap();
        assert_eq!(u64::from_le_bytes(aux.value[0..8].try_into().unwrap()), 0x4020_0000);
        assert_eq!(u64::from_le_bytes(aux.value[8..16].try_into().unwrap()), 0x2_4000);
        let aux_mh = mm.props.iter().find(|p| p.name == "AuxKC-mach_header").unwrap();
        assert_eq!(u64::from_le_bytes(aux_mh.value[0..8].try_into().unwrap()), 0x4020_0000);
        assert_eq!(u64::from_le_bytes(aux_mh.value[8..16].try_into().unwrap()), 0x4000);
    }

    #[test]
    fn guest_profile_dev_fast_sets_sealed_root_sip_and_amfi_boot_args() {
        assert_eq!(Vma2GuestProfile::parse("stock").unwrap(), Vma2GuestProfile::Stock);
        assert_eq!(Vma2GuestProfile::parse("dev-fast").unwrap(), Vma2GuestProfile::DevFast);
        assert!(Vma2GuestProfile::parse("invalid").is_err());

        // 0x6F keeps CSR_ALLOW_UNAUTHENTICATED_ROOT (0x800) OFF while setting
        // CSR_ALLOW_UNRESTRICTED_FS (0x2) and CSR_ALLOW_KERNEL_DEBUGGER (0x8).
        assert_eq!(Vma2GuestProfile::Stock.default_sip(), None);
        assert_eq!(Vma2GuestProfile::DevFast.default_sip(), Some(0x6f));
        assert_ne!(VMA2_DEV_FAST_SIP & 0x2, 0);
        assert_eq!(VMA2_DEV_FAST_SIP & 0x800, 0);
        assert_ne!(VMA2_DEV_FAST_SIP & 0x8, 0);

        assert_eq!(
            Vma2GuestProfile::Stock.apply_boot_args("serial=3 -v"),
            "serial=3 -v"
        );
        assert_eq!(
            Vma2GuestProfile::DevFast.apply_boot_args("serial=3 -v"),
            "serial=3 -v amfi_get_out_of_my_way=1 amfi_unrestrict_task_for_pid=1"
        );
        assert_eq!(
            Vma2GuestProfile::DevFast.apply_boot_args(""),
            "amfi_get_out_of_my_way=1 amfi_unrestrict_task_for_pid=1"
        );
        // Existing explicit AMFI keys are preserved without duplication.
        assert_eq!(
            Vma2GuestProfile::DevFast.apply_boot_args("serial=3 amfi_get_out_of_my_way=0"),
            "serial=3 amfi_get_out_of_my_way=0 amfi_unrestrict_task_for_pid=1"
        );

        let make_dt = || AdtNode {
            props: vec![AdtProperty {
                name: "name".to_string(),
                value: b"device-tree\0".to_vec(),
                placeholder: false,
            }],
            children: vec![AdtNode {
                props: vec![AdtProperty {
                    name: "name".to_string(),
                    value: b"arm-io\0".to_vec(),
                    placeholder: false,
                }],
                children: vec![],
            }],
        };
        let ecam = EcamLayout {
            base: 0x40_1000_0000,
            size: 0x1000_0000,
            max_bus: 255,
            mmio64_base: 0x80_0000_0000,
            mmio64_size: 0x40_0000_0000,
        };
        let seed = [0x11u8; 32];
        let id = Vma2Identity::deterministic([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let host_info = Vma2HostInfo::default();

        let mut dt_dev = make_dt();
        patch_adt_for_kvm(
            &mut dt_dev,
            &AdtKvmPatchParams {
                phys_base: 0x4000_0000,
                managed_mem: 0x4000_0000,
                dram_size: 0x4010_0000,
                panic_pa: 0x8000_0000,
                panic_size: 0x10_0000,
                fb_pa: 0x8010_0000,
                fb_size: 0x80_0000,
                tc_pa: 0,
                tc_len: 0,
                auxkc_pa: 0,
                auxkc_len: 0,
                rd_pa: 0,
                rd_len: 0,
                cpu_mpidrs: &[0],
                gic_version: GicVersion::V3,
                gicr_base: 0x080a_0000,
                gicr_size: 0x00f6_0000,
                ecam,
                cntfrq_hz: 24_000_000,
                random_seed: &seed,
                sip_config: None,
                guest_profile: Vma2GuestProfile::DevFast,
                boot_uuid: None,
                preboot_uuid: None,
                os_version: None,
                enable_display_subsystem: false,
                identity: &id,
                host_info: &host_info,
                nvram_bank: None,
                nvram_mmio: None,
                vmgenid_mmio: None,
            },
        )
        .unwrap();
        let asmb = dt_dev.find_path_mut(&["chosen", "asmb"]).unwrap();
        let lp_sip0 = asmb.props.iter().find(|p| p.name == "lp-sip0").unwrap();
        assert_eq!(
            u64::from_le_bytes(lp_sip0.value.as_slice().try_into().unwrap()),
            VMA2_DEV_FAST_SIP
        );

        // Explicit sip_config overrides guest_profile default.
        let mut dt_override = make_dt();
        patch_adt_for_kvm(
            &mut dt_override,
            &AdtKvmPatchParams {
                phys_base: 0x4000_0000,
                managed_mem: 0x4000_0000,
                dram_size: 0x4010_0000,
                panic_pa: 0x8000_0000,
                panic_size: 0x10_0000,
                fb_pa: 0x8010_0000,
                fb_size: 0x80_0000,
                tc_pa: 0,
                tc_len: 0,
                auxkc_pa: 0,
                auxkc_len: 0,
                rd_pa: 0,
                rd_len: 0,
                cpu_mpidrs: &[0],
                gic_version: GicVersion::V3,
                gicr_base: 0x080a_0000,
                gicr_size: 0x00f6_0000,
                ecam,
                cntfrq_hz: 24_000_000,
                random_seed: &seed,
                sip_config: Some(0x0),
                guest_profile: Vma2GuestProfile::DevFast,
                boot_uuid: None,
                preboot_uuid: None,
                os_version: None,
                enable_display_subsystem: false,
                identity: &id,
                host_info: &host_info,
                nvram_bank: None,
                nvram_mmio: None,
                vmgenid_mmio: None,
            },
        )
        .unwrap();
        let asmb_ov = dt_override.find_path_mut(&["chosen", "asmb"]).unwrap();
        let lp_sip0_ov = asmb_ov.props.iter().find(|p| p.name == "lp-sip0").unwrap();
        assert_eq!(
            u64::from_le_bytes(lp_sip0_ov.value.as_slice().try_into().unwrap()),
            0x0
        );
    }

    fn make_cryptex1_test_dt() -> AdtNode {
        AdtNode {
            props: vec![AdtProperty {
                name: "name".to_string(),
                value: b"device-tree\0".to_vec(),
                placeholder: false,
            }],
            children: vec![AdtNode {
                props: vec![AdtProperty {
                    name: "name".to_string(),
                    value: b"arm-io\0".to_vec(),
                    placeholder: false,
                }],
                children: vec![],
            }],
        }
    }

    fn make_cryptex1_test_params<'a>(
        ecam: EcamLayout,
        seed: &'a [u8; 32],
        id: &'a Vma2Identity,
        host_info: &'a Vma2HostInfo,
        boot_uuid: Option<&'a str>,
        preboot_uuid: Option<&'a str>,
        os_version: Option<&'a str>,
    ) -> AdtKvmPatchParams<'a> {
        AdtKvmPatchParams {
            phys_base: 0x4000_0000,
            managed_mem: 0x4000_0000,
            dram_size: 0x4010_0000,
            panic_pa: 0x8000_0000,
            panic_size: 0x10_0000,
            fb_pa: 0x8010_0000,
            fb_size: 0x80_0000,
            tc_pa: 0,
            tc_len: 0,
            auxkc_pa: 0,
            auxkc_len: 0,
            rd_pa: 0,
            rd_len: 0,
            cpu_mpidrs: &[0],
            gic_version: GicVersion::V3,
            gicr_base: 0x080a_0000,
            gicr_size: 0x00f6_0000,
            ecam,
            cntfrq_hz: 24_000_000,
            random_seed: seed,
            sip_config: Some(0x0),
            guest_profile: Vma2GuestProfile::Stock,
            boot_uuid,
            preboot_uuid,
            os_version,
            enable_display_subsystem: false,
            identity: id,
            host_info,
            nvram_bank: None,
            nvram_mmio: None,
            vmgenid_mmio: None,
        }
    }

    fn cryptex1_test_ecam() -> EcamLayout {
        EcamLayout {
            base: 0x40_1000_0000,
            size: 0x1000_0000,
            max_bus: 255,
            mmio64_base: 0x80_0000_0000,
            mmio64_size: 0x40_0000_0000,
        }
    }

    #[test]
    fn cryptex1_adt_default_sets_security_domain_only() {
        let ecam = cryptex1_test_ecam();
        let seed = [0x33u8; 32];
        let id = Vma2Identity::deterministic([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);
        let host_info = Vma2HostInfo::default();

        let mut dt = make_cryptex1_test_dt();
        patch_adt_for_kvm(
            &mut dt,
            &make_cryptex1_test_params(ecam, &seed, &id, &host_info, None, None, None),
        )
        .unwrap();
        let wire = dt.serialize().unwrap();
        let mut parsed = AdtNode::parse(&wire).unwrap();
        {
            let chosen = parsed.find_path_mut(&["chosen"]).unwrap();
            let sdom = chosen
                .props
                .iter()
                .find(|p| p.name == "security-domain")
                .unwrap();
            assert_eq!(sdom.value, 1u32.to_le_bytes());
            assert!(chosen.props.iter().all(|p| p.name != "boot-uuid"));
            assert!(chosen.props.iter().all(|p| p.name != "apfs-preboot-uuid"));
        }
        assert!(parsed
            .find_path_mut(&["chosen", "manifest-properties"])
            .is_none());
    }

    #[test]
    fn cryptex1_adt_pairs_boot_and_preboot_uuids_and_writes_love() {
        let ecam = cryptex1_test_ecam();
        let seed = [0x33u8; 32];
        let id = Vma2Identity::deterministic([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);
        let host_info = Vma2HostInfo::default();

        let mut dt_full = make_cryptex1_test_dt();
        patch_adt_for_kvm(
            &mut dt_full,
            &make_cryptex1_test_params(
                ecam,
                &seed,
                &id,
                &host_info,
                Some("12345678-1234-4321-8765-123456789abc"),
                None,
                Some("26.3.91.0.0,0"),
            ),
        )
        .unwrap();
        let wire_full = dt_full.serialize().unwrap();
        let mut parsed_full = AdtNode::parse(&wire_full).unwrap();
        {
            let chosen = parsed_full.find_path_mut(&["chosen"]).unwrap();
            let sdom = chosen
                .props
                .iter()
                .find(|p| p.name == "security-domain")
                .unwrap();
            assert_eq!(sdom.value, [1, 0, 0, 0]);
            let want_uuid = b"12345678-1234-4321-8765-123456789ABC\0";
            assert_eq!(want_uuid.len(), 37);
            assert_eq!(
                chosen
                    .props
                    .iter()
                    .find(|p| p.name == "boot-uuid")
                    .unwrap()
                    .value,
                want_uuid
            );
            assert_eq!(
                chosen
                    .props
                    .iter()
                    .find(|p| p.name == "apfs-preboot-uuid")
                    .unwrap()
                    .value,
                want_uuid
            );
        }
        let mp = parsed_full
            .find_path_mut(&["chosen", "manifest-properties"])
            .unwrap();
        let love = mp.props.iter().find(|p| p.name == "love").unwrap();
        assert_eq!(love.value, b"26.3.91.0.0,0");
        assert!(!love.value.contains(&0));

        // Preboot UUID alone mirrors to boot-uuid; distinct UUIDs stay separate.
        let mut dt_preboot_only = make_cryptex1_test_dt();
        patch_adt_for_kvm(
            &mut dt_preboot_only,
            &make_cryptex1_test_params(
                ecam,
                &seed,
                &id,
                &host_info,
                None,
                Some("11111111-2222-3333-4444-555555555555"),
                None,
            ),
        )
        .unwrap();
        let chosen = dt_preboot_only.find_path_mut(&["chosen"]).unwrap();
        assert_eq!(
            chosen
                .props
                .iter()
                .find(|p| p.name == "boot-uuid")
                .unwrap()
                .value,
            b"11111111-2222-3333-4444-555555555555\0"
        );
        assert_eq!(
            chosen
                .props
                .iter()
                .find(|p| p.name == "apfs-preboot-uuid")
                .unwrap()
                .value,
            b"11111111-2222-3333-4444-555555555555\0"
        );

        let mut dt_split = make_cryptex1_test_dt();
        patch_adt_for_kvm(
            &mut dt_split,
            &make_cryptex1_test_params(
                ecam,
                &seed,
                &id,
                &host_info,
                Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                Some("11111111-2222-3333-4444-555555555555"),
                None,
            ),
        )
        .unwrap();
        let chosen_split = dt_split.find_path_mut(&["chosen"]).unwrap();
        assert_eq!(
            chosen_split
                .props
                .iter()
                .find(|p| p.name == "boot-uuid")
                .unwrap()
                .value,
            b"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE\0"
        );
        assert_eq!(
            chosen_split
                .props
                .iter()
                .find(|p| p.name == "apfs-preboot-uuid")
                .unwrap()
                .value,
            b"11111111-2222-3333-4444-555555555555\0"
        );
    }

    #[test]
    fn cryptex1_adt_preserves_preexisting_manifest_properties_and_updates_love() {
        let ecam = cryptex1_test_ecam();
        let seed = [0x33u8; 32];
        let id = Vma2Identity::deterministic([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);
        let host_info = Vma2HostInfo::default();

        let make_dt_with_mp = || {
            let mut dt = make_cryptex1_test_dt();
            let mp = dt.ensure_path_mut(&["chosen", "manifest-properties"]);
            mp.set_prop("existing-prop", b"keep-me\0".to_vec());
            mp.set_prop("love", b"old-version".to_vec());
            dt
        };

        // Updating with os_version overwrites `love` without dropping sibling properties.
        let mut dt_updated = make_dt_with_mp();
        patch_adt_for_kvm(
            &mut dt_updated,
            &make_cryptex1_test_params(
                ecam,
                &seed,
                &id,
                &host_info,
                None,
                None,
                Some("26.3.91.0.0,0"),
            ),
        )
        .unwrap();
        let wire = dt_updated.serialize().unwrap();
        let mut parsed = AdtNode::parse(&wire).unwrap();
        let mp = parsed
            .find_path_mut(&["chosen", "manifest-properties"])
            .unwrap();
        assert_eq!(
            mp.props
                .iter()
                .find(|p| p.name == "existing-prop")
                .unwrap()
                .value,
            b"keep-me\0"
        );
        assert_eq!(
            mp.props.iter().find(|p| p.name == "love").unwrap().value,
            b"26.3.91.0.0,0"
        );
        let asmb = parsed.find_path_mut(&["chosen", "asmb"]).unwrap();
        assert_eq!(
            asmb.props.iter().find(|p| p.name == "lp-smb0").unwrap().value,
            1u32.to_le_bytes()
        );

        // Patching with os_version = None leaves pre-existing manifest-properties untouched.
        let mut dt_untouched = make_dt_with_mp();
        patch_adt_for_kvm(
            &mut dt_untouched,
            &make_cryptex1_test_params(ecam, &seed, &id, &host_info, None, None, None),
        )
        .unwrap();
        if let Some(asmb2) = dt_untouched.find_path_mut(&["chosen", "asmb"]) {
            assert!(asmb2.props.iter().all(|p| p.name != "lp-smb0"));
        }
        let mp2 = dt_untouched
            .find_path_mut(&["chosen", "manifest-properties"])
            .unwrap();
        assert_eq!(
            mp2.props
                .iter()
                .find(|p| p.name == "existing-prop")
                .unwrap()
                .value,
            b"keep-me\0"
        );
        assert_eq!(
            mp2.props.iter().find(|p| p.name == "love").unwrap().value,
            b"old-version"
        );
    }

    #[test]
    fn cryptex1_adt_rejects_invalid_uuid_and_os_version() {
        let ecam = cryptex1_test_ecam();
        let seed = [0x33u8; 32];
        let id = Vma2Identity::deterministic([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);
        let host_info = Vma2HostInfo::default();

        for bad_uuid in [
            "",
            "not-a-uuid",
            "00000000-0000-0000-0000-000000000000",
            "12345678-1234-4321-8765-123456789ABG",
            "12345678_1234-4321-8765-123456789ABC",
            "12345678-1234-4321-8765-123456789ABC\0",
        ] {
            assert!(
                validate_uuid_str(bad_uuid).is_err(),
                "expected err for {bad_uuid:?}"
            );
            let mut dt_err = make_cryptex1_test_dt();
            assert!(patch_adt_for_kvm(
                &mut dt_err,
                &make_cryptex1_test_params(
                    ecam,
                    &seed,
                    &id,
                    &host_info,
                    Some(bad_uuid),
                    None,
                    None
                ),
            )
            .is_err());
            let mut dt_err2 = make_cryptex1_test_dt();
            assert!(patch_adt_for_kvm(
                &mut dt_err2,
                &make_cryptex1_test_params(
                    ecam,
                    &seed,
                    &id,
                    &host_info,
                    None,
                    Some(bad_uuid),
                    None
                ),
            )
            .is_err());
        }
        let too_long = "1".repeat(VMA2_OS_VERSION_MAX_LEN + 1);
        for bad_ver in ["", "26.3.91\0", "26.3 91", "26.3\n91", too_long.as_str()] {
            assert!(
                validate_os_version_str(bad_ver).is_err(),
                "expected err for {bad_ver:?}"
            );
            let mut dt_err = make_cryptex1_test_dt();
            assert!(patch_adt_for_kvm(
                &mut dt_err,
                &make_cryptex1_test_params(
                    ecam,
                    &seed,
                    &id,
                    &host_info,
                    None,
                    None,
                    Some(bad_ver)
                ),
            )
            .is_err());
        }
    }

    #[test]
    fn vma2_adt_guarantees_hv_vmm_present_one() {
        let ecam = cryptex1_test_ecam();
        let seed = [0x55u8; 32];
        let id = Vma2Identity::deterministic([0x02, 0x00, 0x00, 0x00, 0x00, 0x05]);
        let host_info = Vma2HostInfo::default();
        let params = make_cryptex1_test_params(ecam, &seed, &id, &host_info, None, None, None);

        // 1. ADT with no /defaults node gets /defaults/vmm-present == 1u32.
        let mut dt_missing = make_cryptex1_test_dt();
        patch_adt_for_kvm(&mut dt_missing, &params).unwrap();
        let wire = dt_missing.serialize().unwrap();
        let mut parsed = AdtNode::parse(&wire).unwrap();
        let defs = parsed
            .find_path_mut(&["defaults"])
            .expect("/defaults must exist for XNU kern.hv_vmm_present");
        let vmm_prop = defs
            .props
            .iter()
            .find(|p| p.name == "vmm-present")
            .expect("/defaults/vmm-present missing");
        assert_eq!(vmm_prop.value, 1u32.to_le_bytes());
        assert_eq!(
            parsed
                .props
                .iter()
                .find(|p| p.name == "platform-name")
                .unwrap()
                .value,
            b"vma2macos\0"
        );

        // 2. ADT with /defaults/vmm-present = 0 or placeholder zeroes/4 is forced to 1u32
        //    while unrelated /defaults properties survive and forbidden ones are stripped.
        let mut dt_zero = make_cryptex1_test_dt();
        {
            let d = dt_zero.ensure_path_mut(&["defaults"]);
            d.set_u32("vmm-present", 0);
            d.set_u32("has-xart", 1);
            d.set_u32("force-sep-nonce", 1);
            d.set_u32("keep-default", 42);
        }
        patch_adt_for_kvm(&mut dt_zero, &params).unwrap();
        let d_after = dt_zero.find_path_mut(&["defaults"]).unwrap();
        assert_eq!(
            d_after
                .props
                .iter()
                .find(|p| p.name == "vmm-present")
                .unwrap()
                .value,
            1u32.to_le_bytes()
        );
        assert_eq!(
            d_after
                .props
                .iter()
                .find(|p| p.name == "keep-default")
                .unwrap()
                .value,
            42u32.to_le_bytes()
        );
        assert!(d_after.props.iter().all(|p| p.name != "has-xart"));
        assert!(d_after.props.iter().all(|p| p.name != "force-sep-nonce"));

        // 3. Optional /chosen/kido-vmgenid-mmio and /chosen/kido-vmgenid-irq publish cleanly
        //    without adding any unexpected /arm-io nodes.
        let mut dt_vg = make_cryptex1_test_dt();
        let mut params_vg =
            make_cryptex1_test_params(ecam, &seed, &id, &host_info, None, None, None);
        params_vg.vmgenid_mmio = Some((
            crate::vmgenid::VMGENID_MMIO_BASE,
            crate::vmgenid::VMGENID_MMIO_SIZE,
            crate::vmgenid::VMGENID_INTID,
        ));
        patch_adt_for_kvm(&mut dt_vg, &params_vg).unwrap();
        let chosen = dt_vg.find_path_mut(&["chosen"]).unwrap();
        let vg_mmio = chosen
            .props
            .iter()
            .find(|p| p.name == "kido-vmgenid-mmio")
            .unwrap();
        assert_eq!(
            u64::from_le_bytes(vg_mmio.value[0..8].try_into().unwrap()),
            crate::vmgenid::VMGENID_MMIO_BASE
        );
        assert_eq!(
            u64::from_le_bytes(vg_mmio.value[8..16].try_into().unwrap()),
            crate::vmgenid::VMGENID_MMIO_SIZE
        );
        let vg_irq = chosen
            .props
            .iter()
            .find(|p| p.name == "kido-vmgenid-irq")
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(vg_irq.value.as_slice().try_into().unwrap()),
            crate::vmgenid::VMGENID_INTID
        );
        assert!(dt_vg.find_path_mut(&["arm-io", "vmgenid"]).is_none());
    }
}
