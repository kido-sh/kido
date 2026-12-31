use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::boot::GicVersion;
use crate::irq::MAX_SPIS;
use crate::memory::{
    arm64_max_ram_for_ipa_bits, MAX_HOST_PAGE_SIZE, MIN_HOST_PAGE_SIZE, MIN_RAM_SIZE, RAM_BASE,
};
use crate::net::egress::{
    normalize_fqdn, DomainIpSnapshotEntry, MAX_SNAPSHOT_DNS_TTL_SECS,
    MAX_SNAPSHOT_DOMAIN_IP_ENTRIES, MAX_SNAPSHOT_DOMAIN_LEN, MIN_SNAPSHOT_DNS_TTL_SECS,
};
use crate::pci::{PciBusSnapshot, PciSlotSnapshot};
use crate::pci_msi::{MsixSnapshot, MSIX_VECTORS};
use crate::pl011::Pl011Snapshot;
use crate::pl031::Pl031Snapshot;
use crate::virtio::input::VirtioInputSnapshot;
use crate::virtio::pci::{VirtioPciSnapshot, MSIX_NO_VECTOR};
use crate::virtio::queue::VirtQueueSnapshot;
use crate::virtio::sound::{
    VirtioSoundSnapshot, VirtioSoundStreamSnapshot, NUM_STREAMS as VIRTIO_SOUND_NUM_STREAMS,
};
use crate::vmgenid::{
    validate_vmgenid_header, validate_vmgenid_snapshot, VmGenIdSnapshot, VMGENID_GUID_LEN,
    VMGENID_NONCE_LEN, VMGENID_TLV_LEN,
};

pub const SNAPSHOT_MAGIC: [u8; 8] = *b"KIDOSNP1";
pub const SNAPSHOT_VERSION: u32 = 1;
pub const ARCH_AARCH64: u32 = 1;
pub const ARCH_HVF_AARCH64: u32 = 2;

pub const HOTSET_MAGIC: [u8; 8] = *b"KIDOHOT1";
pub const HOTSET_VERSION: u32 = 1;
pub const HOTSET_HEADER_BYTES: usize = 20;
pub const MAX_HOTSET_EXTENTS: usize = 4096;
pub const DEFAULT_HOTSET_MAX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_HOTSET_PREFAULT_BYTES: u64 = 64 * 1024 * 1024;

pub const STATE_FILE_NAME: &str = "state.bin";
pub const RAM_FILE_NAME: &str = "ram.bin";
pub const HOTSET_FILE_NAME: &str = "hotset.bin";

const HEADER_BYTES: usize = 20;
const MAX_STATE_PAYLOAD: usize = 16 * 1024 * 1024;
/// Parser anti-OOM sanity bound on snapshot vCPU count; live host
/// hardware limits are enforced on restore via `KVM_CAP_MAX_VCPUS` / `hv_vm_get_max_vcpu_count`.
pub const MAX_SNAP_VCPUS: usize = 4096;
const MAX_REGS_PER_VCPU: usize = 4096;
const MAX_REG_BYTES: usize = 256;
const VGIC_BASE_ENTRIES: usize = 2048;
const VGIC_PER_VCPU_ENTRIES: usize = 64;
pub const MAX_HVF_GIC_BLOB: usize = 4 * 1024 * 1024;
const MAX_PCI_SLOTS: usize = 32;
const MAX_QUEUES_PER_DEV: usize = 8;
const MAX_DISKS: usize = 32;
const MAX_PL011_RX_FIFO: usize = 256;
const HOTSET_PAGE_MASK: u64 = (MIN_HOST_PAGE_SIZE as u64) - 1;

/// Dynamic VGIC entry decoder bound scaled by vCPU count so large GICv3
/// snapshots decode cleanly while tiny malformed snapshots stay tightly bounded.
pub fn vgic_max_entries(num_cpus: usize) -> usize {
    VGIC_BASE_ENTRIES.saturating_add(num_cpus.saturating_mul(VGIC_PER_VCPU_ENTRIES))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub arch_id: u32,
    pub gic_version: GicVersion,
    pub host_page_size: u32,
    pub ipa_bits: u32,
    pub ecam_base: u64,
    pub ecam_size: u64,
    pub ram_base: u64,
    pub ram_size: u64,
    pub ram_nonzero_pages: u64,
    pub num_cpus: u32,
    pub guest_mac: [u8; 6],
    pub disk_sizes: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcpuReg {
    pub id: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcpuSnapshot {
    pub mp_state: u32,
    pub mpidr: u64,
    pub regs: Vec<VcpuReg>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VgicSnapshot {
    pub gic_version: GicVersion,
    pub nr_irqs: u32,
    pub dist_u32: Vec<(u32, u32)>,
    pub dist_u64: Vec<(u32, u64)>,
    pub redist_u32: Vec<(u32, u32, u32)>,
    pub redist_u64: Vec<(u32, u32, u64)>,
    pub cpu_sysregs: Vec<(u32, u32, u64)>,
    pub gicv2_banked_dist: Vec<(u32, u32, u32)>,
    pub gicv2_cpu_regs: Vec<(u32, u32, u32)>,
    pub level_ppi: Vec<(u32, u32)>,
    pub level_spi: Vec<(u32, u32)>,
    pub hvf_gic_state: Vec<u8>,
}

/// Optional trailing TLV tags inside a `KIDOSNP1` payload.
pub const SNAP_EXT_TAG_DOMAIN_IP_CACHE: u16 = 0x0001;
pub const SNAP_EXT_TAG_PCI_MSIX: u16 = 0x0003;
pub const SNAP_EXT_TAG_VIRTIO_INPUT: u16 = 0x0005;
pub const SNAP_EXT_TAG_VIRTIO_SOUND: u16 = 0x0006;
pub const SNAP_EXT_TAG_VMGENID: u16 = 0x0007;
pub const SNAP_EXT_TAG_VGIC_ITS: u16 = 0x0008;
pub const SNAP_EXT_TAG_HVF_META: u16 = 0x0009;
const MAX_SNAP_EXT_TLVS: usize = 64;
const MAX_VGIC_ITS_REGS: usize = 32;

/// Serializable KVM ARM64 GICv3 ITS register state (`SNAP_EXT_TAG_VGIC_ITS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VgicItsSnapshot {
    pub base_addr: u64,
    pub regs: Vec<(u64, u64)>,
}

/// Bitflags carried in `SNAP_EXT_TAG_HVF_META`.
pub const HVF_META_FLAG_TSO_POLICY: u64 = 1 << 0;
pub const HVF_META_KNOWN_FLAGS_MASK: u64 = HVF_META_FLAG_TSO_POLICY;

/// Metadata for macOS HVF snapshots (`SNAP_EXT_TAG_HVF_META`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HvfMetaSnapshot {
    pub flags: u64,
    pub ipa_granule_bytes: u32,
}

impl HvfMetaSnapshot {
    #[cfg_attr(
        not(all(target_os = "macos", target_arch = "aarch64")),
        allow(dead_code)
    )]
    pub fn tso_policy(&self) -> bool {
        (self.flags & HVF_META_FLAG_TSO_POLICY) != 0
    }

    pub fn validate(&self) -> Result<(), String> {
        if (self.flags & !HVF_META_KNOWN_FLAGS_MASK) != 0 {
            return Err(format!(
                "hvf_meta TLV contains unknown flag bits {:#x}",
                self.flags & !HVF_META_KNOWN_FLAGS_MASK
            ));
        }
        if self.ipa_granule_bytes != 4096 && self.ipa_granule_bytes != 16384 {
            return Err(format!(
                "hvf_meta TLV has invalid ipa_granule_bytes {} (expected 4096 or 16384)",
                self.ipa_granule_bytes
            ));
        }
        Ok(())
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PciMsixTlvEntry {
    pub(crate) dev_num: u8,
    pub(crate) config_generation: u8,
    pub(crate) msix_config_vec: u16,
    pub(crate) queue_msix_vectors: Vec<u16>,
    pub(crate) msix: Option<MsixSnapshot>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SnapshotExtensionTlvs {
    pub domain_ip_cache: Vec<DomainIpSnapshotEntry>,
    pub(crate) pci_msix: Vec<PciMsixTlvEntry>,
    pub virtio_inputs: Vec<VirtioInputSnapshot>,
    pub virtio_sound: Option<VirtioSoundSnapshot>,
    pub vmgenid: Option<VmGenIdSnapshot>,
    pub vgic_its: Option<VgicItsSnapshot>,
    pub hvf_meta: Option<HvfMetaSnapshot>,
}

fn push_tlv(out: &mut Vec<u8>, tag: u16, body: &[u8], label: &str) -> Result<(), String> {
    let body_len = u32::try_from(body.len())
        .map_err(|_| format!("{label} TLV length overflows u32"))?;
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(body);
    Ok(())
}


fn slot_needs_pci_msix_tlv(slot: &PciSlotSnapshot) -> bool {
    slot.msix.is_some()
        || slot.virtio.config_generation != 0
        || slot.virtio.msix_config_vec != MSIX_NO_VECTOR
        || slot
            .virtio
            .queue_msix_vectors
            .iter()
            .any(|&v| v != MSIX_NO_VECTOR)
}

pub(crate) fn append_pci_msix_tlv(
    out: &mut Vec<u8>,
    slots: &[PciSlotSnapshot],
) -> Result<(), String> {
    let entries: Vec<&PciSlotSnapshot> = slots
        .iter()
        .filter(|s| slot_needs_pci_msix_tlv(s))
        .collect();
    if entries.is_empty() {
        return Ok(());
    }
    if entries.len() > MAX_PCI_SLOTS {
        return Err(format!(
            "pci_msix TLV slot count {} exceeds limit {MAX_PCI_SLOTS}",
            entries.len()
        ));
    }
    let mut body = Vec::with_capacity(4 + entries.len() * 160);
    body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for slot in entries {
        if slot.virtio.queue_msix_vectors.len() > MAX_QUEUES_PER_DEV {
            return Err(format!(
                "pci_msix TLV slot {} queue vector count {} exceeds limit {MAX_QUEUES_PER_DEV}",
                slot.dev_num,
                slot.virtio.queue_msix_vectors.len()
            ));
        }
        body.push(slot.dev_num);
        body.push(slot.virtio.config_generation);
        body.extend_from_slice(&slot.virtio.msix_config_vec.to_le_bytes());
        body.extend_from_slice(&(slot.virtio.queue_msix_vectors.len() as u16).to_le_bytes());
        for &vec_id in &slot.virtio.queue_msix_vectors {
            body.extend_from_slice(&vec_id.to_le_bytes());
        }
        if let Some(ref msix) = slot.msix {
            body.push(1);
            body.push(u8::from(msix.enabled));
            body.push(u8::from(msix.func_mask));
            body.extend_from_slice(&msix.pba.to_le_bytes());
            body.extend_from_slice(&(MSIX_VECTORS as u16).to_le_bytes());
            for row in &msix.table {
                for &word in row {
                    body.extend_from_slice(&word.to_le_bytes());
                }
            }
        } else {
            body.push(0);
        }
    }
    push_tlv(out, SNAP_EXT_TAG_PCI_MSIX, &body, "pci_msix")
}


pub(crate) fn append_virtio_input_tlv(
    out: &mut Vec<u8>,
    inputs: &[VirtioInputSnapshot],
) -> Result<(), String> {
    if inputs.is_empty() {
        return Ok(());
    }
    if inputs.len() > MAX_PCI_SLOTS {
        return Err(format!(
            "virtio_input TLV count {} exceeds limit {MAX_PCI_SLOTS}",
            inputs.len()
        ));
    }
    let mut body = Vec::with_capacity(4 + inputs.len() * 7);
    body.extend_from_slice(&(inputs.len() as u32).to_le_bytes());
    for inp in inputs {
        body.push(inp.dev_num);
        body.push(inp.select);
        body.push(inp.subsel);
        body.extend_from_slice(&inp.led_state.to_le_bytes());
    }
    push_tlv(out, SNAP_EXT_TAG_VIRTIO_INPUT, &body, "virtio_input")
}

pub(crate) fn append_virtio_sound_tlv(
    out: &mut Vec<u8>,
    sound: Option<&VirtioSoundSnapshot>,
) -> Result<(), String> {
    let Some(snd) = sound else {
        return Ok(());
    };
    if snd.dev_num == 0 || snd.dev_num > 31 {
        return Err(format!(
            "invalid virtio_sound snapshot slot {}",
            snd.dev_num
        ));
    }
    if snd.streams.len() > VIRTIO_SOUND_NUM_STREAMS as usize {
        return Err(format!(
            "virtio_sound snapshot stream count {} exceeds limit {VIRTIO_SOUND_NUM_STREAMS}",
            snd.streams.len()
        ));
    }
    let mut body = Vec::with_capacity(5 + snd.streams.len() * 20);
    body.push(snd.dev_num);
    body.extend_from_slice(&(snd.streams.len() as u32).to_le_bytes());
    for s in &snd.streams {
        body.extend_from_slice(&s.stream_id.to_le_bytes());
        body.push(s.state);
        body.push(s.channels);
        body.push(s.format);
        body.push(s.rate);
        body.extend_from_slice(&s.buffer_bytes.to_le_bytes());
        body.extend_from_slice(&s.period_bytes.to_le_bytes());
        body.extend_from_slice(&s.features.to_le_bytes());
    }
    push_tlv(out, SNAP_EXT_TAG_VIRTIO_SOUND, &body, "virtio_sound")
}

pub(crate) fn append_vmgenid_tlv(
    out: &mut Vec<u8>,
    vmgenid: Option<&VmGenIdSnapshot>,
) -> Result<(), String> {
    let Some(vg) = vmgenid else {
        return Ok(());
    };
    validate_vmgenid_header(vg)?;
    let mut body = Vec::with_capacity(VMGENID_TLV_LEN);
    body.extend_from_slice(&vg.version.to_le_bytes());
    body.extend_from_slice(&vg.flags.to_le_bytes());
    body.extend_from_slice(&vg.spi.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // reserved
    body.extend_from_slice(&vg.ram_gpa.to_le_bytes());
    body.extend_from_slice(&vg.ram_size.to_le_bytes());
    body.extend_from_slice(&vg.fork_epoch.to_le_bytes());
    body.extend_from_slice(&vg.gen_id);
    body.extend_from_slice(&vg.instance_nonce);
    debug_assert_eq!(body.len(), VMGENID_TLV_LEN);
    let res = push_tlv(out, SNAP_EXT_TAG_VMGENID, &body, "vmgenid");
    kido_vmm::crypto::zeroize_bytes(&mut body);
    res
}

pub(crate) fn append_vgic_its_tlv(
    out: &mut Vec<u8>,
    its: Option<&VgicItsSnapshot>,
) -> Result<(), String> {
    let Some(its) = its else {
        return Ok(());
    };
    arm64_kvm_restore::validate_vgic_its_snapshot(its)?;
    let mut body = Vec::with_capacity(12 + its.regs.len() * 16);
    body.extend_from_slice(&its.base_addr.to_le_bytes());
    body.extend_from_slice(&(its.regs.len() as u32).to_le_bytes());
    for &(off, val) in &its.regs {
        body.extend_from_slice(&off.to_le_bytes());
        body.extend_from_slice(&val.to_le_bytes());
    }
    push_tlv(out, SNAP_EXT_TAG_VGIC_ITS, &body, "vgic_its")
}

pub(crate) fn append_hvf_meta_tlv(
    out: &mut Vec<u8>,
    meta: Option<HvfMetaSnapshot>,
) -> Result<(), String> {
    let Some(meta) = meta else {
        return Ok(());
    };
    meta.validate()?;
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&meta.flags.to_le_bytes());
    body.extend_from_slice(&meta.ipa_granule_bytes.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // reserved
    push_tlv(out, SNAP_EXT_TAG_HVF_META, &body, "hvf_meta")
}

/// Encodes `entries` as an optional `KIDOSNP1` trailing TLV (`tag: u16, len: u32, payload`).
/// Emits zero bytes when `entries` is empty so legacy byte-exact snapshots remain unchanged.
pub(crate) fn append_domain_ip_cache_tlv(
    out: &mut Vec<u8>,
    entries: &[DomainIpSnapshotEntry],
) -> Result<(), String> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut valid: Vec<(String, [u8; 4], u32)> =
        Vec::with_capacity(entries.len().min(MAX_SNAPSHOT_DOMAIN_IP_ENTRIES));
    for item in entries.iter().take(MAX_SNAPSHOT_DOMAIN_IP_ENTRIES) {
        if item.remaining_ttl_secs == 0 || item.domain.len() > MAX_SNAPSHOT_DOMAIN_LEN {
            continue;
        }
        let Some(norm) = normalize_fqdn(&item.domain) else {
            continue;
        };
        if norm.len() > MAX_SNAPSHOT_DOMAIN_LEN {
            continue;
        }
        let ttl = item
            .remaining_ttl_secs
            .clamp(MIN_SNAPSHOT_DNS_TTL_SECS, MAX_SNAPSHOT_DNS_TTL_SECS);
        valid.push((norm, item.ipv4, ttl));
    }
    if valid.is_empty() {
        return Ok(());
    }
    let mut body = Vec::with_capacity(4 + valid.len() * 32);
    body.extend_from_slice(&(valid.len() as u32).to_le_bytes());
    for (domain, ipv4, ttl) in &valid {
        body.extend_from_slice(ipv4);
        body.extend_from_slice(&ttl.to_le_bytes());
        body.extend_from_slice(&(domain.len() as u16).to_le_bytes());
        body.extend_from_slice(domain.as_bytes());
    }
    let body_len = u32::try_from(body.len())
        .map_err(|_| "domain_ip_cache TLV length overflows u32".to_string())?;
    out.extend_from_slice(&SNAP_EXT_TAG_DOMAIN_IP_CACHE.to_le_bytes());
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(())
}

/// Decodes optional trailing TLV sections from the remainder of a `KIDOSNP1` payload.
/// Returns default empty extensions when `tail` is empty (backwards-compatible with legacy
/// snapshots). Unknown TLV tags with valid framing are skipped cleanly for forward compatibility,
/// while malformed framing, duplicate known tags, oversize counts, invalid entries, and
/// trailing bytes inside known payloads fail closed.
pub(crate) fn decode_snapshot_extension_tlvs(tail: &[u8]) -> Result<SnapshotExtensionTlvs, String> {
    if tail.is_empty() {
        return Ok(SnapshotExtensionTlvs::default());
    }
    let mut pos = 0usize;
    let mut tlv_count = 0usize;
    let mut seen_dns_cache = false;
    let mut seen_pci_msix = false;
    let mut seen_virtio_input = false;
    let mut seen_virtio_sound = false;
    let mut seen_vmgenid = false;
    let mut seen_vgic_its = false;
    let mut seen_hvf_meta = false;
    let mut out = SnapshotExtensionTlvs::default();
    while pos < tail.len() {
        tlv_count += 1;
        if tlv_count > MAX_SNAP_EXT_TLVS {
            return Err("too many snapshot extension TLVs".to_string());
        }
        if tail.len() - pos < 6 {
            return Err("truncated snapshot extension TLV header".to_string());
        }
        let tag = u16::from_le_bytes(tail[pos..pos + 2].try_into().unwrap());
        let len = u32::from_le_bytes(tail[pos + 2..pos + 6].try_into().unwrap()) as usize;
        pos += 6;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| "snapshot extension TLV length overflow".to_string())?;
        if end > tail.len() {
            return Err("truncated snapshot extension TLV payload".to_string());
        }
        let val = &tail[pos..end];
        pos = end;

        match tag {
            SNAP_EXT_TAG_DOMAIN_IP_CACHE => {
                if seen_dns_cache {
                    return Err("duplicate domain_ip_cache snapshot TLV".to_string());
                }
                seen_dns_cache = true;
                if val.len() < 4 {
                    return Err("truncated domain_ip_cache TLV count".to_string());
                }
                let count = u32::from_le_bytes(val[0..4].try_into().unwrap()) as usize;
                if count > MAX_SNAPSHOT_DOMAIN_IP_ENTRIES {
                    return Err(format!(
                        "domain_ip_cache TLV count {count} exceeds limit {MAX_SNAPSHOT_DOMAIN_IP_ENTRIES}"
                    ));
                }
                let mut vp = 4usize;
                out.domain_ip_cache
                    .reserve(count.min((val.len() - 4) / 10));
                for _ in 0..count {
                    if val.len() - vp < 10 {
                        return Err("truncated domain_ip_cache TLV entry header".to_string());
                    }
                    let ipv4 = [val[vp], val[vp + 1], val[vp + 2], val[vp + 3]];
                    let raw_ttl = u32::from_le_bytes(val[vp + 4..vp + 8].try_into().unwrap());
                    let dom_len =
                        u16::from_le_bytes(val[vp + 8..vp + 10].try_into().unwrap()) as usize;
                    vp += 10;
                    if dom_len > MAX_SNAPSHOT_DOMAIN_LEN {
                        return Err(format!(
                            "domain_ip_cache TLV domain length {dom_len} exceeds limit {MAX_SNAPSHOT_DOMAIN_LEN}"
                        ));
                    }
                    let dend = vp
                        .checked_add(dom_len)
                        .ok_or_else(|| "domain_ip_cache TLV domain offset overflow".to_string())?;
                    if dend > val.len() {
                        return Err("truncated domain_ip_cache TLV domain bytes".to_string());
                    }
                    let dom_raw = &val[vp..dend];
                    vp = dend;
                    if raw_ttl == 0 || dom_len == 0 {
                        return Err(
                            "malformed domain_ip_cache TLV entry (zero TTL or empty domain)"
                                .to_string(),
                        );
                    }
                    let dom_str = std::str::from_utf8(dom_raw).map_err(|_| {
                        "malformed domain_ip_cache TLV entry (non-UTF-8 domain)".to_string()
                    })?;
                    let norm = normalize_fqdn(dom_str).ok_or_else(|| {
                        "malformed domain_ip_cache TLV entry (invalid FQDN)".to_string()
                    })?;
                    let ttl = raw_ttl.clamp(MIN_SNAPSHOT_DNS_TTL_SECS, MAX_SNAPSHOT_DNS_TTL_SECS);
                    out.domain_ip_cache.push(DomainIpSnapshotEntry {
                        domain: norm,
                        ipv4,
                        remaining_ttl_secs: ttl,
                    });
                }
                if vp != val.len() {
                    return Err("trailing bytes in domain_ip_cache snapshot TLV".to_string());
                }
            }
            SNAP_EXT_TAG_PCI_MSIX => {
                if seen_pci_msix {
                    return Err("duplicate pci_msix snapshot TLV".to_string());
                }
                seen_pci_msix = true;
                let mut tr = Reader::new(val);
                let count = tr.read_len(MAX_PCI_SLOTS, "pci_msix_slots")?;
                let mut seen_devs = 0u32;
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    let dev_num = tr.read_u8()?;
                    if dev_num == 0 || dev_num > 31 {
                        return Err(format!(
                            "invalid pci_msix snapshot TLV slot {dev_num}"
                        ));
                    }
                    let dev_bit = 1u32 << dev_num;
                    if (seen_devs & dev_bit) != 0 {
                        return Err(format!(
                            "duplicate pci_msix snapshot TLV entry for slot {dev_num}"
                        ));
                    }
                    seen_devs |= dev_bit;
                    let config_generation = tr.read_u8()?;
                    let msix_config_vec = tr.read_u16()?;
                    let q_cnt = tr.read_u16()? as usize;
                    if q_cnt > MAX_QUEUES_PER_DEV {
                        return Err(format!(
                            "pci_msix TLV slot {dev_num} queue vector count {q_cnt} exceeds limit {MAX_QUEUES_PER_DEV}"
                        ));
                    }
                    let mut queue_msix_vectors = Vec::with_capacity(q_cnt);
                    for _ in 0..q_cnt {
                        queue_msix_vectors.push(tr.read_u16()?);
                    }
                    let has_msix = tr.read_bool()?;
                    let msix = if has_msix {
                        let enabled = tr.read_bool()?;
                        let func_mask = tr.read_bool()?;
                        let pba = tr.read_u64()?;
                        let vec_cnt = tr.read_u16()? as usize;
                        if vec_cnt != MSIX_VECTORS {
                            return Err(format!(
                                "pci_msix TLV slot {dev_num} vector count {vec_cnt} != {MSIX_VECTORS}"
                            ));
                        }
                        let mut table = [[0u32; 4]; MSIX_VECTORS];
                        for row in &mut table {
                            for word in row.iter_mut() {
                                *word = tr.read_u32()?;
                            }
                        }
                        Some(MsixSnapshot {
                            enabled,
                            func_mask,
                            table,
                            pba,
                        })
                    } else {
                        None
                    };
                    entries.push(PciMsixTlvEntry {
                        dev_num,
                        config_generation,
                        msix_config_vec,
                        queue_msix_vectors,
                        msix,
                    });
                }
                tr.finish()?;
                out.pci_msix = entries;
            }
            SNAP_EXT_TAG_VIRTIO_INPUT => {
                if seen_virtio_input {
                    return Err("duplicate virtio_input snapshot TLV".to_string());
                }
                seen_virtio_input = true;
                let mut tr = Reader::new(val);
                let count = tr.read_len(MAX_PCI_SLOTS, "virtio_input")?;
                let mut seen_devs = 0u32;
                let mut inputs = Vec::with_capacity(count);
                for _ in 0..count {
                    let dev_num = tr.read_u8()?;
                    if dev_num == 0 || dev_num > 31 {
                        return Err(format!(
                            "invalid virtio_input snapshot TLV slot {dev_num}"
                        ));
                    }
                    let dev_bit = 1u32 << dev_num;
                    if (seen_devs & dev_bit) != 0 {
                        return Err(format!(
                            "duplicate virtio_input snapshot TLV entry for slot {dev_num}"
                        ));
                    }
                    seen_devs |= dev_bit;
                    let select = tr.read_u8()?;
                    let subsel = tr.read_u8()?;
                    let led_state = tr.read_u32()?;
                    inputs.push(VirtioInputSnapshot {
                        dev_num,
                        select,
                        subsel,
                        led_state,
                    });
                }
                tr.finish()?;
                out.virtio_inputs = inputs;
            }
            SNAP_EXT_TAG_VIRTIO_SOUND => {
                if seen_virtio_sound {
                    return Err("duplicate virtio_sound snapshot TLV".to_string());
                }
                seen_virtio_sound = true;
                let mut tr = Reader::new(val);
                let dev_num = tr.read_u8()?;
                if dev_num == 0 || dev_num > 31 {
                    return Err(format!(
                        "invalid virtio_sound snapshot TLV slot {dev_num}"
                    ));
                }
                let count = tr.read_len(VIRTIO_SOUND_NUM_STREAMS as usize, "virtio_sound")?;
                if count != VIRTIO_SOUND_NUM_STREAMS as usize {
                    return Err(format!(
                        "virtio_sound snapshot TLV has {count} streams (expected {VIRTIO_SOUND_NUM_STREAMS})"
                    ));
                }
                let mut seen_streams = 0u32;
                let mut streams = Vec::with_capacity(count);
                for _ in 0..count {
                    let stream_id = tr.read_u32()?;
                    if stream_id >= VIRTIO_SOUND_NUM_STREAMS {
                        return Err(format!(
                            "invalid virtio_sound snapshot TLV stream_id {stream_id}"
                        ));
                    }
                    let bit = 1u32 << stream_id;
                    if (seen_streams & bit) != 0 {
                        return Err(format!(
                            "duplicate virtio_sound snapshot TLV stream_id {stream_id}"
                        ));
                    }
                    seen_streams |= bit;
                    let state = tr.read_u8()?;
                    let channels = tr.read_u8()?;
                    let format = tr.read_u8()?;
                    let rate = tr.read_u8()?;
                    let buffer_bytes = tr.read_u32()?;
                    let period_bytes = tr.read_u32()?;
                    let features = tr.read_u32()?;
                    streams.push(VirtioSoundStreamSnapshot {
                        stream_id,
                        state,
                        buffer_bytes,
                        period_bytes,
                        features,
                        channels,
                        format,
                        rate,
                    });
                }
                tr.finish()?;
                out.virtio_sound = Some(VirtioSoundSnapshot { dev_num, streams });
            }
            SNAP_EXT_TAG_VMGENID => {
                if seen_vmgenid {
                    return Err("duplicate vmgenid snapshot TLV".to_string());
                }
                seen_vmgenid = true;
                if val.len() != VMGENID_TLV_LEN {
                    return Err(format!(
                        "invalid vmgenid snapshot TLV length {} (expected {VMGENID_TLV_LEN})",
                        val.len()
                    ));
                }
                let mut tr = Reader::new(val);
                let version = tr.read_u32()?;
                let flags = tr.read_u32()?;
                let spi = tr.read_u32()?;
                let reserved = tr.read_u32()?;
                if reserved != 0 {
                    return Err(format!(
                        "invalid non-zero reserved word {reserved:#x} in vmgenid snapshot TLV"
                    ));
                }
                let ram_gpa = tr.read_u64()?;
                let ram_size = tr.read_u64()?;
                let fork_epoch = tr.read_u64()?;
                let mut gen_id = [0u8; VMGENID_GUID_LEN];
                gen_id.copy_from_slice(tr.read_exact(VMGENID_GUID_LEN)?);
                let mut instance_nonce = [0u8; VMGENID_NONCE_LEN];
                instance_nonce.copy_from_slice(tr.read_exact(VMGENID_NONCE_LEN)?);
                tr.finish()?;
                let snap = VmGenIdSnapshot {
                    version,
                    flags,
                    spi,
                    ram_gpa,
                    ram_size,
                    fork_epoch,
                    gen_id,
                    instance_nonce,
                };
                validate_vmgenid_header(&snap)?;
                out.vmgenid = Some(snap);
            }
            SNAP_EXT_TAG_VGIC_ITS => {
                if seen_vgic_its {
                    return Err("duplicate vgic_its snapshot TLV".to_string());
                }
                seen_vgic_its = true;
                let mut tr = Reader::new(val);
                let base_addr = tr.read_u64()?;
                let count = tr.read_len(MAX_VGIC_ITS_REGS, "vgic_its_regs")?;
                let mut regs = Vec::with_capacity(count);
                for _ in 0..count {
                    let off = tr.read_u64()?;
                    let reg_val = tr.read_u64()?;
                    regs.push((off, reg_val));
                }
                tr.finish()?;
                let its_snap = VgicItsSnapshot { base_addr, regs };
                arm64_kvm_restore::validate_vgic_its_snapshot(&its_snap)?;
                out.vgic_its = Some(its_snap);
            }
            SNAP_EXT_TAG_HVF_META => {
                if seen_hvf_meta {
                    return Err("duplicate hvf_meta snapshot TLV".to_string());
                }
                seen_hvf_meta = true;
                if val.len() != 16 {
                    return Err(format!(
                        "invalid hvf_meta snapshot TLV length {} (expected 16)",
                        val.len()
                    ));
                }
                let flags = u64::from_le_bytes(val[0..8].try_into().unwrap());
                let ipa_granule_bytes = u32::from_le_bytes(val[8..12].try_into().unwrap());
                let reserved = u32::from_le_bytes(val[12..16].try_into().unwrap());
                if reserved != 0 {
                    return Err(format!(
                        "invalid non-zero reserved word {reserved:#x} in hvf_meta snapshot TLV"
                    ));
                }
                let meta = HvfMetaSnapshot {
                    flags,
                    ipa_granule_bytes,
                };
                meta.validate()?;
                out.hvf_meta = Some(meta);
            }
            _ => {
                // Unknown trailing TLV with valid framing is skipped cleanly for forward compatibility.
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicesSnapshot {
    pub spi_sources: [u64; MAX_SPIS],
    pub pl011: Pl011Snapshot,
    pub pl031: Pl031Snapshot,
    pub pci: PciBusSnapshot,
    pub domain_ip_cache: Vec<DomainIpSnapshotEntry>,
    pub virtio_inputs: Vec<VirtioInputSnapshot>,
    pub virtio_sound: Option<VirtioSoundSnapshot>,
    pub vmgenid: Option<VmGenIdSnapshot>,
    pub hvf_meta: Option<HvfMetaSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSnapshot {
    pub meta: SnapshotMeta,
    pub vcpus: Vec<VcpuSnapshot>,
    pub vgic: VgicSnapshot,
    pub devices: DevicesSnapshot,
}

pub use kido_vmm::capabilities::current_host_page_size;
pub use kido_vmm::crypto::crc32c;

pub fn validate_snapshot_ram_pages_with_max(
    ram_size: u64,
    ram_nonzero_pages: u64,
    host_page_size: u32,
    max_ram_size: usize,
) -> Result<(), String> {
    if !(MIN_HOST_PAGE_SIZE as u32..=MAX_HOST_PAGE_SIZE as u32).contains(&host_page_size)
        || !host_page_size.is_power_of_two()
    {
        return Err(format!("invalid snapshot host_page_size {host_page_size}"));
    }
    let ram_usize = usize::try_from(ram_size)
        .map_err(|_| format!("snapshot RAM size {ram_size} overflows usize"))?;
    let page = host_page_size as usize;
    if !(MIN_RAM_SIZE..=max_ram_size).contains(&ram_usize) || (ram_usize & (page - 1)) != 0 {
        return Err(format!(
            "invalid snapshot RAM size {ram_size:#x} (must be {page}-byte aligned in {MIN_RAM_SIZE:#x}..={max_ram_size:#x})"
        ));
    }
    if ram_nonzero_pages > ram_size / u64::from(host_page_size) {
        return Err("snapshot ram_nonzero_pages exceeds total RAM pages".to_string());
    }
    Ok(())
}

#[cfg(test)]
pub fn validate_snapshot_ram_pages(
    ram_size: u64,
    ram_nonzero_pages: u64,
    host_page_size: u32,
) -> Result<(), String> {
    validate_snapshot_ram_pages_with_max(
        ram_size,
        ram_nonzero_pages,
        host_page_size,
        arm64_max_ram_for_ipa_bits(48),
    )
}

fn valid_reg_byte_len(len: usize) -> bool {
    matches!(len, 1 | 2 | 4 | 8 | 16 | 32 | 64 | 128 | 256)
}

fn encode_gic_version(v: GicVersion) -> u8 {
    match v {
        GicVersion::V2 => 2,
        GicVersion::V3 => 3,
    }
}

fn decode_gic_version(v: u8) -> Result<GicVersion, String> {
    match v {
        2 => Ok(GicVersion::V2),
        3 => Ok(GicVersion::V3),
        other => Err(format!("unsupported snapshot GIC version {other}")),
    }
}

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(64 * 1024),
        }
    }

    fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn push_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    fn push_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    fn push_len(&mut self, n: usize, max: usize, label: &str) -> Result<(), String> {
        if n > max {
            return Err(format!("snapshot {label} count {n} exceeds limit {max}"));
        }
        self.push_u32(n as u32);
        Ok(())
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "snapshot reader offset overflow".to_string())?;
        if end > self.buf.len() {
            return Err(format!(
                "truncated snapshot: need {n} bytes at offset {}, total {}",
                self.pos,
                self.buf.len()
            ));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool, String> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("invalid snapshot boolean byte {other}")),
        }
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.read_exact(2)?.try_into().unwrap()))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.read_exact(4)?.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.read_exact(8)?.try_into().unwrap()))
    }

    fn read_len(&mut self, max: usize, label: &str) -> Result<usize, String> {
        let n = self.read_u32()? as usize;
        if n > max {
            return Err(format!("snapshot {label} count {n} exceeds limit {max}"));
        }
        Ok(n)
    }

    fn finish(&self) -> Result<(), String> {
        if self.pos != self.buf.len() {
            return Err(format!(
                "snapshot has {} trailing unparsed bytes",
                self.buf.len() - self.pos
            ));
        }
        Ok(())
    }
}

impl VmSnapshot {
    #[allow(dead_code)]
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.encode_with_its(None)
    }

    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "aarch64")),
        allow(dead_code)
    )]
    pub fn encode_with_its(&self, vgic_its: Option<&VgicItsSnapshot>) -> Result<Vec<u8>, String> {
        let mut w = Writer::new();

        // Meta
        w.push_u32(self.meta.arch_id);
        w.push_u8(encode_gic_version(self.meta.gic_version));
        w.push_u32(self.meta.host_page_size);
        w.push_u32(self.meta.ipa_bits);
        w.push_u64(self.meta.ecam_base);
        w.push_u64(self.meta.ecam_size);
        w.push_u64(self.meta.ram_base);
        w.push_u64(self.meta.ram_size);
        w.push_u64(self.meta.ram_nonzero_pages);
        w.push_u32(self.meta.num_cpus);
        w.push_bytes(&self.meta.guest_mac);
        w.push_len(self.meta.disk_sizes.len(), MAX_DISKS, "disk_sizes")?;
        for &sz in &self.meta.disk_sizes {
            w.push_u64(sz);
        }

        // vCPUs
        let vgic_limit = vgic_max_entries(self.vcpus.len().max(self.meta.num_cpus as usize));
        w.push_len(self.vcpus.len(), MAX_SNAP_VCPUS, "vcpus")?;
        for vcpu in &self.vcpus {
            w.push_u32(vcpu.mp_state);
            w.push_u64(vcpu.mpidr);
            w.push_len(vcpu.regs.len(), MAX_REGS_PER_VCPU, "vcpu_regs")?;
            for reg in &vcpu.regs {
                if !valid_reg_byte_len(reg.data.len()) || reg.data.len() > MAX_REG_BYTES {
                    return Err(format!(
                        "invalid register {:#x} byte length {}",
                        reg.id,
                        reg.data.len()
                    ));
                }
                w.push_u64(reg.id);
                w.push_u16(reg.data.len() as u16);
                w.push_bytes(&reg.data);
            }
        }

        // vGIC
        w.push_u8(encode_gic_version(self.vgic.gic_version));
        w.push_u32(self.vgic.nr_irqs);
        w.push_len(self.vgic.dist_u32.len(), vgic_limit, "vgic_dist_u32")?;
        for &(off, val) in &self.vgic.dist_u32 {
            w.push_u32(off);
            w.push_u32(val);
        }
        w.push_len(self.vgic.dist_u64.len(), vgic_limit, "vgic_dist_u64")?;
        for &(off, val) in &self.vgic.dist_u64 {
            w.push_u32(off);
            w.push_u64(val);
        }
        w.push_len(self.vgic.redist_u32.len(), vgic_limit, "vgic_redist_u32")?;
        for &(cpu, off, val) in &self.vgic.redist_u32 {
            w.push_u32(cpu);
            w.push_u32(off);
            w.push_u32(val);
        }
        w.push_len(self.vgic.redist_u64.len(), vgic_limit, "vgic_redist_u64")?;
        for &(cpu, off, val) in &self.vgic.redist_u64 {
            w.push_u32(cpu);
            w.push_u32(off);
            w.push_u64(val);
        }
        w.push_len(self.vgic.cpu_sysregs.len(), vgic_limit, "vgic_cpu_sysregs")?;
        for &(cpu, enc, val) in &self.vgic.cpu_sysregs {
            w.push_u32(cpu);
            w.push_u32(enc);
            w.push_u64(val);
        }
        w.push_len(
            self.vgic.gicv2_banked_dist.len(),
            vgic_limit,
            "vgic_v2_banked_dist",
        )?;
        for &(cpu, off, val) in &self.vgic.gicv2_banked_dist {
            w.push_u32(cpu);
            w.push_u32(off);
            w.push_u32(val);
        }
        w.push_len(
            self.vgic.gicv2_cpu_regs.len(),
            vgic_limit,
            "vgic_v2_cpu_regs",
        )?;
        for &(cpu, off, val) in &self.vgic.gicv2_cpu_regs {
            w.push_u32(cpu);
            w.push_u32(off);
            w.push_u32(val);
        }
        w.push_len(self.vgic.level_ppi.len(), MAX_SNAP_VCPUS, "vgic_level_ppi")?;
        for &(cpu, val) in &self.vgic.level_ppi {
            w.push_u32(cpu);
            w.push_u32(val);
        }
        w.push_len(self.vgic.level_spi.len(), vgic_limit, "vgic_level_spi")?;
        for &(base, val) in &self.vgic.level_spi {
            w.push_u32(base);
            w.push_u32(val);
        }
        if self.meta.arch_id == ARCH_HVF_AARCH64 {
            w.push_len(
                self.vgic.hvf_gic_state.len(),
                MAX_HVF_GIC_BLOB,
                "hvf_gic_state",
            )?;
            w.push_bytes(&self.vgic.hvf_gic_state);
        }

        // Devices: SpiMux
        for &src in &self.devices.spi_sources {
            w.push_u64(src);
        }

        // Devices: PL011
        w.push_len(
            self.devices.pl011.rx_fifo.len(),
            MAX_PL011_RX_FIFO,
            "pl011_rx_fifo",
        )?;
        w.push_bytes(&self.devices.pl011.rx_fifo);
        w.push_u32(self.devices.pl011.rsr);
        w.push_u32(self.devices.pl011.ilpr);
        w.push_u32(self.devices.pl011.ibrd);
        w.push_u32(self.devices.pl011.fbrd);
        w.push_u32(self.devices.pl011.lcr_h);
        w.push_u32(self.devices.pl011.cr);
        w.push_u32(self.devices.pl011.ifls);
        w.push_u32(self.devices.pl011.imsc);
        w.push_u32(self.devices.pl011.ris);
        w.push_u32(self.devices.pl011.dmacr);

        // Devices: PL031
        w.push_u32(self.devices.pl031.mr);
        w.push_u32(self.devices.pl031.lr);
        w.push_u32(self.devices.pl031.cr);
        w.push_u32(self.devices.pl031.imsc);
        w.push_u32(self.devices.pl031.ris);

        // Devices: PCI bus + VirtIO devices
        w.push_bytes(&self.devices.pci.host_bridge_config);
        w.push_len(self.devices.pci.slots.len(), MAX_PCI_SLOTS, "pci_slots")?;
        for slot in &self.devices.pci.slots {
            w.push_u8(slot.dev_num);
            w.push_u16(slot.pci_device_id);
            w.push_bytes(&slot.config);
            let v = &slot.virtio;
            w.push_u32(v.device_feature_select);
            w.push_u32(v.driver_feature_select);
            w.push_u64(v.driver_features);
            w.push_u8(v.device_status);
            w.push_u16(v.queue_select);
            w.push_u8(v.isr_status);
            w.push_bool(v.intx_disabled);
            w.push_bool(v.bus_master);
            w.push_len(v.queues.len(), MAX_QUEUES_PER_DEV, "virtio_queues")?;
            for q in &v.queues {
                w.push_u16(q.size);
                w.push_bool(q.enabled);
                w.push_u64(q.desc_table);
                w.push_u64(q.avail_ring);
                w.push_u64(q.used_ring);
                w.push_u16(q.next_avail);
                w.push_u16(q.next_used);
            }
        }

        append_domain_ip_cache_tlv(&mut w.buf, &self.devices.domain_ip_cache)?;
        append_pci_msix_tlv(&mut w.buf, &self.devices.pci.slots)?;
        append_virtio_input_tlv(&mut w.buf, &self.devices.virtio_inputs)?;
        append_virtio_sound_tlv(&mut w.buf, self.devices.virtio_sound.as_ref())?;
        append_vmgenid_tlv(&mut w.buf, self.devices.vmgenid.as_ref())?;
        append_vgic_its_tlv(&mut w.buf, vgic_its)?;
        if self.devices.hvf_meta.is_some() && self.meta.arch_id != ARCH_HVF_AARCH64 {
            return Err(format!(
                "hvf_meta snapshot TLV requires ARCH_HVF_AARCH64 ({ARCH_HVF_AARCH64}), got arch_id {}",
                self.meta.arch_id
            ));
        }
        append_hvf_meta_tlv(&mut w.buf, self.devices.hvf_meta)?;

        let payload = w.buf;
        if payload.len() > MAX_STATE_PAYLOAD {
            return Err(format!(
                "encoded snapshot payload {} exceeds maximum {MAX_STATE_PAYLOAD}",
                payload.len()
            ));
        }
        let checksum = crc32c(&payload);
        let mut out = Vec::with_capacity(HEADER_BYTES + payload.len());
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        out.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    #[allow(dead_code)]
    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        Self::decode_with_its(raw).map(|(snap, _)| snap)
    }

    pub fn decode_with_its(raw: &[u8]) -> Result<(Self, Option<VgicItsSnapshot>), String> {
        if raw.len() < HEADER_BYTES {
            return Err(format!(
                "snapshot state too small ({} bytes, need >= {HEADER_BYTES})",
                raw.len()
            ));
        }
        if raw[0..8] != SNAPSHOT_MAGIC {
            return Err("invalid snapshot magic (expected KIDOSNP1)".to_string());
        }
        let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if version != SNAPSHOT_VERSION {
            return Err(format!(
                "unsupported snapshot format version {version} (expected {SNAPSHOT_VERSION})"
            ));
        }
        let payload_len = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        if payload_len > MAX_STATE_PAYLOAD {
            return Err(format!(
                "snapshot payload length {payload_len} exceeds limit {MAX_STATE_PAYLOAD}"
            ));
        }
        let expected_crc = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let expected_total = HEADER_BYTES
            .checked_add(payload_len)
            .ok_or_else(|| "snapshot total length overflow".to_string())?;
        if raw.len() != expected_total {
            return Err(format!(
                "snapshot size mismatch: file has {} bytes, header declares {expected_total}",
                raw.len()
            ));
        }
        let payload = &raw[HEADER_BYTES..];
        let actual_crc = crc32c(payload);
        if actual_crc != expected_crc {
            return Err(format!(
                "snapshot checksum mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }

        let mut r = Reader::new(payload);

        // Meta
        let arch_id = r.read_u32()?;
        if arch_id != ARCH_AARCH64 && arch_id != ARCH_HVF_AARCH64 {
            return Err(format!(
                "unsupported snapshot architecture {arch_id} (expected {ARCH_AARCH64} or {ARCH_HVF_AARCH64})"
            ));
        }
        let gic_version = decode_gic_version(r.read_u8()?)?;
        let host_page_size = r.read_u32()?;
        if !(MIN_HOST_PAGE_SIZE as u32..=MAX_HOST_PAGE_SIZE as u32).contains(&host_page_size)
            || !host_page_size.is_power_of_two()
        {
            return Err(format!("invalid snapshot host_page_size {host_page_size}"));
        }
        let ipa_bits = r.read_u32()?;
        if !(32..=52).contains(&ipa_bits) {
            return Err(format!("invalid snapshot ipa_bits {ipa_bits}"));
        }
        let ecam_base = r.read_u64()?;
        let ecam_size = r.read_u64()?;
        if ecam_size == 0 || ecam_base.checked_add(ecam_size).is_none() {
            return Err(format!(
                "invalid snapshot ECAM range {ecam_base:#x}+{ecam_size:#x}"
            ));
        }
        let ram_base = r.read_u64()?;
        let ram_size = r.read_u64()?;
        let ram_nonzero_pages = r.read_u64()?;
        let num_cpus = r.read_u32()?;
        if ram_base != RAM_BASE {
            return Err(format!(
                "unsupported snapshot RAM base {ram_base:#x} (expected {RAM_BASE:#x})"
            ));
        }
        validate_snapshot_ram_pages_with_max(
            ram_size,
            ram_nonzero_pages,
            host_page_size,
            arm64_max_ram_for_ipa_bits(ipa_bits),
        )?;
        if num_cpus == 0 || num_cpus as usize > MAX_SNAP_VCPUS {
            return Err(format!("invalid snapshot vCPU count {num_cpus}"));
        }
        let mut guest_mac = [0u8; 6];
        guest_mac.copy_from_slice(r.read_exact(6)?);
        if guest_mac == [0; 6] || (guest_mac[0] & 1) != 0 {
            return Err("invalid snapshot guest MAC address".to_string());
        }
        let disk_count = r.read_len(MAX_DISKS, "disk_sizes")?;
        let mut disk_sizes = Vec::with_capacity(disk_count);
        for _ in 0..disk_count {
            disk_sizes.push(r.read_u64()?);
        }
        let meta = SnapshotMeta {
            arch_id,
            gic_version,
            host_page_size,
            ipa_bits,
            ecam_base,
            ecam_size,
            ram_base,
            ram_size,
            ram_nonzero_pages,
            num_cpus,
            guest_mac,
            disk_sizes,
        };

        // vCPUs
        let vcpu_count = r.read_len(MAX_SNAP_VCPUS, "vcpus")?;
        if vcpu_count != num_cpus as usize {
            return Err(format!(
                "snapshot vCPU list length {vcpu_count} does not match header num_cpus {num_cpus}"
            ));
        }
        let mut vcpus = Vec::with_capacity(vcpu_count.min(r.remaining() / 16));
        for _ in 0..vcpu_count {
            let mp_state = r.read_u32()?;
            let mpidr = r.read_u64()?;
            let reg_count = r.read_len(MAX_REGS_PER_VCPU, "vcpu_regs")?;
            let mut regs = Vec::with_capacity(reg_count.min(r.remaining() / 10));
            for _ in 0..reg_count {
                let id = r.read_u64()?;
                let dlen = r.read_u16()? as usize;
                if !valid_reg_byte_len(dlen) || dlen > MAX_REG_BYTES {
                    return Err(format!(
                        "invalid snapshot register {id:#x} byte length {dlen}"
                    ));
                }
                let data = r.read_exact(dlen)?.to_vec();
                regs.push(VcpuReg { id, data });
            }
            vcpus.push(VcpuSnapshot {
                mp_state,
                mpidr,
                regs,
            });
        }

        // vGIC
        let vgic_ver = decode_gic_version(r.read_u8()?)?;
        if vgic_ver != gic_version {
            return Err("snapshot vGIC version disagrees with header GIC version".to_string());
        }
        let nr_irqs = r.read_u32()?;
        if !(64..=1020).contains(&nr_irqs) || (nr_irqs % 32) != 0 {
            return Err(format!("invalid snapshot vGIC nr_irqs {nr_irqs}"));
        }
        let vgic_limit = vgic_max_entries(num_cpus as usize);
        let read_u32_pairs = |r: &mut Reader<'_>, max: usize, label: &str| -> Result<Vec<(u32, u32)>, String> {
            let n = r.read_len(max, label)?;
            let mut v = Vec::with_capacity(n.min(r.remaining() / 8));
            for _ in 0..n {
                v.push((r.read_u32()?, r.read_u32()?));
            }
            Ok(v)
        };
        let read_u32_u64_pairs = |r: &mut Reader<'_>, max: usize, label: &str| -> Result<Vec<(u32, u64)>, String> {
            let n = r.read_len(max, label)?;
            let mut v = Vec::with_capacity(n.min(r.remaining() / 12));
            for _ in 0..n {
                v.push((r.read_u32()?, r.read_u64()?));
            }
            Ok(v)
        };
        let read_u32_triples = |r: &mut Reader<'_>, max: usize, label: &str| -> Result<Vec<(u32, u32, u32)>, String> {
            let n = r.read_len(max, label)?;
            let mut v = Vec::with_capacity(n.min(r.remaining() / 12));
            for _ in 0..n {
                let cpu = r.read_u32()?;
                if cpu >= num_cpus {
                    return Err(format!("snapshot {label} vCPU index {cpu} >= {num_cpus}"));
                }
                v.push((cpu, r.read_u32()?, r.read_u32()?));
            }
            Ok(v)
        };
        let read_u32_u32_u64 = |r: &mut Reader<'_>, max: usize, label: &str| -> Result<Vec<(u32, u32, u64)>, String> {
            let n = r.read_len(max, label)?;
            let mut v = Vec::with_capacity(n.min(r.remaining() / 16));
            for _ in 0..n {
                let cpu = r.read_u32()?;
                if cpu >= num_cpus {
                    return Err(format!("snapshot {label} vCPU index {cpu} >= {num_cpus}"));
                }
                v.push((cpu, r.read_u32()?, r.read_u64()?));
            }
            Ok(v)
        };

        let dist_u32 = read_u32_pairs(&mut r, vgic_limit, "vgic_dist_u32")?;
        let dist_u64 = read_u32_u64_pairs(&mut r, vgic_limit, "vgic_dist_u64")?;
        let redist_u32 = read_u32_triples(&mut r, vgic_limit, "vgic_redist_u32")?;
        let redist_u64 = read_u32_u32_u64(&mut r, vgic_limit, "vgic_redist_u64")?;
        let cpu_sysregs = read_u32_u32_u64(&mut r, vgic_limit, "vgic_cpu_sysregs")?;
        let gicv2_banked_dist = read_u32_triples(&mut r, vgic_limit, "vgic_v2_banked_dist")?;
        let gicv2_cpu_regs = read_u32_triples(&mut r, vgic_limit, "vgic_v2_cpu_regs")?;
        let level_ppi = read_u32_pairs(&mut r, num_cpus as usize, "vgic_level_ppi")?;
        for &(cpu, _) in &level_ppi {
            if cpu >= num_cpus {
                return Err(format!("snapshot vgic_level_ppi vCPU index {cpu} >= {num_cpus}"));
            }
        }
        let level_spi = read_u32_pairs(&mut r, vgic_limit, "vgic_level_spi")?;
        let hvf_gic_state = if arch_id == ARCH_HVF_AARCH64 {
            let len = r.read_len(MAX_HVF_GIC_BLOB, "hvf_gic_state")?;
            r.read_exact(len)?.to_vec()
        } else {
            Vec::new()
        };

        let vgic = VgicSnapshot {
            gic_version: vgic_ver,
            nr_irqs,
            dist_u32,
            dist_u64,
            redist_u32,
            redist_u64,
            cpu_sysregs,
            gicv2_banked_dist,
            gicv2_cpu_regs,
            level_ppi,
            level_spi,
            hvf_gic_state,
        };

        // Devices: SpiMux
        let mut spi_sources = [0u64; MAX_SPIS];
        for slot in &mut spi_sources {
            *slot = r.read_u64()?;
        }

        // Devices: PL011
        let rx_len = r.read_len(MAX_PL011_RX_FIFO, "pl011_rx_fifo")?;
        let rx_fifo = r.read_exact(rx_len)?.to_vec();
        let pl011 = Pl011Snapshot {
            rx_fifo,
            rsr: r.read_u32()?,
            ilpr: r.read_u32()?,
            ibrd: r.read_u32()?,
            fbrd: r.read_u32()?,
            lcr_h: r.read_u32()?,
            cr: r.read_u32()?,
            ifls: r.read_u32()?,
            imsc: r.read_u32()?,
            ris: r.read_u32()?,
            dmacr: r.read_u32()?,
        };

        // Devices: PL031
        let pl031 = Pl031Snapshot {
            mr: r.read_u32()?,
            lr: r.read_u32()?,
            cr: r.read_u32()?,
            imsc: r.read_u32()?,
            ris: r.read_u32()?,
        };

        // Devices: PCI + VirtIO
        let mut host_bridge_config = [0u8; 256];
        host_bridge_config.copy_from_slice(r.read_exact(256)?);
        let slot_count = r.read_len(MAX_PCI_SLOTS, "pci_slots")?;
        let mut slots = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            let dev_num = r.read_u8()?;
            let pci_device_id = r.read_u16()?;
            let mut config = [0u8; 256];
            config.copy_from_slice(r.read_exact(256)?);
            let device_feature_select = r.read_u32()?;
            let driver_feature_select = r.read_u32()?;
            let driver_features = r.read_u64()?;
            let device_status = r.read_u8()?;
            let queue_select = r.read_u16()?;
            let isr_status = r.read_u8()?;
            let intx_disabled = r.read_bool()?;
            let bus_master = r.read_bool()?;
            let q_count = r.read_len(MAX_QUEUES_PER_DEV, "virtio_queues")?;
            let mut queues = Vec::with_capacity(q_count);
            for _ in 0..q_count {
                queues.push(VirtQueueSnapshot {
                    size: r.read_u16()?,
                    enabled: r.read_bool()?,
                    desc_table: r.read_u64()?,
                    avail_ring: r.read_u64()?,
                    used_ring: r.read_u64()?,
                    next_avail: r.read_u16()?,
                    next_used: r.read_u16()?,
                });
            }
            slots.push(PciSlotSnapshot {
                dev_num,
                pci_device_id,
                config,
                virtio: VirtioPciSnapshot {
                    device_feature_select,
                    driver_feature_select,
                    driver_features,
                    device_status,
                    config_generation: 0,
                    queue_select,
                    msix_config_vec: MSIX_NO_VECTOR,
                    queue_msix_vectors: Vec::new(),
                    isr_status,
                    intx_disabled,
                    bus_master,
                    queues,
                },
                msix: None,
            });
        }

        let tail_len = r.remaining();
        let mut exts = if tail_len > 0 {
            let tail = r.read_exact(tail_len)?;
            decode_snapshot_extension_tlvs(tail)?
        } else {
            SnapshotExtensionTlvs::default()
        };
        r.finish()?;

        for entry in exts.pci_msix.drain(..) {
            let Some(slot) = slots.iter_mut().find(|s| s.dev_num == entry.dev_num) else {
                return Err(format!(
                    "pci_msix snapshot TLV references unknown PCI slot {}",
                    entry.dev_num
                ));
            };
            if !entry.queue_msix_vectors.is_empty()
                && entry.queue_msix_vectors.len() != slot.virtio.queues.len()
            {
                return Err(format!(
                    "pci_msix snapshot TLV slot {} queue vector count {} != queue count {}",
                    entry.dev_num,
                    entry.queue_msix_vectors.len(),
                    slot.virtio.queues.len()
                ));
            }
            slot.virtio.config_generation = entry.config_generation;
            slot.virtio.msix_config_vec = entry.msix_config_vec;
            slot.virtio.queue_msix_vectors = entry.queue_msix_vectors;
            slot.msix = entry.msix;
        }

        if let Some(ref vg) = exts.vmgenid {
            let mmio_only_required = false;
            validate_vmgenid_snapshot(
                vg,
                meta.ram_base,
                meta.ram_size,
                meta.host_page_size,
                mmio_only_required,
            )?;
            if spi_sources[vg.spi as usize] != 0 {
                return Err(format!(
                    "vmgenid snapshot SPI {} conflicts with restored level spi_sources mask {:#x}",
                    vg.spi, spi_sources[vg.spi as usize]
                ));
            }
        }
        if exts.vgic_its.is_some()
            && (meta.arch_id != ARCH_AARCH64 || meta.gic_version != GicVersion::V3)
        {
            return Err(
                "vgic_its snapshot TLV is only valid for Linux KVM ARM64 GICv3 snapshots"
                    .to_string(),
            );
        }

        if exts.hvf_meta.is_some() && meta.arch_id != ARCH_HVF_AARCH64 {
            return Err(format!(
                "hvf_meta snapshot TLV is only valid for ARCH_HVF_AARCH64 ({ARCH_HVF_AARCH64}), got arch_id {}",
                meta.arch_id
            ));
        }

        let vgic_its = exts.vgic_its;
        Ok((
            Self {
                meta,
                vcpus,
                vgic,
                devices: DevicesSnapshot {
                    spi_sources,
                    pl011,
                    pl031,
                    pci: PciBusSnapshot {
                        host_bridge_config,
                        slots,
                    },
                    domain_ip_cache: exts.domain_ip_cache,
                    virtio_inputs: exts.virtio_inputs,
                    virtio_sound: exts.virtio_sound,
                    vmgenid: exts.vmgenid,
                    hvf_meta: exts.hvf_meta,
                },
            },
            vgic_its,
        ))
    }

    #[allow(dead_code)]
    pub fn write_to_file(&self, path: &Path) -> Result<(), String> {
        self.write_to_file_with_sync(path, true)
    }

    #[allow(dead_code)]
    pub fn write_to_file_with_sync(&self, path: &Path, durable: bool) -> Result<(), String> {
        self.write_to_file_with_sync_and_its(path, durable, None)
    }

    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "aarch64")),
        allow(dead_code)
    )]
    pub fn write_to_file_with_sync_and_its(
        &self,
        path: &Path,
        durable: bool,
        vgic_its: Option<&VgicItsSnapshot>,
    ) -> Result<(), String> {
        let bytes = self.encode_with_its(vgic_its)?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create snapshot state '{}': {e}", path.display()))?;
        let write_res = (|| -> io::Result<()> {
            f.write_all(&bytes)?;
            if durable {
                f.sync_all()?;
            }
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(path);
            return Err(format!("write snapshot state '{}': {e}", path.display()));
        }
        Ok(())
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn read_from_file(path: &Path) -> Result<Self, String> {
        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| format!("open snapshot state '{}': {e}", path.display()))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("stat snapshot state '{}': {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "snapshot state '{}' is not a regular file",
                path.display()
            ));
        }
        let max_file = (HEADER_BYTES + MAX_STATE_PAYLOAD) as u64;
        if meta.len() > max_file {
            return Err(format!(
                "snapshot state '{}' size {} exceeds limit {max_file}",
                path.display(),
                meta.len()
            ));
        }
        let mut buf = Vec::with_capacity(meta.len() as usize);
        f.read_to_end(&mut buf)
            .map_err(|e| format!("read snapshot state '{}': {e}", path.display()))?;
        Self::decode(&buf)
    }

    #[allow(dead_code)]
    pub fn read_from_opened_file(f: File) -> Result<Self, String> {
        Self::read_from_opened_file_with_its(f).map(|(s, _)| s)
    }

    pub fn read_from_opened_file_with_its(
        mut f: File,
    ) -> Result<(Self, Option<VgicItsSnapshot>), String> {
        let meta = f
            .metadata()
            .map_err(|e| format!("stat snapshot state fd: {e}"))?;
        if !meta.is_file() {
            return Err("snapshot state fd is not a regular file".to_string());
        }
        let max_file = (HEADER_BYTES + MAX_STATE_PAYLOAD) as u64;
        if meta.len() > max_file {
            return Err(format!(
                "snapshot state size {} exceeds limit {max_file}",
                meta.len()
            ));
        }
        let mut buf = Vec::with_capacity(meta.len() as usize);
        f.read_to_end(&mut buf)
            .map_err(|e| format!("read snapshot state fd: {e}"))?;
        Self::decode_with_its(&buf)
    }
}

/// Page-aligned guest RAM working-set extent recorded in `hotset.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotPageExtent {
    pub offset: u64,
    pub len: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HotSet {
    pub extents: Vec<HotPageExtent>,
}

impl HotSet {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        if self.extents.len() > MAX_HOTSET_EXTENTS {
            return Err(format!(
                "hotset extent count {} exceeds maximum {MAX_HOTSET_EXTENTS}",
                self.extents.len()
            ));
        }
        let mut payload = Vec::with_capacity(self.extents.len() * 16);
        for ext in &self.extents {
            payload.extend_from_slice(&ext.offset.to_le_bytes());
            payload.extend_from_slice(&ext.len.to_le_bytes());
        }
        let crc = crc32c(&payload);
        let mut out = Vec::with_capacity(HOTSET_HEADER_BYTES + payload.len());
        out.extend_from_slice(&HOTSET_MAGIC);
        out.extend_from_slice(&HOTSET_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.extents.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    pub fn decode(raw: &[u8], ram_size: u64) -> Result<Self, String> {
        if raw.len() < HOTSET_HEADER_BYTES {
            return Err(format!(
                "hotset too small ({} bytes, need >= {HOTSET_HEADER_BYTES})",
                raw.len()
            ));
        }
        if raw[0..8] != HOTSET_MAGIC {
            return Err("invalid hotset magic (expected KIDOHOT1)".to_string());
        }
        let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if version != HOTSET_VERSION {
            return Err(format!(
                "unsupported hotset version {version} (expected {HOTSET_VERSION})"
            ));
        }
        let count = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        if count > MAX_HOTSET_EXTENTS {
            return Err(format!(
                "hotset extent count {count} exceeds maximum {MAX_HOTSET_EXTENTS}"
            ));
        }
        let expected_crc = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let expected_total = HOTSET_HEADER_BYTES
            .checked_add(count * 16)
            .ok_or_else(|| "hotset length overflow".to_string())?;
        if raw.len() != expected_total {
            return Err(format!(
                "hotset length mismatch: got {}, expected {expected_total}",
                raw.len()
            ));
        }
        let payload = &raw[HOTSET_HEADER_BYTES..];
        let actual_crc = crc32c(payload);
        if actual_crc != expected_crc {
            return Err(format!(
                "hotset checksum mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }

        let mut extents = Vec::with_capacity(count);
        let mut prev_end = 0u64;
        let mut total_bytes = 0u64;
        for i in 0..count {
            let off = u64::from_le_bytes(payload[i * 16..i * 16 + 8].try_into().unwrap());
            let len = u64::from_le_bytes(payload[i * 16 + 8..i * 16 + 16].try_into().unwrap());
            if len == 0 || (off & HOTSET_PAGE_MASK) != 0 || (len & HOTSET_PAGE_MASK) != 0 {
                return Err(format!(
                    "hotset extent {i} ({off:#x}+{len:#x}) must be non-empty and 4 KiB aligned"
                ));
            }
            let end = off
                .checked_add(len)
                .ok_or_else(|| format!("hotset extent {i} address overflow"))?;
            if end > ram_size {
                return Err(format!(
                    "hotset extent {i} end {end:#x} exceeds snapshot ram_size {ram_size:#x}"
                ));
            }
            if i > 0 && off < prev_end {
                return Err(format!(
                    "hotset extent {i} ({off:#x}) overlaps or is unsorted relative to previous end {prev_end:#x}"
                ));
            }
            total_bytes = total_bytes
                .checked_add(len)
                .ok_or_else(|| "hotset total bytes overflow".to_string())?;
            if total_bytes > MAX_HOTSET_PREFAULT_BYTES {
                return Err(format!(
                    "hotset total prefault size {total_bytes} exceeds limit {MAX_HOTSET_PREFAULT_BYTES}"
                ));
            }
            prev_end = end;
            extents.push(HotPageExtent { offset: off, len });
        }
        Ok(Self { extents })
    }

    #[allow(dead_code)]
    pub fn write_to_file(&self, path: &Path) -> Result<(), String> {
        self.write_to_file_with_sync(path, true)
    }

    pub fn write_to_file_with_sync(&self, path: &Path, sync: bool) -> Result<(), String> {
        let bytes = self.encode()?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create snapshot hotset '{}': {e}", path.display()))?;
        let res = (|| -> io::Result<()> {
            f.write_all(&bytes)?;
            if sync {
                f.sync_data()?;
            }
            Ok(())
        })();
        if let Err(e) = res {
            let _ = std::fs::remove_file(path);
            return Err(format!("write snapshot hotset '{}': {e}", path.display()));
        }
        Ok(())
    }

    pub fn read_from_opened_file(mut f: File, ram_size: u64) -> Result<Self, String> {
        let meta = f
            .metadata()
            .map_err(|e| format!("stat snapshot hotset: {e}"))?;
        if !meta.is_file() {
            return Err("snapshot hotset is not a regular file".to_string());
        }
        let max_file = (HOTSET_HEADER_BYTES + MAX_HOTSET_EXTENTS * 16) as u64;
        if meta.len() > max_file {
            return Err(format!(
                "snapshot hotset size {} exceeds limit {max_file}",
                meta.len()
            ));
        }
        let mut buf = Vec::with_capacity(meta.len() as usize);
        f.read_to_end(&mut buf)
            .map_err(|e| format!("read snapshot hotset: {e}"))?;
        Self::decode(&buf, ram_size)
    }
}

/// Immutable read-only snapshot directory handle opened with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
/// All component files are opened via `openat` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`.
pub struct SnapshotDir {
    fd: OwnedFd,
}

impl SnapshotDir {
    pub fn open_readonly(path: &Path) -> Result<Self, String> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "snapshot directory path contains NUL byte".to_string())?;
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(format!(
                "open read-only snapshot dir '{}': {err}",
                path.display()
            ));
        }
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    pub fn open_file_ro(&self, name: &str) -> Result<File, io::Error> {
        if name.is_empty() || name.contains('/') || name.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snapshot component name must be a plain filename",
            ));
        }
        let c_name = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid filename"))?;
        let fd = unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("snapshot entry '{name}' is not a regular file"),
            ));
        }
        Ok(file)
    }

    pub fn open_optional_file_ro(&self, name: &str) -> Result<Option<File>, String> {
        match self.open_file_ro(name) {
            Ok(f) => Ok(Some(f)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("open snapshot file '{name}': {e}")),
        }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn as_raw_fd(&self) -> libc::c_int {
        self.fd.as_raw_fd()
    }
}

/// Immutable parsed snapshot state + optional validated hotset, shareable via `Arc<ParsedSnapshot>`.
#[derive(Debug, Clone)]
pub struct ParsedSnapshot {
    pub state: VmSnapshot,
    pub hotset: Option<HotSet>,
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "aarch64")),
        allow(dead_code)
    )]
    pub vgic_its: Option<VgicItsSnapshot>,
}

impl ParsedSnapshot {
    pub fn load_from_dir(dir: &SnapshotDir) -> Result<Self, String> {
        let state_file = dir
            .open_file_ro(STATE_FILE_NAME)
            .map_err(|e| format!("open snapshot '{STATE_FILE_NAME}': {e}"))?;
        let (state, vgic_its) = VmSnapshot::read_from_opened_file_with_its(state_file)?;
        let hotset = match dir.open_optional_file_ro(HOTSET_FILE_NAME)? {
            Some(hf) => Some(HotSet::read_from_opened_file(hf, state.meta.ram_size)?),
            None => None,
        };
        Ok(Self {
            state,
            hotset,
            vgic_its,
        })
    }

    pub fn load_from_fds(state_file: File, hotset_file: Option<File>) -> Result<Self, String> {
        let (state, vgic_its) = VmSnapshot::read_from_opened_file_with_its(state_file)?;
        let hotset = match hotset_file {
            Some(hf) => Some(HotSet::read_from_opened_file(hf, state.meta.ram_size)?),
            None => None,
        };
        Ok(Self {
            state,
            hotset,
            vgic_its,
        })
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SnapshotCacheKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
}

#[allow(dead_code)]
struct SnapshotCacheState {
    entries: HashMap<SnapshotCacheKey, Arc<ParsedSnapshot>>,
    order: VecDeque<SnapshotCacheKey>,
}

/// Bounded immutable in-memory cache of `Arc<ParsedSnapshot>`, avoiding repeated
/// `state.bin` disk reads, CRC32C passes, and deserialization on fork.
#[allow(dead_code)]
pub struct SnapshotCache {
    max_entries: usize,
    inner: Mutex<SnapshotCacheState>,
}

#[allow(dead_code)]
impl SnapshotCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            inner: Mutex::new(SnapshotCacheState {
                entries: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    pub fn get_or_load(&self, dir: &SnapshotDir) -> Result<Arc<ParsedSnapshot>, String> {
        let state_file = dir
            .open_file_ro(STATE_FILE_NAME)
            .map_err(|e| format!("open snapshot '{STATE_FILE_NAME}': {e}"))?;
        let meta = state_file
            .metadata()
            .map_err(|e| format!("stat snapshot '{STATE_FILE_NAME}': {e}"))?;
        let key = SnapshotCacheKey {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
        };
        {
            let guard = self.inner.lock().unwrap();
            if let Some(hit) = guard.entries.get(&key) {
                return Ok(Arc::clone(hit));
            }
        }
        let (state, vgic_its) = VmSnapshot::read_from_opened_file_with_its(state_file)?;
        let hotset = match dir.open_optional_file_ro(HOTSET_FILE_NAME)? {
            Some(hf) => Some(HotSet::read_from_opened_file(hf, state.meta.ram_size)?),
            None => None,
        };
        let parsed = Arc::new(ParsedSnapshot {
            state,
            hotset,
            vgic_its,
        });
        let mut guard = self.inner.lock().unwrap();
        if let Some(existing) = guard.entries.get(&key) {
            return Ok(Arc::clone(existing));
        }
        if guard.entries.len() >= self.max_entries {
            if let Some(evict) = guard.order.pop_front() {
                guard.entries.remove(&evict);
            }
        }
        guard.entries.insert(key, Arc::clone(&parsed));
        guard.order.push_back(key);
        Ok(parsed)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }
}

/// Maximum monotonic clock advance applied across a pause/resume boundary (50 ms).
/// Matches Firecracker #6562 deferred clock rewind semantics so long pauses or aged
/// snapshots never inject multi-second timer jumps that trigger guest RCU stalls.
pub const MAX_RESUME_CLOCK_ADVANCE_NS: u64 = 50_000_000;

/// Computes a strictly monotonic per-fork virtual counter (`CNTVCT_EL0`) starting value.
/// Adds a small bounded positive jitter (`1..=4096` ticks) derived from host CSPRNG so:
/// 1. Guest `mach_absolute_time()` never regresses backwards across snapshot restore.
/// 2. Concurrent forks never observe identical virtual counter values at resume.
/// 3. Pending `CNTV_CVAL_EL0` guest timer deadlines remain valid (jitter < 200 us at 24 MHz).
pub fn compute_fork_cntvct(saved: u64, csprng_u64: u64) -> u64 {
    let delta = 1 + (csprng_u64 & 0x0fff);
    saved.saturating_add(delta)
}

/// Computes the clamped monotonic guest clock (nanoseconds) after a pause of `elapsed_ns`.
/// Caps forward jumps to `max_advance_ns` while guaranteeing strict forward progress
/// (`>= +1 ns`) whenever `elapsed_ns > 0` and `max_advance_ns > 0`.
#[cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]
#[must_use]
pub const fn clamp_resumed_clock_ns(saved_ns: u64, elapsed_ns: u64, max_advance_ns: u64) -> u64 {
    if elapsed_ns == 0 || max_advance_ns == 0 {
        return saved_ns;
    }
    let advance = if elapsed_ns < max_advance_ns {
        elapsed_ns
    } else {
        max_advance_ns
    };
    saved_ns.saturating_add(advance)
}

/// Computes the clamped x86_64 TSC value after a pause of `elapsed_ns` at `tsc_khz`.
#[cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]
#[must_use]
pub const fn compute_resumed_tsc(
    saved_tsc: u64,
    elapsed_ns: u64,
    tsc_khz: u64,
    max_advance_ns: u64,
) -> u64 {
    if elapsed_ns == 0 || tsc_khz == 0 || max_advance_ns == 0 {
        return saved_tsc;
    }
    let clamped_ns = if elapsed_ns < max_advance_ns {
        elapsed_ns
    } else {
        max_advance_ns
    };
    let ticks = ((clamped_ns as u128) * (tsc_khz as u128)) / 1_000_000u128;
    let delta = if ticks == 0 {
        1u64
    } else if ticks > u64::MAX as u128 {
        u64::MAX
    } else {
        ticks as u64
    };
    saved_tsc.saturating_add(delta)
}

/// Computes the clamped AArch64 `CNTVCT_EL0` counter value after a pause of `elapsed_ns`
/// at architectural counter frequency `cntfrq_hz`.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
#[must_use]
pub const fn compute_resumed_cntvct(
    saved_cntvct: u64,
    elapsed_ns: u64,
    cntfrq_hz: u64,
    max_advance_ns: u64,
) -> u64 {
    if elapsed_ns == 0 || cntfrq_hz == 0 || max_advance_ns == 0 {
        return saved_cntvct;
    }
    let clamped_ns = if elapsed_ns < max_advance_ns {
        elapsed_ns
    } else {
        max_advance_ns
    };
    let ticks = ((clamped_ns as u128) * (cntfrq_hz as u128)) / 1_000_000_000u128;
    let delta = if ticks == 0 {
        1u64
    } else if ticks > u64::MAX as u128 {
        u64::MAX
    } else {
        ticks as u64
    };
    saved_cntvct.saturating_add(delta)
}

/// Splits an x86_64 MSR restore list into `(normal_msrs, tsc_val, tsc_deadline_val)`.
///
/// When `strip_tsc` is true (secondary vCPUs after `KVM_VCPU_TSC_OFFSET` synchronization from
/// vCPU 0), `MSR_IA32_TSC` (`0x10`) is omitted from `normal_msrs` so writing it does not perturb
/// the aligned TSC offset. `MSR_IA32_TSC_DEADLINE` (`0x6e0`) is always split out so callers arm
/// it last after LAPIC and TSC synchronization complete.
#[cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]
pub fn split_x86_msrs_for_tsc_sync(
    msrs: &[(u32, u64)],
    strip_tsc: bool,
) -> (Vec<(u32, u64)>, Option<u64>, Option<u64>) {
    const MSR_IA32_TSC_IDX: u32 = 0x0000_0010;
    const MSR_IA32_TSC_DEADLINE_IDX: u32 = 0x0000_06e0;

    let mut normal = Vec::with_capacity(msrs.len());
    let mut tsc = None;
    let mut deadline = None;
    for &(index, data) in msrs {
        if index == MSR_IA32_TSC_DEADLINE_IDX {
            deadline = Some(data);
        } else if index == MSR_IA32_TSC_IDX {
            tsc = Some(data);
            if !strip_tsc {
                normal.push((index, data));
            }
        } else {
            normal.push((index, data));
        }
    }
    (normal, tsc, deadline)
}

/// Validates a control-socket snapshot directory path before writing snapshot files.
pub fn validate_snapshot_dir(raw: &str) -> Result<std::path::PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err("invalid snapshot directory path".to_string());
    }
    let p = Path::new(raw);
    if !p.is_absolute() {
        return Err("snapshot directory path must be absolute".to_string());
    }
    for comp in p.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err("snapshot directory path must not contain '..'".to_string());
        }
    }
    let meta = std::fs::symlink_metadata(p)
        .map_err(|e| format!("stat snapshot dir '{}': {e}", p.display()))?;
    if !meta.is_dir() {
        return Err(format!("snapshot target '{}' is not a directory", p.display()));
    }
    Ok(p.to_path_buf())
}

/// Provably safe ARM64 Linux KVM register and vGIC restore filtering.
///
/// A freshly initialized KVM vCPU (`KVM_ARM_VCPU_INIT`, never run) and freshly
/// initialized vGIC (`KVM_CREATE_DEVICE(VGIC_V3/V2)` + `KVM_DEV_ARM_VGIC_CTRL_INIT`)
/// already hold deterministic architectural reset values for read-only ID/cache
/// registers, untouched FP/SIMD/debug registers, and default SPI/LPI/active slots.
/// Skipping only those provably redundant ioctls cuts ARM64 restore syscalls by
/// ~45-65% while preserving 100% of live architectural state and cross-CPU migration
/// safety.
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64")),
    allow(dead_code)
)]
pub mod arm64_kvm_restore {
    use super::{VcpuReg, VcpuSnapshot, VgicItsSnapshot, MAX_VGIC_ITS_REGS};
    use crate::boot::GicVersion;

    // GICv3 ITS register offsets (ARM IHI 0069 / Linux KVM KVM_DEV_ARM_VGIC_GRP_ITS_REGS).
    pub const GITS_CTLR: u64 = 0x0000;
    pub const GITS_IIDR: u64 = 0x0004;
    pub const GITS_CBASER: u64 = 0x0080;
    pub const GITS_CWRITER: u64 = 0x0088;
    pub const GITS_CREADR: u64 = 0x0090;
    pub const GITS_BASER_BASE: u64 = 0x0100;
    pub const GITS_BASER_COUNT: usize = 8;

    /// Returns true if `off` is a valid architectural GICv3 ITS state register offset.
    pub const fn is_valid_vgic_its_reg_offset(off: u64) -> bool {
        if matches!(
            off,
            GITS_CTLR | GITS_IIDR | GITS_CBASER | GITS_CWRITER | GITS_CREADR
        ) {
            return true;
        }
        off >= GITS_BASER_BASE
            && off < GITS_BASER_BASE + (GITS_BASER_COUNT as u64) * 8
            && ((off - GITS_BASER_BASE) & 7) == 0
    }

    /// Validates `VgicItsSnapshot` alignment, register allowlist, uniqueness, and mandatory
    /// register presence (`GITS_IIDR`, `GITS_CBASER`, `GITS_CREADR`, `GITS_CWRITER`,
    /// `GITS_BASER[0..7]`, `GITS_CTLR`).
    pub fn validate_vgic_its_snapshot(its: &VgicItsSnapshot) -> Result<(), String> {
        if its.base_addr == 0 || (its.base_addr & 0xffff) != 0 {
            return Err(format!(
                "invalid vgic_its snapshot base_addr {:#x} (must be non-zero 64 KiB aligned)",
                its.base_addr
            ));
        }
        if its.regs.len() > MAX_VGIC_ITS_REGS {
            return Err(format!(
                "vgic_its snapshot register count {} exceeds limit {MAX_VGIC_ITS_REGS}",
                its.regs.len()
            ));
        }
        let mut seen = Vec::with_capacity(its.regs.len());
        let mut has_iidr = false;
        let mut has_cbaser = false;
        let mut has_creadr = false;
        let mut has_cwriter = false;
        let mut has_ctlr = false;
        let mut baser_mask: u8 = 0;
        for &(off, _) in &its.regs {
            if !is_valid_vgic_its_reg_offset(off) {
                return Err(format!(
                    "unsupported vgic_its snapshot register offset {off:#x}"
                ));
            }
            if seen.contains(&off) {
                return Err(format!(
                    "duplicate vgic_its snapshot register offset {off:#x}"
                ));
            }
            seen.push(off);
            match off {
                GITS_IIDR => has_iidr = true,
                GITS_CBASER => has_cbaser = true,
                GITS_CREADR => has_creadr = true,
                GITS_CWRITER => has_cwriter = true,
                GITS_CTLR => has_ctlr = true,
                _ => {
                    let idx = ((off - GITS_BASER_BASE) / 8) as usize;
                    if idx < GITS_BASER_COUNT {
                        baser_mask |= 1u8 << idx;
                    }
                }
            }
        }
        if !(has_iidr
            && has_cbaser
            && has_creadr
            && has_cwriter
            && has_ctlr
            && baser_mask == u8::MAX)
        {
            return Err(
                "vgic_its snapshot missing mandatory register (require IIDR, CBASER, CREADR, CWRITER, BASER[0..7], CTLR)"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Returns ITS registers ordered strictly per Linux KVM restore requirements:
    /// `GITS_IIDR -> GITS_CBASER -> GITS_CREADR -> GITS_CWRITER -> GITS_BASER[0..7]`
    /// before `KVM_DEV_ARM_ITS_RESTORE_TABLES`, plus `GITS_CTLR` to write last.
    pub fn ordered_vgic_its_restore_regs(
        its: &VgicItsSnapshot,
    ) -> Result<(Vec<(u64, u64)>, u64), String> {
        validate_vgic_its_snapshot(its)?;
        let find_reg = |target: u64| -> Option<u64> {
            its.regs
                .iter()
                .find_map(|&(off, val)| (off == target).then_some(val))
        };
        let mut pre_table = Vec::with_capacity(4 + GITS_BASER_COUNT);
        for off in [GITS_IIDR, GITS_CBASER, GITS_CREADR, GITS_CWRITER] {
            let val = find_reg(off).ok_or_else(|| format!("missing mandatory ITS reg {off:#x}"))?;
            pre_table.push((off, val));
        }
        for i in 0..GITS_BASER_COUNT {
            let off = GITS_BASER_BASE + (i as u64) * 8;
            let val = find_reg(off).ok_or_else(|| format!("missing mandatory GITS_BASER{i}"))?;
            pre_table.push((off, val));
        }
        let ctlr = find_reg(GITS_CTLR).ok_or_else(|| "missing mandatory GITS_CTLR".to_string())?;
        Ok((pre_table, ctlr))
    }

    /// Splits a 64-bit GICv3 Distributor/Redistributor register (`GICD_IROUTER`,
    /// `GICR_PROPBASER`, `GICR_PENDBASER`) into `(lo_u32, hi_u32)` for Linux KVM's 32-bit
    /// `KVM_DEV_ARM_VGIC_GRP_{DIST,REDIST}_REGS` ioctl ABI.
    #[inline]
    pub const fn split_u64_le(val: u64) -> (u32, u32) {
        (val as u32, (val >> 32) as u32)
    }

    /// Combines `(lo_u32, hi_u32)` read via two 32-bit KVM vGIC ioctls (`attr` and `attr + 4`)
    /// into a full 64-bit architectural register value without truncating bits `[63:32]`.
    #[inline]
    pub const fn join_u32_le(lo: u32, hi: u32) -> u64 {
        (lo as u64) | ((hi as u64) << 32)
    }

    /// Reads a 64-bit vGIC register through two 32-bit accesses at `attr` and `attr + 4`.
    pub fn gic_read_u64_split32<E>(
        attr: u64,
        mut read_u32: impl FnMut(u64) -> Result<u32, E>,
    ) -> Result<u64, E> {
        let lo = read_u32(attr)?;
        let hi = read_u32(attr + 4)?;
        Ok(join_u32_le(lo, hi))
    }

    /// Writes a 64-bit vGIC register through two 32-bit accesses at `attr` and `attr + 4`.
    pub fn gic_write_u64_split32<E>(
        attr: u64,
        val: u64,
        mut write_u32: impl FnMut(u64, u32) -> Result<(), E>,
    ) -> Result<(), E> {
        let (lo, hi) = split_u64_le(val);
        write_u32(attr, lo)?;
        write_u32(attr + 4, hi)
    }

    /// Evaluates an errno returned by `KVM_DEV_ARM_VGIC_SAVE_PENDING_TABLES`.
    /// When ITS is active (`has_its == true`), every error fails closed; when ITS is absent,
    /// only `ENXIO`/`EOPNOTSUPP` is ignored as expected.
    pub fn check_save_pending_tables_errno(has_its: bool, errno: i32) -> Result<(), String> {
        if !has_its && matches!(errno, libc::ENXIO | libc::EOPNOTSUPP) {
            return Ok(());
        }
        Err(format!(
            "VGIC_V3 SAVE_PENDING_TABLES failed (has_its={has_its}, errno={errno})"
        ))
    }

    /// Returns true only when `vcpus` is non-empty and every vCPU snapshot carries an
    /// identical, non-empty set of `KVM_REG_ARM_DEMUX` cache geometry registers, making it
    /// safe to skip host `probe_host_cache_geometry()` during KVM restore initialization.
    pub fn snapshot_has_complete_demux_coverage(vcpus: &[VcpuSnapshot]) -> bool {
        let Some(first) = vcpus.first() else {
            return false;
        };
        let mut baseline: Vec<u64> = first
            .regs
            .iter()
            .map(|r| r.id)
            .filter(|&id| ((id as u32) & KVM_REG_ARM_COPROC_MASK) == KVM_REG_ARM_DEMUX)
            .collect();
        if baseline.is_empty() {
            return false;
        }
        baseline.sort_unstable();
        baseline.dedup();
        for vcpu in &vcpus[1..] {
            let mut ids: Vec<u64> = vcpu
                .regs
                .iter()
                .map(|r| r.id)
                .filter(|&id| ((id as u32) & KVM_REG_ARM_COPROC_MASK) == KVM_REG_ARM_DEMUX)
                .collect();
            ids.sort_unstable();
            ids.dedup();
            if ids != baseline {
                return false;
            }
        }
        true
    }

    // Linux UAPI ARM64 KVM register ID bitfields (arch/arm64/include/uapi/asm/kvm.h).
    // Verified at compile time against `kvm_bindings` in `kvm.rs` on Linux ARM64.
    pub const KVM_REG_ARM64: u64 = 0x6000_0000_0000_0000;
    pub const KVM_REG_SIZE_U32: u64 = 0x0020_0000_0000_0000;
    pub const KVM_REG_SIZE_U64: u64 = 0x0030_0000_0000_0000;
    pub const KVM_REG_SIZE_U128: u64 = 0x0040_0000_0000_0000;
    pub const KVM_REG_ARM_COPROC_MASK: u32 = 0x0fff_0000;
    pub const KVM_REG_ARM_CORE: u32 = 0x0010_0000;
    pub const KVM_REG_ARM_DEMUX: u32 = 0x0011_0000;
    pub const KVM_REG_ARM64_SYSREG: u32 = 0x0013_0000;
    pub const KVM_REG_ARM_FW: u32 = 0x0014_0000;
    pub const KVM_REG_ARM_FW_FEAT_BMAP: u32 = 0x0016_0000;

    pub const SYSREG_OP0_MASK: u64 = 0x0000_c000;
    pub const SYSREG_OP0_SHIFT: u32 = 14;
    pub const SYSREG_OP1_MASK: u64 = 0x0000_3800;
    pub const SYSREG_OP1_SHIFT: u32 = 11;
    pub const SYSREG_CRN_MASK: u64 = 0x0000_0780;
    pub const SYSREG_CRN_SHIFT: u32 = 7;
    pub const SYSREG_CRM_MASK: u64 = 0x0000_0078;
    pub const SYSREG_CRM_SHIFT: u32 = 3;
    pub const SYSREG_OP2_MASK: u64 = 0x0000_0007;

    pub const KVM_REG_ARM_CORE_IDX_MASK: u64 = 0xffff;
    // 32-bit word offsets inside `struct kvm_regs`:
    // - `spsr[1..5]` (AArch32 banked SPSR_ABT/UND/IRQ/FIQ): bytes 296..328 -> words 74..=80
    // - `fp_regs.vregs[0..32]`: bytes 336..848 -> words 84..=208 (step 4)
    // - `fp_regs.fpsr` / `fp_regs.fpcr`: bytes 848 / 852 -> words 212 / 213
    pub const CORE_IDX_SPSR1: u64 = 74;
    pub const CORE_IDX_SPSR4: u64 = 80;
    pub const CORE_IDX_VREG0: u64 = 84;
    pub const CORE_IDX_VREG31: u64 = 208;
    pub const CORE_IDX_FPSR: u64 = 212;
    pub const CORE_IDX_FPCR: u64 = 213;

    pub const fn sysreg_id(op0: u64, op1: u64, crn: u64, crm: u64, op2: u64) -> u64 {
        KVM_REG_ARM64
            | KVM_REG_SIZE_U64
            | (KVM_REG_ARM64_SYSREG as u64)
            | ((op0 << SYSREG_OP0_SHIFT) & SYSREG_OP0_MASK)
            | ((op1 << SYSREG_OP1_SHIFT) & SYSREG_OP1_MASK)
            | ((crn << SYSREG_CRN_SHIFT) & SYSREG_CRN_MASK)
            | ((crm << SYSREG_CRM_SHIFT) & SYSREG_CRM_MASK)
            | (op2 & SYSREG_OP2_MASK)
    }

    pub const SYSREG_MIDR_EL1: u64 = sysreg_id(3, 0, 0, 0, 0);
    pub const SYSREG_MPIDR_EL1: u64 = sysreg_id(3, 0, 0, 0, 5);
    pub const SYSREG_ID_AA64MMFR0_EL1: u64 = sysreg_id(3, 0, 0, 7, 0);

    // GIC Distributor / Redistributor / CPU interface register offsets.
    pub const GICD_CTLR: u32 = 0x0000;
    pub const GICD_STATUSR: u32 = 0x0010;
    pub const GICD_IGROUPR: u32 = 0x0080;
    pub const GICD_IGROUPR_END: u32 = 0x0100;
    pub const GICD_ISENABLER: u32 = 0x0100;
    pub const GICD_ISENABLER_END: u32 = 0x0180;
    pub const GICD_ISPENDR: u32 = 0x0200;
    pub const GICD_ISPENDR_END: u32 = 0x0280;
    pub const GICD_ISACTIVER: u32 = 0x0300;
    pub const GICD_ISACTIVER_END: u32 = 0x0380;
    pub const GICD_IPRIORITYR: u32 = 0x0400;
    pub const GICD_IPRIORITYR_END: u32 = 0x0800;
    pub const GICD_ITARGETSR: u32 = 0x0800;
    pub const GICD_ITARGETSR_END: u32 = 0x0c00;
    pub const GICD_ICFGR: u32 = 0x0c00;
    pub const GICD_ICFGR_END: u32 = 0x0d00;
    pub const GICD_SPENDSGIR: u32 = 0x0f20;
    pub const GICD_SPENDSGIR_END: u32 = 0x0f30;
    pub const GICD_IROUTER: u32 = 0x6100;
    pub const GICD_IROUTER_END: u32 = 0x8000;

    pub const GICR_CTLR: u32 = 0x0000;
    pub const GICR_STATUSR: u32 = 0x0010;
    pub const GICR_WAKER: u32 = 0x0014;
    pub const GICR_PROPBASER: u32 = 0x0070;
    pub const GICR_PENDBASER: u32 = 0x0078;
    pub const GICR_SGI_BASE: u32 = 0x10000;

    pub const GICC_CTLR: u32 = 0x0000;
    pub const GICC_PMR: u32 = 0x0004;
    pub const GICC_BPR: u32 = 0x0008;
    pub const GICC_ABPR: u32 = 0x001c;
    pub const GICC_APR0: u32 = 0x00d0;
    pub const GICC_APR_END: u32 = 0x00e0;

    pub const GIC_SGI_ICFGR_RESET: u32 = 0xaaaa_aaaa;

    pub const fn vgic_v3_sysreg(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
        (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
    }

    #[inline]
    pub fn decode_sysreg(reg_id: u64) -> (u64, u64, u64, u64, u64) {
        let op0 = (reg_id & SYSREG_OP0_MASK) >> SYSREG_OP0_SHIFT;
        let op1 = (reg_id & SYSREG_OP1_MASK) >> SYSREG_OP1_SHIFT;
        let crn = (reg_id & SYSREG_CRN_MASK) >> SYSREG_CRN_SHIFT;
        let crm = (reg_id & SYSREG_CRM_MASK) >> SYSREG_CRM_SHIFT;
        let op2 = reg_id & SYSREG_OP2_MASK;
        (op0, op1, crn, crm, op2)
    }

    #[inline]
    pub fn is_all_zero(data: &[u8]) -> bool {
        !data.is_empty() && data.iter().all(|&b| b == 0)
    }

    /// Returns true ONLY for read-only architectural ID and cache geometry registers
    /// (excluding `MPIDR_EL1` which is matched per-vCPU, and excluding writable `CSSELR_EL1`).
    pub fn is_readonly_id_or_cache_reg(reg_id: u64) -> bool {
        let coproc = (reg_id as u32) & KVM_REG_ARM_COPROC_MASK;
        if coproc == KVM_REG_ARM_DEMUX {
            return true;
        }
        if coproc != KVM_REG_ARM64_SYSREG {
            return false;
        }
        let (op0, op1, crn, crm, op2) = decode_sysreg(reg_id);
        if op0 != 3 || crn != 0 {
            return false;
        }
        match op1 {
            // MIDR_EL1 (3,0,0,0,0), REVIDR_EL1 (3,0,0,0,6), and all ID_* / MVFR* /
            // ID_AA64* / GMID_EL1 (crm 1..=7). Explicitly excludes MPIDR_EL1 (crm=0, op2=5).
            0 => (crm == 0 && matches!(op2, 0 | 6)) || (1..=7).contains(&crm),
            // CCSIDR_EL1 (0), CLIDR_EL1 (1), CCSIDR2_EL1 (2), AIDR_EL1 (7).
            1 => crm == 0 && matches!(op2, 0 | 1 | 2 | 7),
            // CTR_EL0 (1), DCZID_EL0 (7). Note: CSSELR_EL1 (op1=2) is writable and never skipped.
            3 => crm == 0 && matches!(op2, 1 | 7),
            _ => false,
        }
    }

    /// Returns true for VM-scoped KVM ARM firmware registers (`KVM_REG_ARM_FW*`).
    pub fn is_vm_wide_fw_reg(reg_id: u64) -> bool {
        let coproc = (reg_id as u32) & KVM_REG_ARM_COPROC_MASK;
        coproc == KVM_REG_ARM_FW || coproc == KVM_REG_ARM_FW_FEAT_BMAP
    }

    /// Returns true ONLY for registers provably reset to 0 by Linux KVM `KVM_ARM_VCPU_INIT`:
    /// - `fp_regs` (`V0..V31`, `FPSR`, `FPCR`) and AArch32 banked `spsr[1..5]`
    /// - Hardware debug registers (`DBGBVR/BCR/WVR/WCR`, `MDSCR_EL1`, `MDCCINT_EL1`,
    ///   `OSDLR_EL1`, `DBGCLAIMSET/CLR_EL1`; explicitly excludes `OSLSR_EL1` which resets to 0x8)
    /// - Verified `reset_val(..., 0)` sysregs (`CPACR_EL1`, `ZCR_EL1`, `DISR_EL1`,
    ///   `CONTEXTIDR_EL1`, `CNTKCTL_EL1`, `PMUSERENR_EL0`)
    ///
    /// NEVER matches live architectural state (`X0..X30`, `SP`, `PC`, `PSTATE`, `SP_EL1`,
    /// `ELR_EL1`, `SPSR_EL1`, `TTBR0/1`, `TCR`, `SCTLR`, `MAIR`, `VBAR`, `TPIDR*`, timers,
    /// `CSSELR_EL1`, `reset_unknown` sysregs, PAC keys, `FPEXC32_EL2`, or `PMCR_EL0`).
    pub fn is_reset_zero_reg(reg_id: u64) -> bool {
        let coproc = (reg_id as u32) & KVM_REG_ARM_COPROC_MASK;
        if coproc == KVM_REG_ARM_CORE {
            let idx = reg_id & KVM_REG_ARM_CORE_IDX_MASK;
            let is_spsr_banked = (CORE_IDX_SPSR1..=CORE_IDX_SPSR4).contains(&idx)
                && (idx - CORE_IDX_SPSR1).is_multiple_of(2);
            let is_vreg = (CORE_IDX_VREG0..=CORE_IDX_VREG31).contains(&idx)
                && (idx - CORE_IDX_VREG0).is_multiple_of(4);
            return is_spsr_banked || is_vreg || idx == CORE_IDX_FPSR || idx == CORE_IDX_FPCR;
        }
        if coproc != KVM_REG_ARM64_SYSREG {
            return false;
        }
        let (op0, op1, crn, crm, op2) = decode_sysreg(reg_id);
        match (op0, op1) {
            (2, 0) => {
                (crn == 0 && (4..=7).contains(&op2))
                    || (crn == 0 && crm == 2 && matches!(op2, 0 | 2))
                    || (crn == 1 && crm == 3 && op2 == 4)
                    || (crn == 7 && matches!(crm, 8 | 9) && op2 == 6)
            }
            (3, 0) => matches!(
                (crn, crm, op2),
                (1, 0, 2) | (1, 2, 0) | (12, 1, 1) | (13, 0, 1) | (14, 1, 0)
            ),
            (3, 3) => (crn, crm, op2) == (9, 14, 0),
            _ => false,
        }
    }

    /// Builds an O(1) lookup table of vCPU 0 register values for multi-vCPU restore.
    pub fn build_vcpu0_reg_map(regs: &[VcpuReg]) -> std::collections::HashMap<u64, &[u8]> {
        let mut map = std::collections::HashMap::with_capacity(regs.len());
        for r in regs {
            map.insert(r.id, r.data.as_slice());
        }
        map
    }

    /// Decides whether restoring `(reg_id, data)` via `KVM_SET_ONE_REG` is provably
    /// redundant on a freshly initialized vCPU, using O(1) `vcpu0_map` lookup and
    /// optionally forcing restoration of `KVM_REG_ARM_DEMUX` (`CCSIDR_EL1`) registers
    /// when host cache-geometry sysfs probing was skipped at restore init.
    #[allow(clippy::too_many_arguments)]
    pub fn should_skip_reg_restore_fast(
        reg_id: u64,
        data: &[u8],
        cpu_idx: usize,
        expected_mpidr: u64,
        same_host_cpu: bool,
        restore_demux_regs: bool,
        vcpu0_map: Option<&std::collections::HashMap<u64, &[u8]>>,
    ) -> bool {
        if reg_id == SYSREG_MPIDR_EL1 {
            return data == expected_mpidr.to_le_bytes();
        }
        if restore_demux_regs && (((reg_id as u32) & KVM_REG_ARM_COPROC_MASK) == KVM_REG_ARM_DEMUX)
        {
            return false;
        }
        if is_readonly_id_or_cache_reg(reg_id) {
            if same_host_cpu {
                return true;
            }
            if cpu_idx > 0 {
                if let Some(base) = vcpu0_map {
                    if base.get(&reg_id).is_some_and(|&v| v == data) {
                        return true;
                    }
                }
            }
            return false;
        }
        if is_vm_wide_fw_reg(reg_id) {
            if cpu_idx > 0 {
                if let Some(base) = vcpu0_map {
                    if base.get(&reg_id).is_some_and(|&v| v == data) {
                        return true;
                    }
                }
            }
            return false;
        }
        is_reset_zero_reg(reg_id) && is_all_zero(data)
    }

    /// Decides whether restoring `(reg_id, data)` via `KVM_SET_ONE_REG` is provably
    /// redundant on a freshly initialized vCPU.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn should_skip_reg_restore(
        reg_id: u64,
        data: &[u8],
        cpu_idx: usize,
        expected_mpidr: u64,
        same_host_cpu: bool,
        vcpu0_regs: Option<&[VcpuReg]>,
    ) -> bool {
        if reg_id == SYSREG_MPIDR_EL1 {
            return data == expected_mpidr.to_le_bytes();
        }
        if is_readonly_id_or_cache_reg(reg_id) {
            if same_host_cpu {
                return true;
            }
            if cpu_idx > 0 {
                if let Some(base) = vcpu0_regs {
                    if base.iter().any(|r| r.id == reg_id && r.data.as_slice() == data) {
                        return true;
                    }
                }
            }
            return false;
        }
        if is_vm_wide_fw_reg(reg_id) {
            if cpu_idx > 0 {
                if let Some(base) = vcpu0_regs {
                    if base.iter().any(|r| r.id == reg_id && r.data.as_slice() == data) {
                        return true;
                    }
                }
            }
            return false;
        }
        is_reset_zero_reg(reg_id) && is_all_zero(data)
    }

    /// Returns true if a shared Distributor 32-bit register equals the fresh KVM vGIC
    /// reset value (`kvm_vgic_dist_init`). Never skips `GICD_CTLR` or any non-default IRQ state.
    pub fn should_skip_vgic_dist_u32(gic_version: GicVersion, off: u32, val: u32) -> bool {
        if off == GICD_CTLR {
            return false;
        }
        if off == GICD_STATUSR {
            return val == 0;
        }
        if (GICD_IGROUPR + 4..GICD_IGROUPR_END).contains(&off) {
            return match gic_version {
                GicVersion::V3 => val == u32::MAX,
                GicVersion::V2 => val == 0,
            };
        }
        if (GICD_ISENABLER + 4..GICD_ISENABLER_END).contains(&off)
            || (GICD_ISPENDR + 4..GICD_ISPENDR_END).contains(&off)
            || (GICD_ISACTIVER + 4..GICD_ISACTIVER_END).contains(&off)
            || (GICD_IPRIORITYR + 0x20..GICD_IPRIORITYR_END).contains(&off)
            || (GICD_ICFGR + 8..GICD_ICFGR_END).contains(&off)
        {
            return val == 0;
        }
        if gic_version == GicVersion::V2
            && (GICD_ITARGETSR + 0x20..GICD_ITARGETSR_END).contains(&off)
        {
            return val == 0;
        }
        false
    }

    /// Returns true if a GICv3 `GICD_IROUTER` entry matches the fresh KVM default
    /// (`irq->mpidr = 0`, `irq->target_vcpu = vcpu0`).
    pub fn should_skip_vgic_dist_u64(vcpu0_aff_is_zero: bool, off: u32, val: u64) -> bool {
        vcpu0_aff_is_zero && (GICD_IROUTER..GICD_IROUTER_END).contains(&off) && val == 0
    }

    /// Returns true if a GICv3 Redistributor 32-bit register matches its fresh KVM reset value.
    /// Never skips `GICR_CTLR`, `GICR_WAKER`, or `GICR_ISENABLER0`.
    pub fn should_skip_vgic_redist_u32(off: u32, val: u32) -> bool {
        if off == GICR_STATUSR {
            return val == 0;
        }
        if off == GICR_SGI_BASE + GICD_IGROUPR {
            return val == u32::MAX;
        }
        if off == GICR_SGI_BASE + GICD_ISPENDR || off == GICR_SGI_BASE + GICD_ISACTIVER {
            return val == 0;
        }
        if (GICR_SGI_BASE + GICD_IPRIORITYR..GICR_SGI_BASE + GICD_IPRIORITYR + 0x20).contains(&off)
        {
            return val == 0;
        }
        if off == GICR_SGI_BASE + GICD_ICFGR {
            return val == GIC_SGI_ICFGR_RESET;
        }
        if off == GICR_SGI_BASE + GICD_ICFGR + 4 {
            return val == 0;
        }
        false
    }

    /// GICv3 `GICR_PROPBASER` and `GICR_PENDBASER` are never skipped.
    pub fn should_skip_vgic_redist_u64(_off: u32, _val: u64) -> bool {
        false
    }

    /// Returns true only for GICv3 active priority sysregs (`ICC_AP0R0..3`, `ICC_AP1R0..3`)
    /// whose saved value is 0. Never skips `ICC_{SRE,CTLR,PMR,BPR0,BPR1,IGRPEN0,IGRPEN1}_EL1`.
    pub fn should_skip_vgic_cpu_sysreg(enc: u32, val: u64) -> bool {
        if val != 0 {
            return false;
        }
        matches!(
            enc,
            x if x == vgic_v3_sysreg(3, 0, 12, 8, 4)
                || x == vgic_v3_sysreg(3, 0, 12, 8, 5)
                || x == vgic_v3_sysreg(3, 0, 12, 8, 6)
                || x == vgic_v3_sysreg(3, 0, 12, 8, 7)
                || x == vgic_v3_sysreg(3, 0, 12, 9, 0)
                || x == vgic_v3_sysreg(3, 0, 12, 9, 1)
                || x == vgic_v3_sysreg(3, 0, 12, 9, 2)
                || x == vgic_v3_sysreg(3, 0, 12, 9, 3)
        )
    }

    /// Returns true if a GICv2 per-vCPU banked Distributor register matches its fresh reset value.
    /// Never skips banked `GICD_ISENABLER` (offset 0x0100).
    pub fn should_skip_vgic_v2_banked_dist(off: u32, val: u32) -> bool {
        if off == GICD_IGROUPR
            || off == GICD_ISPENDR
            || off == GICD_ISACTIVER
            || (GICD_IPRIORITYR..GICD_IPRIORITYR + 0x20).contains(&off)
            || off == GICD_ICFGR + 4
            || (GICD_SPENDSGIR..GICD_SPENDSGIR_END).contains(&off)
        {
            return val == 0;
        }
        if off == GICD_ICFGR {
            return val == GIC_SGI_ICFGR_RESET;
        }
        false
    }

    /// Returns true only for GICv2 active priority registers (`GICC_APR0..3`) whose saved value is 0.
    /// Never skips `GICC_CTLR`, `GICC_PMR`, `GICC_BPR`, or `GICC_ABPR`.
    pub fn should_skip_vgic_v2_cpu_reg(off: u32, val: u32) -> bool {
        val == 0 && (GICC_APR0..GICC_APR_END).contains(&off)
    }

    /// Fresh KVM vGIC initializes all PPI and SPI line levels to 0.
    #[inline]
    pub fn should_skip_vgic_level(lvl: u32) -> bool {
        lvl == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::{ecam_layout_for_pa_bits, PL011_SPI};
    use crate::irq::{test_util::MockSpiBackend, SpiMux};
    use crate::memory::GuestMemory;
    use crate::pci::{pci_intx_spi, PciBus, PCI_DEVICE_VIRTIO_NET};
    use crate::pl011::{ConsoleSink, Pl011};
    use crate::pl031::Pl031;
    use crate::virtio::net::{NetChannel, VirtioNet};
    use crate::virtio::pci::VirtioPciDevice;
    use crate::virtio::{
        VIRTIO_F_VERSION_1, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER,
        VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FEATURES_OK,
    };
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_snapshot() -> VmSnapshot {
        let ecam = ecam_layout_for_pa_bits(40);
        let mut spi_sources = [0u64; MAX_SPIS];
        spi_sources[1] = 1;
        spi_sources[4] = 2;

        VmSnapshot {
            meta: SnapshotMeta {
                arch_id: ARCH_AARCH64,
                gic_version: GicVersion::V3,
                host_page_size: 4096,
                ipa_bits: 40,
                ecam_base: ecam.base,
                ecam_size: ecam.size,
                ram_base: RAM_BASE,
                ram_size: MIN_RAM_SIZE as u64,
                ram_nonzero_pages: 42,
                num_cpus: 2,
                guest_mac: [0x02, 0xdc, 0x72, 0xaa, 0xbb, 0xcc],
                disk_sizes: vec![8 * 1024 * 1024 * 1024],
            },
            vcpus: vec![
                VcpuSnapshot {
                    mp_state: 0,
                    mpidr: 0x8000_0000,
                    regs: vec![
                        VcpuReg {
                            id: 0x6030_0000_0010_0000,
                            data: 0x1122_3344_5566_7788u64.to_le_bytes().to_vec(),
                        },
                        VcpuReg {
                            id: 0x6040_0000_0010_0054,
                            data: vec![0xab; 16],
                        },
                    ],
                },
                VcpuSnapshot {
                    mp_state: 0,
                    mpidr: 0x8000_0001,
                    regs: vec![VcpuReg {
                        id: 0x6030_0000_0010_0000,
                        data: 0x9988_7766_5544_3322u64.to_le_bytes().to_vec(),
                    }],
                },
            ],
            vgic: VgicSnapshot {
                gic_version: GicVersion::V3,
                nr_irqs: 128,
                dist_u32: vec![(0x0000, 0x13), (0x0104, 0x0000_00ff)],
                dist_u64: vec![(0x6100, 0)],
                redist_u32: vec![(0, 0x0014, 0), (1, 0x0014, 0)],
                redist_u64: vec![(0, 0x0070, 0x4100_0000)],
                cpu_sysregs: vec![(0, 0xc600, 0xf0)],
                gicv2_banked_dist: vec![],
                gicv2_cpu_regs: vec![],
                level_ppi: vec![(0, 1 << 27), (1, 0)],
                level_spi: vec![(32, 1 << 4)],
                hvf_gic_state: Vec::new(),
            },
            devices: DevicesSnapshot {
                spi_sources,
                pl011: Pl011Snapshot {
                    rx_fifo: b"hi".to_vec(),
                    rsr: 0,
                    ilpr: 0,
                    ibrd: 1,
                    fbrd: 2,
                    lcr_h: 0x70,
                    cr: 0x0301,
                    ifls: 0x12,
                    imsc: 0x10,
                    ris: 0x30,
                    dmacr: 0,
                },
                pl031: Pl031Snapshot {
                    mr: 100,
                    lr: 200,
                    cr: 1,
                    imsc: 0,
                    ris: 0,
                },
                pci: PciBusSnapshot {
                    host_bridge_config: [0u8; 256],
                    slots: vec![PciSlotSnapshot {
                        dev_num: 2,
                        pci_device_id: PCI_DEVICE_VIRTIO_NET,
                        config: [0u8; 256],
                        virtio: VirtioPciSnapshot {
                            device_feature_select: 0,
                            driver_feature_select: 1,
                            driver_features: VIRTIO_F_VERSION_1,
                            device_status: VIRTIO_STATUS_ACKNOWLEDGE
                                | VIRTIO_STATUS_DRIVER
                                | VIRTIO_STATUS_FEATURES_OK
                                | VIRTIO_STATUS_DRIVER_OK,
                            config_generation: 0,
                            queue_select: 0,
                            msix_config_vec: MSIX_NO_VECTOR,
                            queue_msix_vectors: Vec::new(),
                            isr_status: 1,
                            intx_disabled: false,
                            bus_master: true,
                            queues: vec![
                                VirtQueueSnapshot {
                                    size: 256,
                                    enabled: true,
                                    desc_table: RAM_BASE + 0x10000,
                                    avail_ring: RAM_BASE + 0x20000,
                                    used_ring: RAM_BASE + 0x30000,
                                    next_avail: 5,
                                    next_used: 4,
                                },
                                VirtQueueSnapshot {
                                    size: 256,
                                    enabled: true,
                                    desc_table: RAM_BASE + 0x40000,
                                    avail_ring: RAM_BASE + 0x50000,
                                    used_ring: RAM_BASE + 0x60000,
                                    next_avail: 12,
                                    next_used: 12,
                                },
                            ],
                        },
                        msix: None,
                    }],
                },
                domain_ip_cache: Vec::new(),
                virtio_inputs: Vec::new(),
                virtio_sound: None,
                vmgenid: None,
                hvf_meta: None,
            },
        }
    }

    #[test]
    fn snapshot_domain_ip_cache_tlv_roundtrip_and_filtering() {
        use std::net::Ipv4Addr;
        use std::time::Instant;
        use crate::net::egress::{DomainIpCache, EgressPolicy};

        // Empty cache keeps exact legacy encoding with zero trailing TLV bytes.
        let base_snap = sample_snapshot();
        let legacy_bytes = base_snap.encode().unwrap();
        let mut with_dns = sample_snapshot();
        with_dns.devices.domain_ip_cache = vec![
            DomainIpSnapshotEntry {
                domain: "API.Example.COM.".to_string(),
                ipv4: [93, 184, 216, 34],
                remaining_ttl_secs: 999_999, // clamped to 86_400
            },
            DomainIpSnapshotEntry {
                domain: "expired.example.com".to_string(),
                ipv4: [93, 184, 216, 35],
                remaining_ttl_secs: 0, // dropped
            },
            DomainIpSnapshotEntry {
                domain: "private.example.com".to_string(),
                ipv4: [172, 16, 0, 5],
                remaining_ttl_secs: 120,
            },
            DomainIpSnapshotEntry {
                domain: "bad host!.com".to_string(),
                ipv4: [93, 184, 216, 36],
                remaining_ttl_secs: 60, // invalid DNS label dropped
            },
        ];
        let ext_bytes = with_dns.encode().unwrap();
        assert!(ext_bytes.len() > legacy_bytes.len());

        let decoded = VmSnapshot::decode(&ext_bytes).unwrap();
        assert_eq!(decoded.devices.domain_ip_cache.len(), 2);
        assert_eq!(decoded.devices.domain_ip_cache[0].domain, "api.example.com");
        assert_eq!(
            decoded.devices.domain_ip_cache[0].remaining_ttl_secs,
            MAX_SNAPSHOT_DNS_TTL_SECS
        );

        // Restore filters private/blocked IPs and disallowed domains cleanly.
        let mut pol = EgressPolicy::from_spec("public-only,allow-domain=*.example.com").unwrap();
        pol.add_blocked_host_ipv4(Ipv4Addr::new(203, 0, 113, 9));
        let mut entries = decoded.devices.domain_ip_cache;
        entries.push(DomainIpSnapshotEntry {
            domain: "host.example.com".to_string(),
            ipv4: [203, 0, 113, 9],
            remaining_ttl_secs: 60,
        });
        entries.push(DomainIpSnapshotEntry {
            domain: "wireserver.example.com".to_string(),
            ipv4: [168, 63, 129, 16],
            remaining_ttl_secs: 60,
        });
        entries.push(DomainIpSnapshotEntry {
            domain: "other.invalid.org".to_string(),
            ipv4: [1, 1, 1, 1],
            remaining_ttl_secs: 60,
        });
        let now = Instant::now();
        // When policy has no domain allowlist, restore_snapshot populates zero entries.
        let mut no_allow_cache = DomainIpCache::new();
        assert_eq!(
            no_allow_cache.restore_snapshot(&entries, &EgressPolicy::public_only(), now),
            0
        );
        let mut cache = DomainIpCache::new();
        let restored = cache.restore_snapshot(&entries, &pol, now);
        assert_eq!(restored, 1);
        assert!(cache.allows_ip_for_host(
            Ipv4Addr::new(93, 184, 216, 34),
            "api.example.com",
            now
        ));
        assert!(!cache.contains_active_ip(Ipv4Addr::new(172, 16, 0, 5), now));
        assert!(!cache.contains_active_ip(Ipv4Addr::new(203, 0, 113, 9), now));
        assert!(!cache.contains_active_ip(Ipv4Addr::new(168, 63, 129, 16), now));
        assert!(!cache.contains_active_ip(Ipv4Addr::new(1, 1, 1, 1), now));
        let exported = cache.export_snapshot(now);
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].domain, "api.example.com");
        assert_eq!(exported[0].ipv4, [93, 184, 216, 34]);

        // Legacy snapshot without TLV still decodes with empty cache.
        let legacy_dec = VmSnapshot::decode(&legacy_bytes).unwrap();
        assert!(legacy_dec.devices.domain_ip_cache.is_empty());

        // Count > 4096 and malformed entries (zero TTL, non-UTF-8, invalid FQDN) fail closed.
        let mut bad_tlv = Vec::new();
        bad_tlv.extend_from_slice(&SNAP_EXT_TAG_DOMAIN_IP_CACHE.to_le_bytes());
        bad_tlv.extend_from_slice(&4u32.to_le_bytes());
        bad_tlv.extend_from_slice(&((MAX_SNAPSHOT_DOMAIN_IP_ENTRIES as u32) + 1).to_le_bytes());
        assert!(decode_snapshot_extension_tlvs(&bad_tlv).is_err());

        let make_single_tlv = |ttl: u32, dom: &[u8]| -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&1u32.to_le_bytes());
            body.extend_from_slice(&[93, 184, 216, 34]);
            body.extend_from_slice(&ttl.to_le_bytes());
            body.extend_from_slice(&(dom.len() as u16).to_le_bytes());
            body.extend_from_slice(dom);
            let mut out = Vec::new();
            out.extend_from_slice(&SNAP_EXT_TAG_DOMAIN_IP_CACHE.to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&body);
            out
        };
        assert!(decode_snapshot_extension_tlvs(&make_single_tlv(0, b"a.com")).is_err());
        assert!(decode_snapshot_extension_tlvs(&make_single_tlv(60, b"\xff\xfe.com")).is_err());
        assert!(decode_snapshot_extension_tlvs(&make_single_tlv(60, b"bad host!.com")).is_err());
    }

    #[test]
    fn extension_tlvs_roundtrip_unknown_skip_and_fail_closed() {
        let mut snap = sample_snapshot();
        let mut table = [[0u32; 4]; MSIX_VECTORS];
        table[0] = [0x0902_0040, 0, 72, 0];
        table[1] = [0x0902_0040, 0, 73, 1];
        snap.devices.pci.slots[0].virtio.config_generation = 3;
        snap.devices.pci.slots[0].virtio.msix_config_vec = 0;
        snap.devices.pci.slots[0].virtio.queue_msix_vectors = vec![1, 2];
        snap.devices.pci.slots[0].msix = Some(MsixSnapshot {
            enabled: true,
            func_mask: false,
            table,
            pba: 0b10,
        });
        snap.devices.virtio_inputs = vec![
            VirtioInputSnapshot {
                dev_num: 26,
                select: 0x11,
                subsel: 0x01,
                led_state: 0x05,
            },
            VirtioInputSnapshot {
                dev_num: 27,
                select: 0x12,
                subsel: 0x00,
                led_state: 0,
            },
        ];

        let encoded = snap.encode().unwrap();
        let decoded = VmSnapshot::decode(&encoded).unwrap();
        assert_eq!(decoded, snap);

        // Unknown trailing TLV with valid framing is skipped cleanly.
        let mut with_unknown = Vec::new();
        with_unknown.extend_from_slice(&0x7fffu16.to_le_bytes());
        with_unknown.extend_from_slice(&4u32.to_le_bytes());
        with_unknown.extend_from_slice(&[1, 2, 3, 4]);
        append_virtio_input_tlv(&mut with_unknown, &snap.devices.virtio_inputs).unwrap();
        let parsed = decode_snapshot_extension_tlvs(&with_unknown).unwrap();
        assert_eq!(parsed.virtio_inputs, snap.devices.virtio_inputs);

        // VirtioSound TLV roundtrip and corrupt-slot rejection.
        let sound_snap = VirtioSoundSnapshot {
            dev_num: 23,
            streams: vec![
                VirtioSoundStreamSnapshot {
                    stream_id: 0,
                    state: 3,
                    buffer_bytes: 15_360,
                    period_bytes: 3_840,
                    features: 0,
                    channels: 2,
                    format: 19,
                    rate: 7,
                },
                VirtioSoundStreamSnapshot {
                    stream_id: 1,
                    state: 0,
                    buffer_bytes: 0,
                    period_bytes: 0,
                    features: 0,
                    channels: 0,
                    format: 0,
                    rate: 0,
                },
            ],
        };
        let mut snd_tlv = Vec::new();
        append_virtio_sound_tlv(&mut snd_tlv, Some(&sound_snap)).unwrap();
        let parsed_snd = decode_snapshot_extension_tlvs(&snd_tlv).unwrap();
        assert_eq!(parsed_snd.virtio_sound, Some(sound_snap));

        // Duplicate virtio_sound TLV is rejected.
        let mut dup_snd = snd_tlv.clone();
        dup_snd.extend_from_slice(&snd_tlv);
        assert!(decode_snapshot_extension_tlvs(&dup_snd).is_err());

        // Truncated virtio_sound TLV with fewer than 2 streams is rejected fail-closed.
        let truncated_snap = VirtioSoundSnapshot {
            dev_num: 23,
            streams: vec![VirtioSoundStreamSnapshot {
                stream_id: 0,
                state: 0,
                buffer_bytes: 0,
                period_bytes: 0,
                features: 0,
                channels: 0,
                format: 0,
                rate: 0,
            }],
        };
        let mut trunc_tlv = Vec::new();
        append_virtio_sound_tlv(&mut trunc_tlv, Some(&truncated_snap)).unwrap();
        assert!(decode_snapshot_extension_tlvs(&trunc_tlv).is_err());

        // Truncated TLV header and truncated TLV payload fail closed.
        assert!(decode_snapshot_extension_tlvs(&with_unknown[..3]).is_err());
        assert!(decode_snapshot_extension_tlvs(&with_unknown[..with_unknown.len() - 1]).is_err());
    }


    #[test]
    fn snapshot_vmgenid_tlv_roundtrip_legacy_compat_and_rejection() {
        use crate::vmgenid::{
            VMGENID_DEFAULT_REGION_SIZE, VMGENID_FLAG_FORKED, VMGENID_FLAG_HAS_NONCE,
            VMGENID_FLAG_HAS_RAM_PAGE, VMGENID_SPI, VMGENID_TLV_VERSION,
        };

        // 1. Pre-VMGenID legacy payload without any trailing extension bytes decodes cleanly
        //    with vmgenid == None, and re-encoding produces byte-identical output.
        let legacy = sample_snapshot();
        let legacy_raw = legacy.encode().unwrap();
        let legacy_payload_len =
            u32::from_le_bytes(legacy_raw[12..16].try_into().unwrap()) as usize;
        assert_eq!(legacy_raw.len(), HEADER_BYTES + legacy_payload_len);
        let legacy_dec = VmSnapshot::decode(&legacy_raw).unwrap();
        assert_eq!(legacy_dec.devices.vmgenid, None);
        assert_eq!(legacy_dec.encode().unwrap(), legacy_raw);

        // 2. Roundtrip with canonical top-of-RAM VMGenID TLV preserves every field bit-exact
        //    and appends exactly 6 (TLV header) + 72 (VMGENID payload) bytes.
        let mut snap = sample_snapshot();
        let vg = VmGenIdSnapshot {
            version: VMGENID_TLV_VERSION,
            flags: VMGENID_FLAG_HAS_RAM_PAGE | VMGENID_FLAG_HAS_NONCE | VMGENID_FLAG_FORKED,
            spi: VMGENID_SPI,
            ram_gpa: snap.meta.ram_base + snap.meta.ram_size - VMGENID_DEFAULT_REGION_SIZE,
            ram_size: VMGENID_DEFAULT_REGION_SIZE,
            fork_epoch: 7,
            gen_id: [0x12; VMGENID_GUID_LEN],
            instance_nonce: [0x34; VMGENID_NONCE_LEN],
        };
        snap.devices.vmgenid = Some(vg.clone());
        let raw = snap.encode().unwrap();
        assert_eq!(raw.len(), legacy_raw.len() + 6 + VMGENID_TLV_LEN);
        let dec = VmSnapshot::decode(&raw).unwrap();
        assert_eq!(dec.devices.vmgenid.as_ref(), Some(&vg));

        // 3. Duplicate VMGenID TLV fails closed.
        let mut dup = Vec::new();
        append_vmgenid_tlv(&mut dup, Some(&vg)).unwrap();
        append_vmgenid_tlv(&mut dup, Some(&vg)).unwrap();
        assert!(decode_snapshot_extension_tlvs(&dup).is_err());

        // 4. Truncated, bad-version, unknown-flag, bad-SPI, and non-zero reserved wire TLVs fail closed.
        let mut valid_tlv = Vec::new();
        append_vmgenid_tlv(&mut valid_tlv, Some(&vg)).unwrap();
        assert_eq!(valid_tlv.len(), 6 + VMGENID_TLV_LEN);

        assert!(decode_snapshot_extension_tlvs(&valid_tlv[..22]).is_err());
        let mut bad_ver = valid_tlv.clone();
        bad_ver[6..10].copy_from_slice(&2u32.to_le_bytes());
        assert!(decode_snapshot_extension_tlvs(&bad_ver).is_err());

        let mut bad_flags = valid_tlv.clone();
        bad_flags[10..14].copy_from_slice(&0xffff_0000u32.to_le_bytes());
        assert!(decode_snapshot_extension_tlvs(&bad_flags).is_err());

        let mut bad_spi = valid_tlv.clone();
        bad_spi[14..18].copy_from_slice(&(VMGENID_SPI + 1).to_le_bytes());
        assert!(decode_snapshot_extension_tlvs(&bad_spi).is_err());

        let mut bad_rsv = valid_tlv.clone();
        bad_rsv[18..22].copy_from_slice(&1u32.to_le_bytes());
        assert!(decode_snapshot_extension_tlvs(&bad_rsv).is_err());

        // 5. Non-canonical in-RAM GPA (e.g. KERNEL_GPA) fails closed during decode.
        let mut bad_gpa = sample_snapshot();
        bad_gpa.devices.vmgenid = Some(VmGenIdSnapshot {
            ram_gpa: bad_gpa.meta.ram_base + 0x0020_0000,
            ..vg.clone()
        });
        let bad_gpa_raw = bad_gpa.encode().unwrap();
        assert!(VmSnapshot::decode(&bad_gpa_raw).is_err());


        // 7. Restored spi_sources conflict on VMGENID_SPI fails closed during decode.
        let mut spi_conflict = sample_snapshot();
        spi_conflict.devices.spi_sources[VMGENID_SPI as usize] = 1;
        spi_conflict.devices.vmgenid = Some(vg);
        let spi_conflict_raw = spi_conflict.encode().unwrap();
        assert!(VmSnapshot::decode(&spi_conflict_raw).is_err());
    }

    #[test]
    fn snapshot_encode_decode_roundtrip_and_crc32c() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        let snap = sample_snapshot();
        let bytes = snap.encode().unwrap();
        let decoded = VmSnapshot::decode(&bytes).unwrap();
        assert_eq!(decoded, snap);

        let mut hvf_snap = sample_snapshot();
        hvf_snap.meta.arch_id = ARCH_HVF_AARCH64;
        hvf_snap.meta.host_page_size = 16384;
        hvf_snap.vgic.hvf_gic_state = vec![0x5a; 4096];
        let hvf_bytes = hvf_snap.encode().unwrap();
        let hvf_decoded = VmSnapshot::decode(&hvf_bytes).unwrap();
        assert_eq!(hvf_decoded, hvf_snap);
    }

    #[test]
    fn snapshot_rejects_corrupted_truncated_and_oversized_inputs() {
        let snap = sample_snapshot();
        let bytes = snap.encode().unwrap();

        // Bad magic
        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        assert!(VmSnapshot::decode(&bad_magic).is_err());

        // Bad version
        let mut bad_ver = bytes.clone();
        bad_ver[8..12].copy_from_slice(&99u32.to_le_bytes());
        assert!(VmSnapshot::decode(&bad_ver).is_err());

        // Flipped bit in payload fails CRC32C
        let mut bitflip = bytes.clone();
        let mid = bytes.len() / 2;
        bitflip[mid] ^= 0x01;
        assert!(VmSnapshot::decode(&bitflip).is_err());

        // Truncated file
        assert!(VmSnapshot::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(VmSnapshot::decode(&bytes[..10]).is_err());

        // Trailing garbage
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(VmSnapshot::decode(&extra).is_err());

        // Oversized payload_len header
        let mut huge = bytes.clone();
        huge[12..16].copy_from_slice(&((MAX_STATE_PAYLOAD as u32) + 1).to_le_bytes());
        assert!(VmSnapshot::decode(&huge).is_err());

        // Forged valid CRC with bad arch_id
        let mut bad_payload = bytes[HEADER_BYTES..].to_vec();
        bad_payload[0..4].copy_from_slice(&999u32.to_le_bytes());
        let mut forged = Vec::new();
        forged.extend_from_slice(&SNAPSHOT_MAGIC);
        forged.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        forged.extend_from_slice(&(bad_payload.len() as u32).to_le_bytes());
        forged.extend_from_slice(&crc32c(&bad_payload).to_le_bytes());
        forged.extend_from_slice(&bad_payload);
        assert!(VmSnapshot::decode(&forged).is_err());

        // Forged valid CRC with ECAM base + size overflow
        let mut bad_ecam = bytes[HEADER_BYTES..].to_vec();
        // arch(4)+gic(1)+page(4)+ipa(4) = offset 13 (ecam_base: 13..21, ecam_size: 21..29)
        bad_ecam[13..21].copy_from_slice(&u64::MAX.to_le_bytes());
        bad_ecam[21..29].copy_from_slice(&0x1000u64.to_le_bytes());
        let mut forged_ecam = Vec::new();
        forged_ecam.extend_from_slice(&SNAPSHOT_MAGIC);
        forged_ecam.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        forged_ecam.extend_from_slice(&(bad_ecam.len() as u32).to_le_bytes());
        forged_ecam.extend_from_slice(&crc32c(&bad_ecam).to_le_bytes());
        forged_ecam.extend_from_slice(&bad_ecam);
        assert!(VmSnapshot::decode(&forged_ecam).is_err());

        // Forged valid CRC with vCPU count > MAX_SNAP_VCPUS
        let mut bad_cpu = bytes[HEADER_BYTES..].to_vec();
        // arch(4)+gic(1)+page(4)+ipa(4)+ecam(16)+ram(24) = offset 53
        bad_cpu[53..57].copy_from_slice(&((MAX_SNAP_VCPUS as u32) + 1).to_le_bytes());
        let mut forged_cpu = Vec::new();
        forged_cpu.extend_from_slice(&SNAPSHOT_MAGIC);
        forged_cpu.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        forged_cpu.extend_from_slice(&(bad_cpu.len() as u32).to_le_bytes());
        forged_cpu.extend_from_slice(&crc32c(&bad_cpu).to_le_bytes());
        forged_cpu.extend_from_slice(&bad_cpu);
        assert!(VmSnapshot::decode(&forged_cpu).is_err());
    }

    #[test]
    fn device_state_snapshot_and_restore_roundtrip() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend.clone());
        let pl011 = Pl011::new(ConsoleSink::Buffer(Vec::new()), mux.line(PL011_SPI, 0));
        let pl031 = Pl031::new();

        pl011.push_rx(b"ABC");
        pl011.write(0x038, &0x10u32.to_le_bytes()); // UARTIMSC = INT_RX
        pl031.write(0x004, &12345u32.to_le_bytes()); // RTCMR
        pl031.write(0x008, &1_500_000_000u32.to_le_bytes()); // RTCLR shifts offset_secs

        let mac = [0x02, 0xdc, 0x72, 0x10, 0x20, 0x30];
        let vnet = VirtioNet::new(mac, NetChannel::new());
        let spi = pci_intx_spi(2, 1);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(vnet),
            Arc::clone(&mem),
            mux.line(spi, 2),
        ));
        let mut pci = PciBus::new();
        pci.add_virtio_device(2, vpci).unwrap();

        let slot2 = 2u64 << 15;
        pci.ecam_write(slot2 + 0x10, &0x1000_4000u32.to_le_bytes());
        pci.ecam_write(slot2 + 0x04, &0x0006u16.to_le_bytes());
        let bar = 0x1000_4000u64;
        pci.bar_write(bar + 0x14, &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER]);
        pci.bar_write(bar + 0x08, &1u32.to_le_bytes());
        pci.bar_write(bar + 0x0c, &1u32.to_le_bytes());
        pci.bar_write(
            bar + 0x14,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        pci.bar_write(bar + 0x16, &0u16.to_le_bytes());
        pci.bar_write(bar + 0x18, &16u16.to_le_bytes());
        pci.bar_write(bar + 0x20, &(RAM_BASE + 0x1000).to_le_bytes());
        pci.bar_write(bar + 0x28, &(RAM_BASE + 0x2000).to_le_bytes());
        pci.bar_write(bar + 0x30, &(RAM_BASE + 0x3000).to_le_bytes());
        pci.bar_write(bar + 0x1c, &1u16.to_le_bytes());
        pci.bar_write(
            bar + 0x14,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );

        let mux_snap = mux.snapshot();
        let pl011_snap = pl011.snapshot();
        let pl031_snap = pl031.snapshot();
        let pci_snap = pci.snapshot().unwrap();

        // Restore into brand new device instances
        let backend2 = MockSpiBackend::new();
        let mux2 = SpiMux::new(backend2);
        mux2.restore(mux_snap);
        assert_eq!(mux2.snapshot(), mux_snap);

        let pl011_2 = Pl011::new(ConsoleSink::Buffer(Vec::new()), mux2.line(PL011_SPI, 0));
        pl011_2.restore(&pl011_snap).unwrap();
        assert_eq!(pl011_2.snapshot(), pl011_snap);

        let pl031_2 = Pl031::new();
        pl031_2.restore(&pl031_snap);
        assert_eq!(pl031_2.snapshot(), pl031_snap);
        // Wall clock sync: RTCDR reflects current host epoch (> 1.7e9), not old RTCLR (1.5e9)
        let mut rtc = [0u8; 4];
        pl031_2.read(0x000, &mut rtc);
        assert!(u32::from_le_bytes(rtc) > 1_700_000_000);

        let vnet2 = VirtioNet::new(mac, NetChannel::new());
        let vpci2 = Arc::new(VirtioPciDevice::new(
            Box::new(vnet2),
            Arc::clone(&mem),
            mux2.line(spi, 2),
        ));
        let mut pci2 = PciBus::new();
        pci2.add_virtio_device(2, vpci2).unwrap();
        pci2.restore(&pci_snap).unwrap();
        assert_eq!(pci2.snapshot().unwrap(), pci_snap);

        // Verify restored BAR0 routing works immediately
        let mut st = [0u8; 1];
        pci2.bar_read(bar + 0x14, &mut st);
        assert_eq!(
            st[0],
            VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK
        );
    }

    #[test]
    fn sparse_ram_save_and_map_private_cow_isolation() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ram_path = std::env::temp_dir().join(format!(
            "kido-vmm-ram-cow-{}-{nanos}.bin",
            std::process::id()
        ));

        let mem = GuestMemory::allocate(RAM_BASE, 1024 * 1024).unwrap();
        mem.write_slice(RAM_BASE + 0x2000, b"SNAPSHOT_PAGE_2").unwrap();
        mem.write_slice(RAM_BASE + 0x80000, b"SNAPSHOT_HIGH").unwrap();

        let nz = mem.save_sparse(&ram_path).unwrap();
        assert_eq!(nz, 2);

        let fork_a = GuestMemory::map_private_file(RAM_BASE, &ram_path, 1024 * 1024).unwrap();
        let fork_b = GuestMemory::map_private_file(RAM_BASE, &ram_path, 1024 * 1024).unwrap();

        let mut buf = [0u8; 15];
        fork_a.read_slice(RAM_BASE + 0x2000, &mut buf).unwrap();
        assert_eq!(&buf, b"SNAPSHOT_PAGE_2");
        fork_b.read_slice(RAM_BASE + 0x2000, &mut buf).unwrap();
        assert_eq!(&buf, b"SNAPSHOT_PAGE_2");

        // Mutate fork_a -> fork_b and original file must remain untouched!
        fork_a.write_slice(RAM_BASE + 0x2000, b"MUTATED_BY_A___").unwrap();
        fork_b.read_slice(RAM_BASE + 0x2000, &mut buf).unwrap();
        assert_eq!(&buf, b"SNAPSHOT_PAGE_2");

        let fork_c = GuestMemory::map_private_file(RAM_BASE, &ram_path, 1024 * 1024).unwrap();
        fork_c.read_slice(RAM_BASE + 0x2000, &mut buf).unwrap();
        assert_eq!(&buf, b"SNAPSHOT_PAGE_2");

        let _ = std::fs::remove_file(&ram_path);
    }

    #[test]
    fn validate_snapshot_dir_rejects_traversal_and_relative() {
        assert!(validate_snapshot_dir("").is_err());
        assert!(validate_snapshot_dir("relative/path").is_err());
        assert!(validate_snapshot_dir("/tmp/../etc").is_err());
        assert!(validate_snapshot_dir("/tmp/bad\0path").is_err());
        let tmp = std::env::temp_dir();
        assert!(validate_snapshot_dir(tmp.to_str().unwrap()).is_ok());
    }

    #[test]
    fn pci_bus_refuses_snapshot_with_virtio_fs_device() {
        use crate::virtio::fs::{ShareConfig, VirtioFs, VirtioFsAdapter, DEFAULT_FS_TAG};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let share_dir = std::env::temp_dir().join(format!(
            "kido-vmm-fs-snap-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&share_dir).unwrap();

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend);
        let fs = VirtioFs::new(
            DEFAULT_FS_TAG,
            &[ShareConfig {
                name: "s0".to_string(),
                path: share_dir.clone(),
                read_only: false,
            }],
        )
        .unwrap();
        let spi = pci_intx_spi(3, 1);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioFsAdapter(fs)),
            Arc::clone(&mem),
            mux.line(spi, 3),
        ));
        let mut pci = PciBus::new();
        pci.add_virtio_device(3, vpci).unwrap();

        let err = pci.snapshot().unwrap_err();
        assert!(err.contains("virtio-fs"), "unexpected error: {err}");

        let _ = std::fs::remove_dir_all(&share_dir);
    }

    #[test]
    fn snapshot_dir_ro_nofollow_rejects_symlinks_traversal_and_writes() {
        use std::os::unix::fs::symlink;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "kido-snapdir-audit-{}-{nanos}",
            std::process::id()
        ));
        let real_dir = root.join("real");
        let link_dir = root.join("link");
        let outside = root.join("secret.txt");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::write(&outside, b"SECRET").unwrap();
        std::fs::write(real_dir.join("ram.bin"), b"OK_RAM").unwrap();
        symlink(&real_dir, &link_dir).unwrap();
        symlink(&outside, real_dir.join("state.bin")).unwrap();
        std::fs::create_dir_all(real_dir.join("subdir")).unwrap();

        // Symlinked snapshot directory must be rejected (O_NOFOLLOW).
        assert!(SnapshotDir::open_readonly(&link_dir).is_err());

        // Real directory opens strictly read-only.
        let sdir = SnapshotDir::open_readonly(&real_dir).unwrap();
        assert!(sdir.as_raw_fd() >= 0);

        // Symlinked component file inside snapshot directory must be rejected.
        assert!(sdir.open_file_ro("state.bin").is_err());
        // Subdirectory used as component file must be rejected.
        assert!(sdir.open_file_ro("subdir").is_err());
        // Path traversal in component name must be rejected.
        assert!(sdir.open_file_ro("../secret.txt").is_err());
        assert!(sdir.open_file_ro("sub/file").is_err());

        // Regular component file opens strictly O_RDONLY (writes fail with EBADF).
        let rf = sdir.open_file_ro("ram.bin").unwrap();
        let rc = unsafe { libc::write(rf.as_raw_fd(), b"X".as_ptr().cast(), 1) };
        assert_eq!(rc, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hotset_roundtrip_and_adversarial_rejections() {
        let ram_size = 128 * 1024 * 1024u64;
        let hs = HotSet {
            extents: vec![
                HotPageExtent {
                    offset: 0x1000,
                    len: 0x4000,
                },
                HotPageExtent {
                    offset: 0x10000,
                    len: 0x2000,
                },
            ],
        };
        let raw = hs.encode().unwrap();
        assert_eq!(HotSet::decode(&raw, ram_size).unwrap(), hs);

        // Bad magic
        let mut bad = raw.clone();
        bad[0] = b'X';
        assert!(HotSet::decode(&bad, ram_size).is_err());

        // Bad CRC
        let mut bad_crc = raw.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0xff;
        assert!(HotSet::decode(&bad_crc, ram_size).is_err());

        // Truncated
        assert!(HotSet::decode(&raw[..10], ram_size).is_err());

        // Out-of-range extent (offset + len > ram_size)
        let oob = HotSet {
            extents: vec![HotPageExtent {
                offset: ram_size - 0x1000,
                len: 0x2000,
            }],
        }
        .encode()
        .unwrap();
        assert!(HotSet::decode(&oob, ram_size).is_err());

        // Unaligned extent
        let unaligned = HotSet {
            extents: vec![HotPageExtent {
                offset: 0x1001,
                len: 0x1000,
            }],
        }
        .encode()
        .unwrap();
        assert!(HotSet::decode(&unaligned, ram_size).is_err());

        // Overlapping / unsorted extents
        let overlap = HotSet {
            extents: vec![
                HotPageExtent {
                    offset: 0x4000,
                    len: 0x4000,
                },
                HotPageExtent {
                    offset: 0x6000,
                    len: 0x2000,
                },
            ],
        }
        .encode()
        .unwrap();
        assert!(HotSet::decode(&overlap, ram_size).is_err());

        // Exceeds MAX_HOTSET_PREFAULT_BYTES (64 MiB)
        let huge = HotSet {
            extents: vec![HotPageExtent {
                offset: 0,
                len: MAX_HOTSET_PREFAULT_BYTES + 0x1000,
            }],
        }
        .encode()
        .unwrap();
        assert!(HotSet::decode(&huge, ram_size).is_err());

        // Exceeds MAX_HOTSET_EXTENTS
        let mut too_many = vec![0u8; HOTSET_HEADER_BYTES];
        too_many[0..8].copy_from_slice(&HOTSET_MAGIC);
        too_many[8..12].copy_from_slice(&HOTSET_VERSION.to_le_bytes());
        too_many[12..16].copy_from_slice(&((MAX_HOTSET_EXTENTS as u32) + 1).to_le_bytes());
        assert!(HotSet::decode(&too_many, ram_size).is_err());
    }

    #[test]
    fn snapshot_cache_shares_arc_and_bounds_entries_and_cntvct_is_monotonic_unique() {
        use std::collections::HashSet;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "kido-snapcache-test-{}-{nanos}",
            std::process::id()
        ));
        let d1 = root.join("s1");
        let d2 = root.join("s2");
        let d3 = root.join("s3");
        for d in [&d1, &d2, &d3] {
            std::fs::create_dir_all(d).unwrap();
            sample_snapshot().write_to_file(&d.join(STATE_FILE_NAME)).unwrap();
        }
        HotSet {
            extents: vec![HotPageExtent {
                offset: 0x1000,
                len: 0x2000,
            }],
        }
        .write_to_file(&d1.join(HOTSET_FILE_NAME))
        .unwrap();

        let cache = SnapshotCache::new(2);
        let sd1 = SnapshotDir::open_readonly(&d1).unwrap();
        let a = cache.get_or_load(&sd1).unwrap();
        let b = cache.get_or_load(&sd1).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert!(a.hotset.is_some());
        assert_eq!(cache.len(), 1);

        let sd2 = SnapshotDir::open_readonly(&d2).unwrap();
        let sd3 = SnapshotDir::open_readonly(&d3).unwrap();
        let _ = cache.get_or_load(&sd2).unwrap();
        let _ = cache.get_or_load(&sd3).unwrap();
        assert_eq!(cache.len(), 2);

        // Verify read_from_file works and matches cached state.
        let direct = VmSnapshot::read_from_file(&d1.join(STATE_FILE_NAME)).unwrap();
        assert_eq!(direct, a.state);

        // Verify CNTVCT_EL0 fork monotonicity and uniqueness across 10 forks.
        let saved = 123_456_789u64;
        let mut seen = HashSet::new();
        for i in 0..10u64 {
            let v = compute_fork_cntvct(saved, i.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            assert!(v > saved, "fork CNTVCT {v} must strictly exceed saved {saved}");
            assert!(seen.insert(v), "duplicate fork CNTVCT {v}");
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn snapshot_ram_validation_supports_4k_16k_and_64k_host_pages() {
        let base_ram = MIN_RAM_SIZE as u64;
        for page in [4096u32, 16384, 65536] {
            let p64 = u64::from(page);
            let max_pages = base_ram / p64;
            assert!(validate_snapshot_ram_pages(base_ram, max_pages, page).is_ok());
            assert!(validate_snapshot_ram_pages(base_ram, max_pages + 1, page).is_err());
            assert!(validate_snapshot_ram_pages(base_ram + p64, max_pages + 1, page).is_ok());

            let mut snap = sample_snapshot();
            snap.meta.host_page_size = page;
            snap.meta.ram_size = base_ram;
            snap.meta.ram_nonzero_pages = max_pages;
            let raw = snap.encode().unwrap();
            let dec = VmSnapshot::decode(&raw).unwrap();
            assert_eq!(dec.meta.host_page_size, page);
            assert_eq!(dec.meta.ram_nonzero_pages, max_pages);

            // Exceeding host page count must be rejected during decode.
            snap.meta.ram_nonzero_pages = max_pages + 1;
            let raw_bad_nz = snap.encode().unwrap();
            assert!(VmSnapshot::decode(&raw_bad_nz).is_err());
        }

        // 4 KiB-only RAM alignment is rejected for 16 KiB and 64 KiB snapshots.
        assert!(validate_snapshot_ram_pages(base_ram + 4096, 1, 16384).is_err());
        assert!(validate_snapshot_ram_pages(base_ram + 16384, 1, 65536).is_err());
        // Unsupported page sizes are rejected.
        assert!(validate_snapshot_ram_pages(base_ram, 1, 0).is_err());
        assert!(validate_snapshot_ram_pages(base_ram, 1, 2048).is_err());
        assert!(validate_snapshot_ram_pages(base_ram, 1, 12288).is_err());
        assert!(validate_snapshot_ram_pages(base_ram, 1, 131072).is_err());
    }

    #[test]
    fn vgic_max_entries_scales_with_vcpus_and_rejects_overflow() {
        assert_eq!(vgic_max_entries(1), 2112);
        assert_eq!(vgic_max_entries(32), 4096);
        assert_eq!(vgic_max_entries(128), 10240);
        assert_eq!(vgic_max_entries(256), 18432);
        assert_eq!(vgic_max_entries(512), 34816);
        assert_eq!(vgic_max_entries(usize::MAX), usize::MAX);

        // 256-vCPU GICv3 snapshot roundtrips cleanly with realistic per-vCPU redistributor + ICC regs.
        let mut snap256 = sample_snapshot();
        snap256.meta.num_cpus = 256;
        snap256.vcpus = (0..256)
            .map(|i| VcpuSnapshot {
                mp_state: 0,
                mpidr: 0x8000_0000 | (i as u64),
                regs: vec![VcpuReg {
                    id: 0x6030_0000_0010_0000,
                    data: (i as u64).to_le_bytes().to_vec(),
                }],
            })
            .collect();
        snap256.vgic.redist_u32 = (0..256u32)
            .flat_map(|c| (0..17u32).map(move |r| (c, r * 4, r)))
            .collect();
        snap256.vgic.redist_u64 = (0..256u32)
            .flat_map(|c| (0..2u32).map(move |r| (c, 0x70 + r * 8, r as u64)))
            .collect();
        snap256.vgic.cpu_sysregs = (0..256u32)
            .flat_map(|c| (0..15u32).map(move |r| (c, 0xc600 + r, r as u64)))
            .collect();
        snap256.vgic.level_ppi = (0..256u32).map(|c| (c, 0u32)).collect();
        let raw256 = snap256.encode().unwrap();
        let dec256 = VmSnapshot::decode(&raw256).unwrap();
        assert_eq!(dec256.meta.num_cpus, 256);
        assert_eq!(dec256.vgic.redist_u32.len(), 256 * 17);
        assert_eq!(dec256.vgic.cpu_sysregs.len(), 256 * 15);

        // Tiny-vCPU snapshot stays tightly bounded against forged huge VGIC arrays on both encode and decode.
        let mut bad_vgic = sample_snapshot();
        bad_vgic.meta.num_cpus = 1;
        bad_vgic.vcpus.truncate(1);
        bad_vgic.vgic.level_ppi = vec![(0, 0)];
        bad_vgic.vgic.redist_u32 = vec![(0, 0, 0); vgic_max_entries(1) + 1];
        let enc_err = bad_vgic.encode().unwrap_err();
        assert!(enc_err.contains("vgic_redist_u32"), "unexpected enc err: {enc_err}");

        // Also test decoder directly against a raw snapshot with forged redist_u32 count > vgic_max_entries(1).
        let mut small = sample_snapshot();
        small.meta.num_cpus = 1;
        small.vcpus.truncate(1);
        small.vgic.dist_u32.clear();
        small.vgic.dist_u64.clear();
        small.vgic.redist_u32 = vec![(0, 0, 0xdead_beef)];
        small.vgic.redist_u64.clear();
        small.vgic.cpu_sysregs.clear();
        small.vgic.level_ppi = vec![(0, 0)];
        let mut raw_forged = small.encode().unwrap();
        // Locate the marker value 0xdead_beef in redist_u32 (count u32 precedes (cpu:u32, off:u32, val:u32)).
        let marker = 0xdead_beefu32.to_le_bytes();
        let pos = raw_forged
            .windows(4)
            .position(|w| w == marker)
            .expect("marker present");
        let count_off = pos - 12;
        assert_eq!(
            u32::from_le_bytes(raw_forged[count_off..count_off + 4].try_into().unwrap()),
            1
        );
        let forged_cnt = (vgic_max_entries(1) + 1) as u32;
        raw_forged[count_off..count_off + 4].copy_from_slice(&forged_cnt.to_le_bytes());
        let crc = crc32c(&raw_forged[HEADER_BYTES..]);
        raw_forged[16..20].copy_from_slice(&crc.to_le_bytes());
        let dec_err = VmSnapshot::decode(&raw_forged).unwrap_err();
        assert!(dec_err.contains("vgic_redist_u32"), "unexpected dec err: {dec_err}");

        // 42-bit IPA ARM64 snapshot supports >255.25 GiB RAM (e.g. 1 TiB), while 40-bit rejects 256 GiB.
        let mut snap42 = sample_snapshot();
        snap42.meta.ipa_bits = 42;
        snap42.meta.ram_size = 1u64 << 40; // 1 TiB
        snap42.meta.ecam_base = 0x101_0000_0000;
        let dec42 = VmSnapshot::decode(&snap42.encode().unwrap()).unwrap();
        assert_eq!(dec42.meta.ram_size, 1u64 << 40);

        let mut bad40 = sample_snapshot();
        bad40.meta.ipa_bits = 40;
        bad40.meta.ram_size = 256u64 << 30;
        assert!(VmSnapshot::decode(&bad40.encode().unwrap()).is_err());
    }

    #[test]
    fn arm64_kvm_filter_never_skips_live_architectural_or_nonzero_state() {
        use arm64_kvm_restore::*;

        let core_u64 = |byte_off: usize| -> u64 {
            KVM_REG_ARM64 | KVM_REG_SIZE_U64 | (KVM_REG_ARM_CORE as u64) | ((byte_off / 4) as u64)
        };
        let core_u128 = |word_idx: u64| -> u64 {
            KVM_REG_ARM64 | KVM_REG_SIZE_U128 | (KVM_REG_ARM_CORE as u64) | word_idx
        };
        let core_u32 = |word_idx: u64| -> u64 {
            KVM_REG_ARM64 | KVM_REG_SIZE_U32 | (KVM_REG_ARM_CORE as u64) | word_idx
        };

        let zero8 = [0u8; 8];
        let nonzero8 = 0x1234_5678u64.to_le_bytes();
        let zero16 = [0u8; 16];
        let nonzero16 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let zero4 = [0u8; 4];
        let nonzero4 = 1u32.to_le_bytes();
        let mpidr0 = 0x8000_0000u64;

        // Every X0..X30, SP, PC, PSTATE, SP_EL1, ELR_EL1, and SPSR_EL1 (spsr[0]) must NEVER
        // be skipped, even when its value is zero.
        for n in 0..31usize {
            let x_id = core_u64(n * 8);
            assert!(!should_skip_reg_restore(x_id, &zero8, 0, mpidr0, true, None));
            assert!(!should_skip_reg_restore(x_id, &nonzero8, 0, mpidr0, true, None));
        }
        for byte_off in [248usize, 256, 264, 272, 280, 288] {
            let id = core_u64(byte_off);
            assert!(!should_skip_reg_restore(id, &zero8, 0, mpidr0, true, None));
            assert!(!should_skip_reg_restore(id, &nonzero8, 0, mpidr0, true, None));
        }

        // Critical live architectural EL1/EL0 sysregs, reset_unknown sysregs, PAC keys,
        // PMU counters, OSLSR_EL1, CSSELR_EL1, and all generic timer regs must NEVER be skipped.
        let never_skip_sysregs = [
            sysreg_id(3, 0, 1, 0, 0),   // SCTLR_EL1
            sysreg_id(3, 0, 1, 0, 1),   // ACTLR_EL1
            sysreg_id(3, 0, 2, 0, 0),   // TTBR0_EL1
            sysreg_id(3, 0, 2, 0, 1),   // TTBR1_EL1
            sysreg_id(3, 0, 2, 0, 2),   // TCR_EL1
            sysreg_id(3, 0, 5, 1, 0),   // AFSR0_EL1
            sysreg_id(3, 0, 5, 1, 1),   // AFSR1_EL1
            sysreg_id(3, 0, 5, 2, 0),   // ESR_EL1
            sysreg_id(3, 0, 6, 0, 0),   // FAR_EL1
            sysreg_id(3, 0, 7, 4, 0),   // PAR_EL1
            sysreg_id(3, 0, 10, 2, 0),  // MAIR_EL1
            sysreg_id(3, 0, 10, 3, 0),  // AMAIR_EL1
            sysreg_id(3, 0, 12, 0, 0),  // VBAR_EL1
            sysreg_id(3, 3, 13, 0, 2),  // TPIDR_EL0
            sysreg_id(3, 3, 13, 0, 3),  // TPIDRRO_EL0
            sysreg_id(3, 0, 13, 0, 4),  // TPIDR_EL1
            sysreg_id(3, 2, 0, 0, 0),   // CSSELR_EL1 (writable, reset_unknown)
            sysreg_id(2, 0, 1, 1, 4),   // OSLSR_EL1 (resets to 0x8, not 0)
            sysreg_id(3, 3, 9, 12, 0),  // PMCR_EL0
            sysreg_id(3, 3, 9, 12, 1),  // PMCNTENSET_EL0 (reset_unknown)
            sysreg_id(3, 3, 9, 13, 0),  // PMCCNTR_EL0 (reset_unknown)
            sysreg_id(3, 0, 9, 14, 1),  // PMINTENSET_EL1 (reset_unknown)
            sysreg_id(3, 0, 2, 1, 0),   // APIAKeyLo_EL1 (randomized on reset)
            sysreg_id(3, 4, 5, 3, 0),   // FPEXC32_EL2 (resets to 0x700)
            sysreg_id(3, 3, 14, 0, 0),  // CNTFRQ_EL0
            sysreg_id(3, 3, 14, 0, 2),  // CNTV_CVAL_EL0
            sysreg_id(3, 3, 14, 2, 1),  // CNTP_CTL_EL0
            sysreg_id(3, 3, 14, 3, 1),  // CNTV_CTL_EL0
            sysreg_id(3, 3, 14, 3, 2),  // CNTVCT_EL0
        ];
        for id in never_skip_sysregs {
            assert!(
                !should_skip_reg_restore(id, &zero8, 0, mpidr0, true, None),
                "live sysreg {id:#x} must never be skipped even when zero"
            );
            assert!(
                !should_skip_reg_restore(id, &nonzero8, 0, mpidr0, true, None),
                "live sysreg {id:#x} must never be skipped when non-zero"
            );
        }

        // FP/SIMD V0..V31, FPSR, FPCR, banked spsr[1..5]: skip ONLY when all-zero.
        for n in 0..32u64 {
            let v_id = core_u128(CORE_IDX_VREG0 + n * 4);
            assert!(should_skip_reg_restore(v_id, &zero16, 0, mpidr0, true, None));
            assert!(!should_skip_reg_restore(v_id, &nonzero16, 0, mpidr0, true, None));
            assert!(!should_skip_reg_restore(v_id, &[], 0, mpidr0, true, None));
        }
        for id in [core_u32(CORE_IDX_FPSR), core_u32(CORE_IDX_FPCR)] {
            assert!(should_skip_reg_restore(id, &zero4, 0, mpidr0, true, None));
            assert!(!should_skip_reg_restore(id, &nonzero4, 0, mpidr0, true, None));
        }
        for spsr_idx in 1..5usize {
            let id = core_u64(288 + spsr_idx * 8);
            assert!(should_skip_reg_restore(id, &zero8, 0, mpidr0, true, None));
            assert!(!should_skip_reg_restore(id, &nonzero8, 0, mpidr0, true, None));
        }

        // Debug breakpoint/watchpoint regs & verified reset_val(0) sysregs: skip ONLY when zero.
        for crm in 0..16u64 {
            for op2 in 4..=7u64 {
                let id = sysreg_id(2, 0, 0, crm, op2);
                assert!(should_skip_reg_restore(id, &zero8, 0, mpidr0, true, None));
                assert!(!should_skip_reg_restore(id, &nonzero8, 0, mpidr0, true, None));
            }
        }
        for id in [
            sysreg_id(2, 0, 0, 2, 0),   // MDCCINT_EL1
            sysreg_id(2, 0, 0, 2, 2),   // MDSCR_EL1
            sysreg_id(2, 0, 1, 3, 4),   // OSDLR_EL1
            sysreg_id(2, 0, 7, 8, 6),   // DBGCLAIMSET_EL1
            sysreg_id(2, 0, 7, 9, 6),   // DBGCLAIMCLR_EL1
            sysreg_id(3, 0, 1, 0, 2),   // CPACR_EL1
            sysreg_id(3, 0, 1, 2, 0),   // ZCR_EL1
            sysreg_id(3, 0, 12, 1, 1),  // DISR_EL1
            sysreg_id(3, 0, 13, 0, 1),  // CONTEXTIDR_EL1
            sysreg_id(3, 0, 14, 1, 0),  // CNTKCTL_EL1
            sysreg_id(3, 3, 9, 14, 0),  // PMUSERENR_EL0
        ] {
            assert!(should_skip_reg_restore(id, &zero8, 0, mpidr0, true, None));
            assert!(!should_skip_reg_restore(id, &nonzero8, 0, mpidr0, true, None));
        }
    }

    #[test]
    fn arm64_kvm_filter_preserves_cross_cpu_migration_and_deduplicates_secondary_vcpus() {
        use arm64_kvm_restore::*;

        let mpidr0 = 0x8000_0000u64;
        let mpidr1 = 0x8000_0001u64;
        let id_pfr0 = sysreg_id(3, 0, 0, 4, 0);
        let clidr = sysreg_id(3, 1, 0, 0, 1);
        let ctr = sysreg_id(3, 3, 0, 0, 1);
        let demux = KVM_REG_ARM64 | KVM_REG_SIZE_U32 | (KVM_REG_ARM_DEMUX as u64) | 1;
        let fw_psci = KVM_REG_ARM64 | KVM_REG_SIZE_U64 | (KVM_REG_ARM_FW as u64);
        let fw_bmap = KVM_REG_ARM64 | KVM_REG_SIZE_U64 | (KVM_REG_ARM_FW_FEAT_BMAP as u64);

        let val_a = 0x0001_0002u64.to_le_bytes();
        let val_b = 0x0001_0003u64.to_le_bytes();

        // MPIDR_EL1 skips only on exact per-vCPU affinity match.
        assert!(should_skip_reg_restore(
            SYSREG_MPIDR_EL1,
            &mpidr0.to_le_bytes(),
            0,
            mpidr0,
            false,
            None
        ));
        assert!(!should_skip_reg_restore(
            SYSREG_MPIDR_EL1,
            &mpidr1.to_le_bytes(),
            0,
            mpidr0,
            true,
            None
        ));

        // Same host CPU skips read-only ID & cache geometry regs.
        for id in [SYSREG_MIDR_EL1, id_pfr0, clidr, ctr, demux] {
            assert!(should_skip_reg_restore(id, &val_a, 0, mpidr0, true, None));
        }

        // Cross-CPU restore (same_host_cpu == false) MUST write ID/cache regs on vcpu0,
        // and deduplicates identical copies on vcpu1 while still writing mismatched values.
        let vcpu0_regs = vec![
            VcpuReg {
                id: id_pfr0,
                data: val_a.to_vec(),
            },
            VcpuReg {
                id: fw_psci,
                data: val_a.to_vec(),
            },
            VcpuReg {
                id: fw_bmap,
                data: val_a.to_vec(),
            },
        ];
        assert!(!should_skip_reg_restore(id_pfr0, &val_a, 0, mpidr0, false, None));
        assert!(should_skip_reg_restore(
            id_pfr0,
            &val_a,
            1,
            mpidr1,
            false,
            Some(&vcpu0_regs)
        ));
        assert!(!should_skip_reg_restore(
            id_pfr0,
            &val_b,
            1,
            mpidr1,
            false,
            Some(&vcpu0_regs)
        ));

        // VM-wide FW regs are ALWAYS written on vcpu0, and deduplicated on vcpu1 when identical.
        for id in [fw_psci, fw_bmap] {
            assert!(!should_skip_reg_restore(id, &val_a, 0, mpidr0, true, None));
            assert!(should_skip_reg_restore(
                id,
                &val_a,
                1,
                mpidr1,
                true,
                Some(&vcpu0_regs)
            ));
            assert!(!should_skip_reg_restore(
                id,
                &val_b,
                1,
                mpidr1,
                true,
                Some(&vcpu0_regs)
            ));
        }
    }

    #[test]
    fn arm64_vgic_filter_never_skips_critical_or_live_irq_state() {
        use arm64_kvm_restore::*;

        // GICD_CTLR, GICR_CTLR, GICR_WAKER, GICR_PROPBASER, GICR_PENDBASER, GICR_ISENABLER0,
        // and GICv2 banked GICD_ISENABLER must NEVER be skipped even when zero.
        assert!(!should_skip_vgic_dist_u32(GicVersion::V3, GICD_CTLR, 0));
        assert!(!should_skip_vgic_dist_u32(GicVersion::V2, GICD_CTLR, 0));
        assert!(!should_skip_vgic_redist_u32(GICR_CTLR, 0));
        assert!(!should_skip_vgic_redist_u32(GICR_WAKER, 0));
        assert!(!should_skip_vgic_redist_u32(GICR_SGI_BASE + GICD_ISENABLER, 0));
        assert!(!should_skip_vgic_redist_u64(GICR_PROPBASER, 0));
        assert!(!should_skip_vgic_redist_u64(GICR_PENDBASER, 0));
        assert!(!should_skip_vgic_v2_banked_dist(GICD_ISENABLER, 0));

        // GICv3 CPU sysregs: SRE, CTLR, PMR, BPR0, BPR1, IGRPEN0, IGRPEN1 are never skipped;
        // AP0R0..3 and AP1R0..3 skip ONLY when zero.
        for enc in [
            vgic_v3_sysreg(3, 0, 12, 12, 5), // ICC_SRE_EL1
            vgic_v3_sysreg(3, 0, 12, 12, 4), // ICC_CTLR_EL1
            vgic_v3_sysreg(3, 0, 4, 6, 0),   // ICC_PMR_EL1
            vgic_v3_sysreg(3, 0, 12, 8, 3),  // ICC_BPR0_EL1
            vgic_v3_sysreg(3, 0, 12, 12, 3), // ICC_BPR1_EL1
            vgic_v3_sysreg(3, 0, 12, 12, 6), // ICC_IGRPEN0_EL1
            vgic_v3_sysreg(3, 0, 12, 12, 7), // ICC_IGRPEN1_EL1
        ] {
            assert!(!should_skip_vgic_cpu_sysreg(enc, 0));
            assert!(!should_skip_vgic_cpu_sysreg(enc, 1));
        }
        for op2 in 4..=7 {
            let ap0 = vgic_v3_sysreg(3, 0, 12, 8, op2);
            assert!(should_skip_vgic_cpu_sysreg(ap0, 0));
            assert!(!should_skip_vgic_cpu_sysreg(ap0, 1));
        }
        for op2 in 0..=3 {
            let ap1 = vgic_v3_sysreg(3, 0, 12, 9, op2);
            assert!(should_skip_vgic_cpu_sysreg(ap1, 0));
            assert!(!should_skip_vgic_cpu_sysreg(ap1, 0x80));
        }

        // GICv3 GICD_IROUTER skips ONLY when vcpu0_aff_is_zero && val == 0.
        assert!(should_skip_vgic_dist_u64(true, GICD_IROUTER, 0));
        assert!(!should_skip_vgic_dist_u64(false, GICD_IROUTER, 0));
        assert!(!should_skip_vgic_dist_u64(true, GICD_IROUTER, 1));
        assert!(!should_skip_vgic_dist_u64(true, GICD_IROUTER, 1 << 31));

        // GICv3 vs GICv2 IGROUPR reset defaults differ (V3 = all 1s, V2 = all 0s).
        assert!(should_skip_vgic_dist_u32(GicVersion::V3, GICD_IGROUPR + 4, u32::MAX));
        assert!(!should_skip_vgic_dist_u32(GicVersion::V3, GICD_IGROUPR + 4, 0));
        assert!(should_skip_vgic_dist_u32(GicVersion::V2, GICD_IGROUPR + 4, 0));
        assert!(!should_skip_vgic_dist_u32(GicVersion::V2, GICD_IGROUPR + 4, u32::MAX));

        // Any active/pending/enabled/non-zero-priority SPI or non-zero line level is NEVER skipped.
        for off in [
            GICD_ISENABLER + 4,
            GICD_ISPENDR + 4,
            GICD_ISACTIVER + 4,
            GICD_IPRIORITYR + 0x20,
            GICD_ICFGR + 8,
        ] {
            assert!(should_skip_vgic_dist_u32(GicVersion::V3, off, 0));
            assert!(!should_skip_vgic_dist_u32(GicVersion::V3, off, 1));
        }
        assert!(should_skip_vgic_level(0));
        assert!(!should_skip_vgic_level(1 << 5));

        // GICv2 CPU interface: CTLR/PMR/BPR/ABPR never skipped; APR0..3 skipped only when 0.
        for off in [GICC_CTLR, GICC_PMR, GICC_BPR, GICC_ABPR] {
            assert!(!should_skip_vgic_v2_cpu_reg(off, 0));
        }
        assert!(should_skip_vgic_v2_cpu_reg(GICC_APR0, 0));
        assert!(!should_skip_vgic_v2_cpu_reg(GICC_APR0, 1));
    }

    #[test]
    fn arm64_kvm_and_vgic_filter_realistic_2vcpu_ioctl_reduction() {
        use arm64_kvm_restore::*;

        let core_u64 = |byte_off: usize| -> u64 {
            KVM_REG_ARM64 | KVM_REG_SIZE_U64 | (KVM_REG_ARM_CORE as u64) | ((byte_off / 4) as u64)
        };
        let core_u128 = |word_idx: u64| -> u64 {
            KVM_REG_ARM64 | KVM_REG_SIZE_U128 | (KVM_REG_ARM_CORE as u64) | word_idx
        };
        let core_u32 = |word_idx: u64| -> u64 {
            KVM_REG_ARM64 | KVM_REG_SIZE_U32 | (KVM_REG_ARM_CORE as u64) | word_idx
        };

        // Construct realistic 2-vCPU ARM64 snapshot register sets (~260 regs/vCPU).
        let build_vcpu_regs = |mpidr: u64, active_vregs: usize| -> Vec<VcpuReg> {
            let mut regs = Vec::new();
            // Core X0..X30, SP, PC, PSTATE, SP_EL1, ELR_EL1, SPSR_EL1 (37 live regs).
            for i in 0..37usize {
                regs.push(VcpuReg {
                    id: core_u64(i * 8),
                    data: ((i as u64) + 1).to_le_bytes().to_vec(),
                });
            }
            // Banked spsr[1..5] (4 zero regs).
            for s in 1..5usize {
                regs.push(VcpuReg {
                    id: core_u64(288 + s * 8),
                    data: vec![0u8; 8],
                });
            }
            // FP/SIMD V0..V31 + FPSR + FPCR (34 regs).
            for v in 0..32u64 {
                let mut d = vec![0u8; 16];
                if (v as usize) < active_vregs {
                    d[0] = 0x42;
                }
                regs.push(VcpuReg {
                    id: core_u128(CORE_IDX_VREG0 + v * 4),
                    data: d,
                });
            }
            regs.push(VcpuReg {
                id: core_u32(CORE_IDX_FPSR),
                data: vec![0u8; 4],
            });
            regs.push(VcpuReg {
                id: core_u32(CORE_IDX_FPCR),
                data: vec![0u8; 4],
            });
            // ID + cache geometry + DEMUX + FW regs (~58 regs).
            regs.push(VcpuReg {
                id: SYSREG_MIDR_EL1,
                data: 0x610f_0000u64.to_le_bytes().to_vec(),
            });
            regs.push(VcpuReg {
                id: SYSREG_MPIDR_EL1,
                data: mpidr.to_le_bytes().to_vec(),
            });
            regs.push(VcpuReg {
                id: SYSREG_ID_AA64MMFR0_EL1,
                data: 0x0010_1124u64.to_le_bytes().to_vec(),
            });
            for crm in 1..=7u64 {
                for op2 in 0..5u64 {
                    let id = sysreg_id(3, 0, 0, crm, op2);
                    if id != SYSREG_ID_AA64MMFR0_EL1 {
                        regs.push(VcpuReg {
                            id,
                            data: 0x0101u64.to_le_bytes().to_vec(),
                        });
                    }
                }
            }
            for id in [
                sysreg_id(3, 1, 0, 0, 1), // CLIDR_EL1
                sysreg_id(3, 3, 0, 0, 1), // CTR_EL0
                sysreg_id(3, 3, 0, 0, 7), // DCZID_EL0
            ] {
                regs.push(VcpuReg {
                    id,
                    data: 0x0404u64.to_le_bytes().to_vec(),
                });
            }
            for lvl in 0..6u64 {
                regs.push(VcpuReg {
                    id: KVM_REG_ARM64 | KVM_REG_SIZE_U32 | (KVM_REG_ARM_DEMUX as u64) | lvl,
                    data: vec![1, 2, 3, 4],
                });
            }
            for fw in 0..10u64 {
                regs.push(VcpuReg {
                    id: KVM_REG_ARM64 | KVM_REG_SIZE_U64 | (KVM_REG_ARM_FW as u64) | fw,
                    data: (fw + 1).to_le_bytes().to_vec(),
                });
            }
            // Debug registers (10 breakpoints + 6 watchpoints + MDSCR + MDCCINT = 34 zero regs).
            for n in 0..10u64 {
                regs.push(VcpuReg {
                    id: sysreg_id(2, 0, 0, n, 4),
                    data: vec![0u8; 8],
                });
                regs.push(VcpuReg {
                    id: sysreg_id(2, 0, 0, n, 5),
                    data: vec![0u8; 8],
                });
            }
            for n in 0..6u64 {
                regs.push(VcpuReg {
                    id: sysreg_id(2, 0, 0, n, 6),
                    data: vec![0u8; 8],
                });
                regs.push(VcpuReg {
                    id: sysreg_id(2, 0, 0, n, 7),
                    data: vec![0u8; 8],
                });
            }
            regs.push(VcpuReg {
                id: sysreg_id(2, 0, 0, 2, 2),
                data: vec![0u8; 8],
            });
            regs.push(VcpuReg {
                id: sysreg_id(2, 0, 0, 2, 0),
                data: vec![0u8; 8],
            });
            // Verified reset-zero sysregs (4 zero regs).
            for id in [
                sysreg_id(3, 0, 1, 2, 0),  // ZCR_EL1
                sysreg_id(3, 0, 12, 1, 1), // DISR_EL1
                sysreg_id(3, 0, 13, 0, 1), // CONTEXTIDR_EL1
                sysreg_id(3, 3, 9, 14, 0), // PMUSERENR_EL0
            ] {
                regs.push(VcpuReg {
                    id,
                    data: vec![0u8; 8],
                });
            }
            // Live EL1 MMU/control/timer regs (~90 regs, non-skippable).
            for i in 0..90u64 {
                regs.push(VcpuReg {
                    id: sysreg_id(3, 0, 10, (i / 8) % 16, i % 8),
                    data: (i + 100).to_le_bytes().to_vec(),
                });
            }
            regs
        };

        let v0 = build_vcpu_regs(0x8000_0000, 8);
        let v1 = build_vcpu_regs(0x8000_0001, 0);
        let total_vcpu_regs = v0.len() + v1.len();
        let kept_v0 = v0
            .iter()
            .filter(|r| !should_skip_reg_restore(r.id, &r.data, 0, 0x8000_0000, true, None))
            .count();
        let kept_v1 = v1
            .iter()
            .filter(|r| !should_skip_reg_restore(r.id, &r.data, 1, 0x8000_0001, true, Some(&v0)))
            .count();
        let kept_vcpu_regs = kept_v0 + kept_v1;
        assert!(
            kept_vcpu_regs * 100 <= total_vcpu_regs * 55,
            "expected >=45% vCPU KVM_SET_ONE_REG reduction: {total_vcpu_regs} -> {kept_vcpu_regs}"
        );

        // Realistic 2-vCPU GICv3 snapshot (exact 201 attributes).
        let mut gicv3_total = 0usize;
        let mut gicv3_kept = 0usize;
        // GICD_CTLR (non-zero), GICD_STATUSR (0)
        for (off, val) in [(GICD_CTLR, 0x37u32), (GICD_STATUSR, 0)] {
            gicv3_total += 1;
            if !should_skip_vgic_dist_u32(GicVersion::V3, off, val) {
                gicv3_kept += 1;
            }
        }
        // 3 SPI banks x (IGROUPR=all1, ISENABLER=1 active bank + 2 zero, ISPENDR=0, ISACTIVER=0)
        for i in 1..4u32 {
            for (off, val) in [
                (GICD_IGROUPR + i * 4, u32::MAX),
                (GICD_ISENABLER + i * 4, if i == 1 { 0x3f } else { 0 }),
                (GICD_ISPENDR + i * 4, 0),
                (GICD_ISACTIVER + i * 4, 0),
            ] {
                gicv3_total += 1;
                if !should_skip_vgic_dist_u32(GicVersion::V3, off, val) {
                    gicv3_kept += 1;
                }
            }
        }
        // 24 SPI IPRIORITYR (Linux sets 0xa0a0a0a0) + 6 SPI ICFGR (0)
        for i in 8..32u32 {
            gicv3_total += 1;
            if !should_skip_vgic_dist_u32(GicVersion::V3, GICD_IPRIORITYR + i * 4, 0xa0a0_a0a0) {
                gicv3_kept += 1;
            }
        }
        for i in 2..8u32 {
            gicv3_total += 1;
            if !should_skip_vgic_dist_u32(GicVersion::V3, GICD_ICFGR + i * 4, 0) {
                gicv3_kept += 1;
            }
        }
        // 96 SPI GICD_IROUTER (94 routed to vcpu0=0, 2 routed to vcpu1=1)
        for irq in 32..128u32 {
            gicv3_total += 1;
            let val = if irq == 37 || irq == 38 { 1 } else { 0 };
            if !should_skip_vgic_dist_u64(true, GICD_IROUTER + (irq - 32) * 8, val) {
                gicv3_kept += 1;
            }
        }
        // 2 vCPUs x (17 redist_u32 + 2 redist_u64 + 9 cpu_sysregs + 1 level_ppi) + 3 level_spi
        for _cpu in 0..2 {
            for (off, val) in [
                (GICR_CTLR, 0u32),
                (GICR_STATUSR, 0),
                (GICR_WAKER, 0),
                (GICR_SGI_BASE + GICD_IGROUPR, u32::MAX),
                (GICR_SGI_BASE + GICD_ISENABLER, 0x0800_00ff),
                (GICR_SGI_BASE + GICD_ISPENDR, 0),
                (GICR_SGI_BASE + GICD_ISACTIVER, 0),
                (GICR_SGI_BASE + GICD_ICFGR, GIC_SGI_ICFGR_RESET),
                (GICR_SGI_BASE + GICD_ICFGR + 4, 0),
            ] {
                gicv3_total += 1;
                if !should_skip_vgic_redist_u32(off, val) {
                    gicv3_kept += 1;
                }
            }
            for i in 0..8u32 {
                gicv3_total += 1;
                if !should_skip_vgic_redist_u32(GICR_SGI_BASE + GICD_IPRIORITYR + i * 4, 0xa0a0_a0a0)
                {
                    gicv3_kept += 1;
                }
            }
            for off in [GICR_PROPBASER, GICR_PENDBASER] {
                gicv3_total += 1;
                if !should_skip_vgic_redist_u64(off, 0) {
                    gicv3_kept += 1;
                }
            }
            for (enc, val) in [
                (vgic_v3_sysreg(3, 0, 12, 12, 5), 7u64),
                (vgic_v3_sysreg(3, 0, 12, 12, 4), 0),
                (vgic_v3_sysreg(3, 0, 4, 6, 0), 0xf0),
                (vgic_v3_sysreg(3, 0, 12, 8, 3), 0),
                (vgic_v3_sysreg(3, 0, 12, 12, 3), 0),
                (vgic_v3_sysreg(3, 0, 12, 8, 4), 0), // AP0R0
                (vgic_v3_sysreg(3, 0, 12, 9, 0), 0), // AP1R0
                (vgic_v3_sysreg(3, 0, 12, 12, 6), 0),
                (vgic_v3_sysreg(3, 0, 12, 12, 7), 1),
            ] {
                gicv3_total += 1;
                if !should_skip_vgic_cpu_sysreg(enc, val) {
                    gicv3_kept += 1;
                }
            }
            gicv3_total += 1;
            if !should_skip_vgic_level(0) {
                gicv3_kept += 1;
            }
        }
        for _ in 0..3 {
            gicv3_total += 1;
            if !should_skip_vgic_level(0) {
                gicv3_kept += 1;
            }
        }

        assert_eq!(gicv3_total, 201);
        assert!(
            gicv3_kept <= 75,
            "expected >=62% GICv3 vGIC ioctl reduction: {gicv3_total} -> {gicv3_kept}"
        );
        let combined_before = total_vcpu_regs + gicv3_total;
        let combined_after = kept_vcpu_regs + gicv3_kept;
        assert!(
            combined_after * 100 <= combined_before * 50,
            "expected >=50% combined ARM64 restore ioctl reduction: {combined_before} -> {combined_after}"
        );
    }

    #[test]
    fn resume_clock_clamping_and_x86_tsc_msr_split_preserve_monotonicity() {
        let cap = MAX_RESUME_CLOCK_ADVANCE_NS;
        assert_eq!(clamp_resumed_clock_ns(1_000_000, 0, cap), 1_000_000);
        assert_eq!(clamp_resumed_clock_ns(1_000_000, 5_000_000, cap), 6_000_000);
        // 10-hour pause must clamp cleanly to MAX_RESUME_CLOCK_ADVANCE_NS.
        let ten_hours_ns = 10 * 3600 * 1_000_000_000u64;
        assert_eq!(
            clamp_resumed_clock_ns(1_000_000, ten_hours_ns, cap),
            1_000_000 + cap
        );
        assert_eq!(clamp_resumed_clock_ns(u64::MAX - 10, ten_hours_ns, cap), u64::MAX);

        // x86_64 TSC at 3.0 GHz (3_000_000 kHz): 50 ms = 150_000_000 ticks.
        assert_eq!(compute_resumed_tsc(500, 0, 3_000_000, cap), 500);
        assert_eq!(compute_resumed_tsc(500, ten_hours_ns, 0, cap), 500);
        assert_eq!(
            compute_resumed_tsc(500, 1_000_000, 3_000_000, cap),
            500 + 3_000_000
        );
        assert_eq!(
            compute_resumed_tsc(500, ten_hours_ns, 3_000_000, cap),
            500 + 150_000_000
        );
        // Tiny non-zero elapsed still advances by at least 1 tick.
        assert_eq!(compute_resumed_tsc(500, 1, 1000, cap), 501);
        assert_eq!(compute_resumed_tsc(u64::MAX - 5, ten_hours_ns, 3_000_000, cap), u64::MAX);

        // AArch64 CNTVCT_EL0 at 24 MHz: 50 ms = 1_200_000 ticks.
        assert_eq!(compute_resumed_cntvct(9000, 0, 24_000_000, cap), 9000);
        assert_eq!(compute_resumed_cntvct(9000, ten_hours_ns, 0, cap), 9000);
        assert_eq!(
            compute_resumed_cntvct(9000, 10_000_000, 24_000_000, cap),
            9000 + 240_000
        );
        assert_eq!(
            compute_resumed_cntvct(9000, ten_hours_ns, 24_000_000, cap),
            9000 + 1_200_000
        );
        assert_eq!(compute_resumed_cntvct(9000, 1, 24_000_000, cap), 9001);
        assert_eq!(
            compute_resumed_cntvct(u64::MAX - 2, ten_hours_ns, 24_000_000, cap),
            u64::MAX
        );

        // x86_64 MSR splitting for multi-vCPU TSC offset synchronization.
        let msrs = vec![
            (0x0000_0010, 0x1111_2222),
            (0xc000_0080, 0xd01),
            (0x0000_06e0, 0x3333_4444),
            (0xc000_0100, 0x7fff_0000),
        ];
        let (normal_keep, tsc_keep, dl_keep) = split_x86_msrs_for_tsc_sync(&msrs, false);
        assert_eq!(tsc_keep, Some(0x1111_2222));
        assert_eq!(dl_keep, Some(0x3333_4444));
        assert_eq!(
            normal_keep,
            vec![
                (0x0000_0010, 0x1111_2222),
                (0xc000_0080, 0xd01),
                (0xc000_0100, 0x7fff_0000),
            ]
        );

        let (normal_strip, tsc_strip, dl_strip) = split_x86_msrs_for_tsc_sync(&msrs, true);
        assert_eq!(tsc_strip, Some(0x1111_2222));
        assert_eq!(dl_strip, Some(0x3333_4444));
        assert_eq!(
            normal_strip,
            vec![(0xc000_0080, 0xd01), (0xc000_0100, 0x7fff_0000)]
        );
    }

    #[test]
    fn hvf_meta_tlv_roundtrip_and_strict_validation() {
        // Legacy snapshot without hvf_meta stays byte-identical and decodes as None.
        let legacy = sample_snapshot();
        let legacy_bytes = legacy.encode().unwrap();
        let legacy_dec = VmSnapshot::decode(&legacy_bytes).unwrap();
        assert_eq!(legacy_dec.devices.hvf_meta, None);

        // HVF snapshot with hvf_meta roundtrips cleanly for 4 KiB and 16 KiB granules.
        for (flags, granule) in [
            (0u64, 16384u32),
            (HVF_META_FLAG_TSO_POLICY, 4096u32),
            (0u64, 4096u32),
            (HVF_META_FLAG_TSO_POLICY, 16384u32),
        ] {
            let mut snap = sample_snapshot();
            snap.meta.arch_id = ARCH_HVF_AARCH64;
            snap.vgic.hvf_gic_state = vec![0xaa, 0xbb, 0xcc, 0xdd];
            snap.devices.hvf_meta = Some(HvfMetaSnapshot {
                flags,
                ipa_granule_bytes: granule,
            });
            let encoded = snap.encode().unwrap();
            let decoded = VmSnapshot::decode(&encoded).unwrap();
            assert_eq!(decoded.devices.hvf_meta, snap.devices.hvf_meta);
        }

        // Non-HVF arch_id with hvf_meta must fail closed on both encode and decode.
        let mut bad_arch = sample_snapshot();
        bad_arch.meta.arch_id = ARCH_AARCH64;
        bad_arch.devices.hvf_meta = Some(HvfMetaSnapshot {
            flags: HVF_META_FLAG_TSO_POLICY,
            ipa_granule_bytes: 4096,
        });
        assert!(bad_arch.encode().is_err());

        let mut bad_arch_tail = Vec::new();
        append_hvf_meta_tlv(&mut bad_arch_tail, bad_arch.devices.hvf_meta).unwrap();
        let mut bad_arch_payload = legacy_bytes[HEADER_BYTES..].to_vec();
        bad_arch_payload.extend_from_slice(&bad_arch_tail);
        let mut bad_arch_wire = Vec::with_capacity(HEADER_BYTES + bad_arch_payload.len());
        bad_arch_wire.extend_from_slice(&SNAPSHOT_MAGIC);
        bad_arch_wire.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        bad_arch_wire.extend_from_slice(&(bad_arch_payload.len() as u32).to_le_bytes());
        bad_arch_wire.extend_from_slice(&crc32c(&bad_arch_payload).to_le_bytes());
        bad_arch_wire.extend_from_slice(&bad_arch_payload);
        assert!(VmSnapshot::decode(&bad_arch_wire).is_err());

        // Malformed TLV payloads (unknown flags, bad granule, non-zero reserved, bad len, duplicate)
        // must all fail closed.
        let make_raw_tlv = |body: &[u8]| {
            let mut buf = Vec::new();
            buf.extend_from_slice(&SNAP_EXT_TAG_HVF_META.to_le_bytes());
            buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
            buf.extend_from_slice(body);
            buf
        };
        // Short length
        assert!(decode_snapshot_extension_tlvs(&make_raw_tlv(&[0u8; 12])).is_err());
        // Unknown flag bit
        let mut bad_flags = [0u8; 16];
        bad_flags[0..8].copy_from_slice(&(1u64 << 1).to_le_bytes());
        bad_flags[8..12].copy_from_slice(&4096u32.to_le_bytes());
        assert!(decode_snapshot_extension_tlvs(&make_raw_tlv(&bad_flags)).is_err());
        // Unsupported granule size
        let mut bad_gran = [0u8; 16];
        bad_gran[8..12].copy_from_slice(&8192u32.to_le_bytes());
        assert!(decode_snapshot_extension_tlvs(&make_raw_tlv(&bad_gran)).is_err());
        // Non-zero reserved word
        let mut bad_res = [0u8; 16];
        bad_res[8..12].copy_from_slice(&4096u32.to_le_bytes());
        bad_res[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert!(decode_snapshot_extension_tlvs(&make_raw_tlv(&bad_res)).is_err());
        // Duplicate TLV
        let mut dup = Vec::new();
        append_hvf_meta_tlv(
            &mut dup,
            Some(HvfMetaSnapshot {
                flags: 0,
                ipa_granule_bytes: 4096,
            }),
        )
        .unwrap();
        append_hvf_meta_tlv(
            &mut dup,
            Some(HvfMetaSnapshot {
                flags: 0,
                ipa_granule_bytes: 4096,
            }),
        )
        .unwrap();
        assert!(decode_snapshot_extension_tlvs(&dup).is_err());
    }

    #[test]
    fn vgic_its_tlv_roundtrip_and_fast_demux_restore_policy() {
        let snap = sample_snapshot();
        let mut its_regs = vec![
            (arm64_kvm_restore::GITS_IIDR, 0x4b00_043b),
            (arm64_kvm_restore::GITS_CBASER, 0x8000_0000_4100_0000),
            (arm64_kvm_restore::GITS_CREADR, 0x0000_0100),
            (arm64_kvm_restore::GITS_CWRITER, 0x0000_0100),
        ];
        for i in 0..arm64_kvm_restore::GITS_BASER_COUNT {
            its_regs.push((
                arm64_kvm_restore::GITS_BASER_BASE + (i as u64) * 8,
                if i == 0 { 0x9907_0000_4101_0000 } else { 0 },
            ));
        }
        its_regs.push((arm64_kvm_restore::GITS_CTLR, 0x8000_0001));
        let its = VgicItsSnapshot {
            base_addr: crate::boot::GIC_ITS_BASE,
            regs: its_regs,
        };

        // Roundtrip with VGIC_ITS TLV preserves exact ITS base + registers.
        let encoded = snap.encode_with_its(Some(&its)).unwrap();
        let (decoded, decoded_its) = VmSnapshot::decode_with_its(&encoded).unwrap();
        assert_eq!(decoded, snap);
        assert_eq!(decoded_its, Some(its.clone()));

        // Legacy snapshots without VGIC_ITS decode with None.
        let legacy = snap.encode().unwrap();
        let (decoded_legacy, legacy_its) = VmSnapshot::decode_with_its(&legacy).unwrap();
        assert_eq!(decoded_legacy, snap);
        assert!(legacy_its.is_none());

        // Non-GICv3 snapshot carrying VGIC_ITS must fail closed.
        let mut gicv2_snap = snap.clone();
        gicv2_snap.meta.gic_version = GicVersion::V2;
        gicv2_snap.vgic.gic_version = GicVersion::V2;
        let bad_gicv2 = gicv2_snap.encode_with_its(Some(&its)).unwrap();
        assert!(VmSnapshot::decode_with_its(&bad_gicv2).is_err());

        // Unaligned ITS base address fails closed on encode.
        let bad_its = VgicItsSnapshot {
            base_addr: 0x0808_0004,
            regs: its.regs.clone(),
        };
        assert!(snap.encode_with_its(Some(&bad_its)).is_err());

        // Missing mandatory ITS register (CTLR or any GITS_BASER[0..7]), unknown register
        // offset, and duplicate offsets all fail closed on both encode and decode.
        let mut missing_ctlr = its.clone();
        missing_ctlr
            .regs
            .retain(|&(off, _)| off != arm64_kvm_restore::GITS_CTLR);
        assert!(snap.encode_with_its(Some(&missing_ctlr)).is_err());

        let mut missing_baser7 = its.clone();
        missing_baser7
            .regs
            .retain(|&(off, _)| off != arm64_kvm_restore::GITS_BASER_BASE + 7 * 8);
        assert!(snap.encode_with_its(Some(&missing_baser7)).is_err());

        let mut unknown_off = its.clone();
        unknown_off.regs.push((0x0140, 6)); // past GITS_BASER7
        assert!(snap.encode_with_its(Some(&unknown_off)).is_err());

        let mut dup_its = its.clone();
        dup_its.regs.push((arm64_kvm_restore::GITS_CBASER, 3));
        assert!(snap.encode_with_its(Some(&dup_its)).is_err());

        // Scrambled ITS register input is ordered strictly as IIDR -> CBASER -> CREADR ->
        // CWRITER -> BASER[0..7] ascending, with CTLR separated for post-RESTORE_TABLES.
        let mut scrambled_regs = vec![
            (arm64_kvm_restore::GITS_CTLR, 0x8000_0001),
            (arm64_kvm_restore::GITS_BASER_BASE + 16, 0x3333),
            (arm64_kvm_restore::GITS_CREADR, 0x100),
            (arm64_kvm_restore::GITS_BASER_BASE, 0x1111),
            (arm64_kvm_restore::GITS_CWRITER, 0x120),
            (arm64_kvm_restore::GITS_CBASER, 0x8000_0001_4000_0000),
            (arm64_kvm_restore::GITS_IIDR, 0x4b00_043b),
        ];
        for i in [7usize, 5, 3, 1, 6, 4] {
            scrambled_regs.push((
                arm64_kvm_restore::GITS_BASER_BASE + (i as u64) * 8,
                0x1000 + i as u64,
            ));
        }
        let scrambled = VgicItsSnapshot {
            base_addr: crate::boot::GIC_ITS_BASE,
            regs: scrambled_regs,
        };
        let (pre_table, ctlr) = arm64_kvm_restore::ordered_vgic_its_restore_regs(&scrambled).unwrap();
        assert_eq!(
            pre_table,
            vec![
                (arm64_kvm_restore::GITS_IIDR, 0x4b00_043b),
                (arm64_kvm_restore::GITS_CBASER, 0x8000_0001_4000_0000),
                (arm64_kvm_restore::GITS_CREADR, 0x100),
                (arm64_kvm_restore::GITS_CWRITER, 0x120),
                (arm64_kvm_restore::GITS_BASER_BASE, 0x1111),
                (arm64_kvm_restore::GITS_BASER_BASE + 8, 0x1001),
                (arm64_kvm_restore::GITS_BASER_BASE + 16, 0x3333),
                (arm64_kvm_restore::GITS_BASER_BASE + 24, 0x1003),
                (arm64_kvm_restore::GITS_BASER_BASE + 32, 0x1004),
                (arm64_kvm_restore::GITS_BASER_BASE + 40, 0x1005),
                (arm64_kvm_restore::GITS_BASER_BASE + 48, 0x1006),
                (arm64_kvm_restore::GITS_BASER_BASE + 56, 0x1007),
            ]
        );
        assert_eq!(ctlr, 0x8000_0001);

        // 64-bit GICv3 redistributor/distributor split-32 ioctl roundtrip preserves bits [63:32]
        // (GPA > 4 GiB, OuterCache, PTZ, and IROUTER Aff3).
        let mut reg_map = HashMap::<u64, u32>::new();
        let high_propbaser: u64 = (1u64 << 56) | 0x0000_0001_4200_000f;
        let high_pendbaser: u64 = (1u64 << 62) | 0x0000_0002_8400_0000;
        let high_irouter: u64 = (0xabu64 << 32) | 0x0001_0002;
        arm64_kvm_restore::gic_write_u64_split32(0x70, high_propbaser, |a, v| {
            reg_map.insert(a, v);
            Ok::<(), ()>(())
        })
        .unwrap();
        arm64_kvm_restore::gic_write_u64_split32(0x78, high_pendbaser, |a, v| {
            reg_map.insert(a, v);
            Ok::<(), ()>(())
        })
        .unwrap();
        arm64_kvm_restore::gic_write_u64_split32(0x6100, high_irouter, |a, v| {
            reg_map.insert(a, v);
            Ok::<(), ()>(())
        })
        .unwrap();
        assert_eq!(
            arm64_kvm_restore::gic_read_u64_split32(0x70, |a| Ok::<u32, ()>(reg_map[&a])).unwrap(),
            high_propbaser
        );
        assert_eq!(
            arm64_kvm_restore::gic_read_u64_split32(0x78, |a| Ok::<u32, ()>(reg_map[&a])).unwrap(),
            high_pendbaser
        );
        assert_eq!(
            arm64_kvm_restore::gic_read_u64_split32(0x6100, |a| Ok::<u32, ()>(reg_map[&a])).unwrap(),
            high_irouter
        );

        // SAVE_PENDING_TABLES error policy: ITS active fails closed on every errno;
        // non-ITS allows only ENXIO/EOPNOTSUPP.
        assert!(arm64_kvm_restore::check_save_pending_tables_errno(true, libc::ENXIO).is_err());
        assert!(arm64_kvm_restore::check_save_pending_tables_errno(true, libc::EFAULT).is_err());
        assert!(arm64_kvm_restore::check_save_pending_tables_errno(false, libc::ENXIO).is_ok());
        assert!(arm64_kvm_restore::check_save_pending_tables_errno(false, libc::EOPNOTSUPP).is_ok());
        assert!(arm64_kvm_restore::check_save_pending_tables_errno(false, libc::EFAULT).is_err());

        // Fast restore filter: restore_demux_regs=true forces KVM_REG_ARM_DEMUX restoration
        // even on same_host_cpu, while O(1) vcpu0_map skips matching VM-wide FW regs on vCPU 1.
        let demux_id = arm64_kvm_restore::KVM_REG_ARM64
            | arm64_kvm_restore::KVM_REG_SIZE_U32
            | (arm64_kvm_restore::KVM_REG_ARM_DEMUX as u64);
        let demux_id_l2 = demux_id | 2;
        let fw_id = arm64_kvm_restore::KVM_REG_ARM64
            | arm64_kvm_restore::KVM_REG_SIZE_U64
            | (arm64_kvm_restore::KVM_REG_ARM_FW as u64);
        let v0_regs = vec![
            VcpuReg {
                id: demux_id,
                data: 0x701f_e01au32.to_le_bytes().to_vec(),
            },
            VcpuReg {
                id: fw_id,
                data: 0x0001_0001u64.to_le_bytes().to_vec(),
            },
        ];

        // Complete DEMUX coverage requires every vCPU to carry matching DEMUX register sets.
        let full_vcpus = vec![
            VcpuSnapshot {
                mp_state: 0,
                mpidr: 0,
                regs: v0_regs.clone(),
            },
            VcpuSnapshot {
                mp_state: 0,
                mpidr: 1,
                regs: vec![VcpuReg {
                    id: demux_id,
                    data: 0x701f_e01au32.to_le_bytes().to_vec(),
                }],
            },
        ];
        assert!(arm64_kvm_restore::snapshot_has_complete_demux_coverage(&full_vcpus));
        let partial_vcpus = vec![
            VcpuSnapshot {
                mp_state: 0,
                mpidr: 0,
                regs: v0_regs.clone(),
            },
            VcpuSnapshot {
                mp_state: 0,
                mpidr: 1,
                regs: vec![],
            },
        ];
        assert!(!arm64_kvm_restore::snapshot_has_complete_demux_coverage(&partial_vcpus));
        let mismatched_vcpus = vec![
            VcpuSnapshot {
                mp_state: 0,
                mpidr: 0,
                regs: vec![
                    VcpuReg { id: demux_id, data: vec![0; 4] },
                    VcpuReg { id: demux_id_l2, data: vec![0; 4] },
                ],
            },
            VcpuSnapshot {
                mp_state: 0,
                mpidr: 1,
                regs: vec![VcpuReg { id: demux_id, data: vec![0; 4] }],
            },
        ];
        assert!(!arm64_kvm_restore::snapshot_has_complete_demux_coverage(&mismatched_vcpus));
        assert!(!arm64_kvm_restore::snapshot_has_complete_demux_coverage(&[]));

        let v0_map = arm64_kvm_restore::build_vcpu0_reg_map(&v0_regs);
        assert!(arm64_kvm_restore::should_skip_reg_restore_fast(
            demux_id,
            &v0_regs[0].data,
            0,
            0x8000_0000,
            true,
            false,
            None,
        ));
        assert!(!arm64_kvm_restore::should_skip_reg_restore_fast(
            demux_id,
            &v0_regs[0].data,
            0,
            0x8000_0000,
            true,
            true,
            None,
        ));
        assert!(arm64_kvm_restore::should_skip_reg_restore_fast(
            fw_id,
            &v0_regs[1].data,
            1,
            0x8000_0001,
            true,
            true,
            Some(&v0_map),
        ));
    }
}
