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
use crate::pci::{PciBusSnapshot, PciSlotSnapshot};
use crate::pl011::Pl011Snapshot;
use crate::pl031::Pl031Snapshot;
use crate::virtio::pci::VirtioPciSnapshot;
use crate::virtio::queue::VirtQueueSnapshot;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicesSnapshot {
    pub spi_sources: [u64; MAX_SPIS],
    pub pl011: Pl011Snapshot,
    pub pl031: Pl031Snapshot,
    pub pci: PciBusSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSnapshot {
    pub meta: SnapshotMeta,
    pub vcpus: Vec<VcpuSnapshot>,
    pub vgic: VgicSnapshot,
    pub devices: DevicesSnapshot,
}

/// Castagnoli CRC32C (polynomial 0x82F63B78 in reflected form).
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
        }
    }
    !crc
}

pub fn current_host_page_size() -> u32 {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps >= MIN_HOST_PAGE_SIZE as libc::c_long
        && ps <= u32::MAX as libc::c_long
        && (ps as u32).is_power_of_two()
    {
        ps as u32
    } else {
        MIN_HOST_PAGE_SIZE as u32
    }
}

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
    pub fn encode(&self) -> Result<Vec<u8>, String> {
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

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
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
                    queue_select,
                    isr_status,
                    intx_disabled,
                    bus_master,
                    queues,
                },
            });
        }

        r.finish()?;
        Ok(Self {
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
            },
        })
    }

    pub fn write_to_file(&self, path: &Path) -> Result<(), String> {
        let bytes = self.encode()?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create snapshot state '{}': {e}", path.display()))?;
        let write_res = (|| -> io::Result<()> {
            f.write_all(&bytes)?;
            f.sync_all()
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

    pub fn read_from_opened_file(mut f: File) -> Result<Self, String> {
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
        Self::decode(&buf)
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

    pub fn write_to_file(&self, path: &Path) -> Result<(), String> {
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
            f.sync_all()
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
}

impl ParsedSnapshot {
    pub fn load_from_dir(dir: &SnapshotDir) -> Result<Self, String> {
        let state_file = dir
            .open_file_ro(STATE_FILE_NAME)
            .map_err(|e| format!("open snapshot '{STATE_FILE_NAME}': {e}"))?;
        let state = VmSnapshot::read_from_opened_file(state_file)?;
        let hotset = match dir.open_optional_file_ro(HOTSET_FILE_NAME)? {
            Some(hf) => Some(HotSet::read_from_opened_file(hf, state.meta.ram_size)?),
            None => None,
        };
        Ok(Self { state, hotset })
    }

    pub fn load_from_fds(state_file: File, hotset_file: Option<File>) -> Result<Self, String> {
        let state = VmSnapshot::read_from_opened_file(state_file)?;
        let hotset = match hotset_file {
            Some(hf) => Some(HotSet::read_from_opened_file(hf, state.meta.ram_size)?),
            None => None,
        };
        Ok(Self { state, hotset })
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
        let state = VmSnapshot::read_from_opened_file(state_file)?;
        let hotset = match dir.open_optional_file_ro(HOTSET_FILE_NAME)? {
            Some(hf) => Some(HotSet::read_from_opened_file(hf, state.meta.ram_size)?),
            None => None,
        };
        let parsed = Arc::new(ParsedSnapshot { state, hotset });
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

/// Computes a strictly monotonic per-fork virtual counter (`CNTVCT_EL0`) starting value.
/// Adds a small bounded positive jitter (`1..=4096` ticks) derived from host CSPRNG so:
/// 1. Guest `mach_absolute_time()` never regresses backwards across snapshot restore.
/// 2. Concurrent forks never observe identical virtual counter values at resume.
/// 3. Pending `CNTV_CVAL_EL0` guest timer deadlines remain valid (jitter < 200 us at 24 MHz).
pub fn compute_fork_cntvct(saved: u64, csprng_u64: u64) -> u64 {
    let delta = 1 + (csprng_u64 & 0x0fff);
    saved.saturating_add(delta)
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
                            queue_select: 0,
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
                    }],
                },
            },
        }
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
}
