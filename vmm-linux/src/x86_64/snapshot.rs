use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::irq::MAX_SPIS;
use crate::memory::{
    x86_max_ram_for_phys_bits, MAX_HOST_PAGE_SIZE, MIN_HOST_PAGE_SIZE, MIN_RAM_SIZE,
};
use crate::net::egress::DomainIpSnapshotEntry;
use crate::pci::{PciBusSnapshot, PciSlotSnapshot};
use crate::snapshot::{
    append_domain_ip_cache_tlv, append_pci_msix_tlv, crc32c, decode_snapshot_extension_tlvs,
    HotSet, SnapshotDir, HOTSET_FILE_NAME, MAX_SNAP_VCPUS, SNAPSHOT_MAGIC, SNAPSHOT_VERSION,
    STATE_FILE_NAME,
};
use crate::virtio::pci::{VirtioPciSnapshot, MSIX_NO_VECTOR};
use crate::virtio::queue::VirtQueueSnapshot;
use crate::x86_64::boot::{X86_ECAM_BASE, X86_ECAM_SIZE, X86_PCI_GSI_BASE, X86_RAM_BASE};
use crate::x86_64::serial::Serial16550Snapshot;

pub const ARCH_X86_64: u32 = 3;
pub const IRQCHIP_X86_APIC: u8 = 4;

const HEADER_BYTES: usize = 20;
const MAX_STATE_PAYLOAD: usize = 16 * 1024 * 1024;
const MAX_DISKS: usize = 32;
const MAX_PCI_SLOTS: usize = 32;
const MAX_QUEUES_PER_DEV: usize = 8;
const MAX_BLOB_BYTES: usize = 65536;
const MAX_MSRS_PER_VCPU: usize = 4096;
const MAX_SERIAL_RX: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X86SnapshotMeta {
    pub host_page_size: u32,
    pub phys_bits: u32,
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
pub struct X86VmStateSnapshot {
    pub clock_ns: u64,
    pub pic_master: Vec<u8>,
    pub pic_slave: Vec<u8>,
    pub ioapic: Vec<u8>,
    pub pit2: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X86VcpuSnapshot {
    pub mp_state: u32,
    pub regs: Vec<u8>,
    pub sregs: Vec<u8>,
    pub fpu: Vec<u8>,
    pub xsave: Vec<u8>,
    pub xcrs: Vec<u8>,
    pub lapic: Vec<u8>,
    pub events: Vec<u8>,
    pub debugregs: Vec<u8>,
    pub msrs: Vec<(u32, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X86DevicesSnapshot {
    pub irq_sources: [u64; MAX_SPIS],
    pub serial: Serial16550Snapshot,
    pub pci_cfg_addr: u32,
    pub pci: PciBusSnapshot,
    pub domain_ip_cache: Vec<DomainIpSnapshotEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X86VmSnapshot {
    pub meta: X86SnapshotMeta,
    pub vm: X86VmStateSnapshot,
    pub vcpus: Vec<X86VcpuSnapshot>,
    pub devices: X86DevicesSnapshot,
}

#[derive(Debug, Clone)]
pub struct ParsedX86Snapshot {
    pub state: X86VmSnapshot,
    pub hotset: Option<HotSet>,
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
    fn push_blob(&mut self, b: &[u8], max: usize, label: &str) -> Result<(), String> {
        self.push_len(b.len(), max, label)?;
        self.push_bytes(b);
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
                "truncated snapshot: need {n} bytes at {}, total {}",
                self.pos,
                self.buf.len()
            ));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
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
    fn read_blob(&mut self, max: usize, label: &str) -> Result<Vec<u8>, String> {
        let n = self.read_len(max, label)?;
        Ok(self.read_exact(n)?.to_vec())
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

const X86_SNAPSHOT_VERSION_MSIX: u32 = 2;

impl X86VmSnapshot {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let mut w = Writer::new();

        // 57-byte common KIDOSNP1 metadata prefix (parsed by kido-d slotpool cache).
        w.push_u32(ARCH_X86_64);
        w.push_u8(IRQCHIP_X86_APIC);
        w.push_u32(self.meta.host_page_size);
        w.push_u32(self.meta.phys_bits);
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

        // VM-wide x86_64 state
        w.push_u64(self.vm.clock_ns);
        w.push_blob(&self.vm.pic_master, MAX_BLOB_BYTES, "pic_master")?;
        w.push_blob(&self.vm.pic_slave, MAX_BLOB_BYTES, "pic_slave")?;
        w.push_blob(&self.vm.ioapic, MAX_BLOB_BYTES, "ioapic")?;
        w.push_blob(&self.vm.pit2, MAX_BLOB_BYTES, "pit2")?;

        // Per-vCPU state
        w.push_len(self.vcpus.len(), MAX_SNAP_VCPUS, "vcpus")?;
        for vcpu in &self.vcpus {
            w.push_u32(vcpu.mp_state);
            w.push_blob(&vcpu.regs, MAX_BLOB_BYTES, "vcpu_regs")?;
            w.push_blob(&vcpu.sregs, MAX_BLOB_BYTES, "vcpu_sregs")?;
            w.push_blob(&vcpu.fpu, MAX_BLOB_BYTES, "vcpu_fpu")?;
            w.push_blob(&vcpu.xsave, MAX_BLOB_BYTES, "vcpu_xsave")?;
            w.push_blob(&vcpu.xcrs, MAX_BLOB_BYTES, "vcpu_xcrs")?;
            w.push_blob(&vcpu.lapic, MAX_BLOB_BYTES, "vcpu_lapic")?;
            w.push_blob(&vcpu.events, MAX_BLOB_BYTES, "vcpu_events")?;
            w.push_blob(&vcpu.debugregs, MAX_BLOB_BYTES, "vcpu_debugregs")?;
            w.push_len(vcpu.msrs.len(), MAX_MSRS_PER_VCPU, "vcpu_msrs")?;
            for &(idx, val) in &vcpu.msrs {
                w.push_u32(idx);
                w.push_u64(val);
            }
        }

        // Devices
        for &mask in &self.devices.irq_sources {
            w.push_u64(mask);
        }
        w.push_blob(
            &self.devices.serial.rx_fifo,
            MAX_SERIAL_RX,
            "serial_rx_fifo",
        )?;
        w.push_u8(self.devices.serial.ier);
        w.push_u8(self.devices.serial.fcr);
        w.push_u8(self.devices.serial.lcr);
        w.push_u8(self.devices.serial.mcr);
        w.push_u8(self.devices.serial.scr);
        w.push_u8(self.devices.serial.dll);
        w.push_u8(self.devices.serial.dlm);
        w.push_bool(self.devices.serial.thre_pending);

        w.push_u32(self.devices.pci_cfg_addr);
        w.push_bytes(&self.devices.pci.host_bridge_config);
        w.push_len(self.devices.pci.slots.len(), MAX_PCI_SLOTS, "pci_slots")?;
        for slot in &self.devices.pci.slots {
            w.push_u8(slot.dev_num);
            w.push_u16(slot.pci_device_id);
            w.push_bytes(&slot.config);
            w.push_u32(slot.virtio.device_feature_select);
            w.push_u32(slot.virtio.driver_feature_select);
            w.push_u64(slot.virtio.driver_features);
            w.push_u8(slot.virtio.device_status);
            w.push_u16(slot.virtio.queue_select);
            w.push_u8(slot.virtio.isr_status);
            w.push_bool(slot.virtio.intx_disabled);
            w.push_bool(slot.virtio.bus_master);
            w.push_len(
                slot.virtio.queues.len(),
                MAX_QUEUES_PER_DEV,
                "virtio_queues",
            )?;
            for q in &slot.virtio.queues {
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
        let has_pci_msix = self.devices.pci.slots.iter().any(|s| {
            s.msix.is_some()
                || s.virtio.config_generation != 0
                || s.virtio.msix_config_vec != MSIX_NO_VECTOR
                || s.virtio
                    .queue_msix_vectors
                    .iter()
                    .any(|&v| v != MSIX_NO_VECTOR)
        });
        if has_pci_msix {
            append_pci_msix_tlv(&mut w.buf, &self.devices.pci.slots)?;
        }

        let payload = w.buf;
        if payload.len() > MAX_STATE_PAYLOAD {
            return Err(format!(
                "snapshot payload {} exceeds limit {MAX_STATE_PAYLOAD}",
                payload.len()
            ));
        }
        let version = if has_pci_msix {
            X86_SNAPSHOT_VERSION_MSIX
        } else {
            SNAPSHOT_VERSION
        };
        let crc = crc32c(&payload);
        let mut out = Vec::with_capacity(HEADER_BYTES + payload.len());
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < HEADER_BYTES {
            return Err(format!(
                "snapshot too small ({} bytes, need >= {HEADER_BYTES})",
                raw.len()
            ));
        }
        if raw[0..8] != SNAPSHOT_MAGIC {
            return Err("invalid snapshot magic (expected KIDOSNP1)".to_string());
        }
        let ver = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if ver != SNAPSHOT_VERSION && ver != X86_SNAPSHOT_VERSION_MSIX {
            return Err(format!("unsupported snapshot version {ver}"));
        }
        let payload_len = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        if payload_len > MAX_STATE_PAYLOAD {
            return Err(format!(
                "snapshot payload {payload_len} exceeds limit {MAX_STATE_PAYLOAD}"
            ));
        }
        let expected_crc = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        if raw.len() != HEADER_BYTES + payload_len {
            return Err(format!(
                "snapshot length mismatch: got {}, header declares {}",
                raw.len(),
                HEADER_BYTES + payload_len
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
        let arch_id = r.read_u32()?;
        if arch_id != ARCH_X86_64 {
            return Err(format!(
                "snapshot arch {arch_id} does not match x86_64 ({ARCH_X86_64})"
            ));
        }
        let irqchip_ver = r.read_u8()?;
        if irqchip_ver != IRQCHIP_X86_APIC {
            return Err(format!("unsupported x86_64 irqchip version {irqchip_ver}"));
        }
        let host_page_size = r.read_u32()?;
        if !(MIN_HOST_PAGE_SIZE as u32..=MAX_HOST_PAGE_SIZE as u32).contains(&host_page_size)
            || !host_page_size.is_power_of_two()
        {
            return Err(format!("invalid snapshot host_page_size {host_page_size}"));
        }
        let phys_bits = r.read_u32()?;
        if !(32..=52).contains(&phys_bits) {
            return Err(format!("invalid snapshot phys_bits {phys_bits}"));
        }
        let ecam_base = r.read_u64()?;
        let ecam_size = r.read_u64()?;
        if ecam_base != X86_ECAM_BASE || ecam_size != X86_ECAM_SIZE {
            return Err(format!(
                "invalid x86_64 snapshot ECAM {ecam_base:#x}+{ecam_size:#x} (expected {X86_ECAM_BASE:#x}+{X86_ECAM_SIZE:#x})"
            ));
        }
        let ram_base = r.read_u64()?;
        if ram_base != X86_RAM_BASE {
            return Err(format!("invalid x86_64 snapshot ram_base {ram_base:#x}"));
        }
        let ram_size = r.read_u64()?;
        let ram_usize = usize::try_from(ram_size)
            .map_err(|_| format!("snapshot ram_size {ram_size} overflows usize"))?;
        let max_ram = x86_max_ram_for_phys_bits(phys_bits);
        if !(MIN_RAM_SIZE..=max_ram).contains(&ram_usize)
            || (ram_usize & (host_page_size as usize - 1)) != 0
        {
            return Err(format!(
                "invalid snapshot ram_size {ram_size:#x} (phys_bits={phys_bits}, max={max_ram:#x})"
            ));
        }
        let ram_nonzero_pages = r.read_u64()?;
        if ram_nonzero_pages > ram_size / u64::from(host_page_size) {
            return Err("snapshot ram_nonzero_pages exceeds total RAM pages".to_string());
        }
        let num_cpus = r.read_u32()?;
        if num_cpus == 0 || num_cpus as usize > MAX_SNAP_VCPUS {
            return Err(format!("invalid snapshot num_cpus {num_cpus}"));
        }

        let mut guest_mac = [0u8; 6];
        guest_mac.copy_from_slice(r.read_exact(6)?);
        if guest_mac == [0u8; 6] || (guest_mac[0] & 1) != 0 {
            return Err("invalid snapshot guest_mac (zero or multicast)".to_string());
        }
        let disk_count = r.read_len(MAX_DISKS, "disk_sizes")?;
        let mut disk_sizes = Vec::with_capacity(disk_count);
        for _ in 0..disk_count {
            disk_sizes.push(r.read_u64()?);
        }

        let meta = X86SnapshotMeta {
            host_page_size,
            phys_bits,
            ecam_base,
            ecam_size,
            ram_base,
            ram_size,
            ram_nonzero_pages,
            num_cpus,
            guest_mac,
            disk_sizes,
        };

        let vm = X86VmStateSnapshot {
            clock_ns: r.read_u64()?,
            pic_master: r.read_blob(MAX_BLOB_BYTES, "pic_master")?,
            pic_slave: r.read_blob(MAX_BLOB_BYTES, "pic_slave")?,
            ioapic: r.read_blob(MAX_BLOB_BYTES, "ioapic")?,
            pit2: r.read_blob(MAX_BLOB_BYTES, "pit2")?,
        };

        let vcpu_count = r.read_len(MAX_SNAP_VCPUS, "vcpus")?;
        if vcpu_count != num_cpus as usize {
            return Err(format!(
                "snapshot vcpu count {vcpu_count} != meta.num_cpus {num_cpus}"
            ));
        }
        let mut vcpus = Vec::with_capacity(vcpu_count.min(r.remaining() / 36));
        for _ in 0..vcpu_count {
            let mp_state = r.read_u32()?;
            let regs = r.read_blob(MAX_BLOB_BYTES, "vcpu_regs")?;
            let sregs = r.read_blob(MAX_BLOB_BYTES, "vcpu_sregs")?;
            let fpu = r.read_blob(MAX_BLOB_BYTES, "vcpu_fpu")?;
            let xsave = r.read_blob(MAX_BLOB_BYTES, "vcpu_xsave")?;
            let xcrs = r.read_blob(MAX_BLOB_BYTES, "vcpu_xcrs")?;
            let lapic = r.read_blob(MAX_BLOB_BYTES, "vcpu_lapic")?;
            let events = r.read_blob(MAX_BLOB_BYTES, "vcpu_events")?;
            let debugregs = r.read_blob(MAX_BLOB_BYTES, "vcpu_debugregs")?;
            let msr_count = r.read_len(MAX_MSRS_PER_VCPU, "vcpu_msrs")?;
            let mut msrs = Vec::with_capacity(msr_count.min(r.remaining() / 12));
            for _ in 0..msr_count {
                msrs.push((r.read_u32()?, r.read_u64()?));
            }
            vcpus.push(X86VcpuSnapshot {
                mp_state,
                regs,
                sregs,
                fpu,
                xsave,
                xcrs,
                lapic,
                events,
                debugregs,
                msrs,
            });
        }

        let pci_gsi_start = X86_PCI_GSI_BASE as usize;
        let pci_gsi_end = pci_gsi_start + 4;
        let mut irq_sources = [0u64; MAX_SPIS];
        for (idx, slot) in irq_sources.iter_mut().enumerate() {
            let mask = r.read_u64()?;
            if mask != 0 && !(pci_gsi_start..pci_gsi_end).contains(&idx) {
                return Err(format!(
                    "invalid x86_64 snapshot irq_sources[{idx}]={mask:#x} outside PCI GSI range {pci_gsi_start}..{pci_gsi_end}"
                ));
            }
            *slot = mask;
        }
        let serial = Serial16550Snapshot {
            rx_fifo: r.read_blob(MAX_SERIAL_RX, "serial_rx_fifo")?,
            ier: r.read_u8()?,
            fcr: r.read_u8()?,
            lcr: r.read_u8()?,
            mcr: r.read_u8()?,
            scr: r.read_u8()?,
            dll: r.read_u8()?,
            dlm: r.read_u8()?,
            thre_pending: r.read_bool()?,
        };
        let pci_cfg_addr = r.read_u32()?;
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
        let domain_ip_cache = if tail_len > 0 {
            let tail = r.read_exact(tail_len)?;
            let mut exts = decode_snapshot_extension_tlvs(tail)?;
            if ver == SNAPSHOT_VERSION && !exts.pci_msix.is_empty() {
                return Err(
                    "x86_64 snapshot v1 must not carry PCI_MSIX extension TLV (requires v2)"
                        .to_string(),
                );
            }
            for entry in exts.pci_msix.drain(..) {
                let slot = slots
                    .iter_mut()
                    .find(|s| s.dev_num == entry.dev_num)
                    .ok_or_else(|| {
                        format!(
                            "pci_msix snapshot TLV references unknown PCI slot {}",
                            entry.dev_num
                        )
                    })?;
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
            exts.domain_ip_cache
        } else {
            Vec::new()
        };
        r.finish()?;

        Ok(Self {
            meta,
            vm,
            vcpus,
            devices: X86DevicesSnapshot {
                irq_sources,
                serial,
                pci_cfg_addr,
                pci: PciBusSnapshot {
                    host_bridge_config,
                    slots,
                },
                domain_ip_cache,
            },
        })
    }

    #[allow(dead_code)]
    pub fn write_to_file(&self, path: &Path) -> Result<(), String> {
        self.write_to_file_with_sync(path, true)
    }

    pub fn write_to_file_with_sync(&self, path: &Path, durable: bool) -> Result<(), String> {
        let bytes = self.encode()?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create snapshot state '{}': {e}", path.display()))?;
        let res = (|| -> io::Result<()> {
            f.write_all(&bytes)?;
            if durable {
                f.sync_all()?;
            }
            Ok(())
        })();
        if let Err(e) = res {
            let _ = std::fs::remove_file(path);
            return Err(format!("write snapshot state '{}': {e}", path.display()));
        }
        Ok(())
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

impl ParsedX86Snapshot {
    pub fn load_from_dir(dir: &SnapshotDir) -> Result<Self, String> {
        let state_file = dir
            .open_file_ro(STATE_FILE_NAME)
            .map_err(|e| format!("open snapshot '{STATE_FILE_NAME}': {e}"))?;
        let state = X86VmSnapshot::read_from_opened_file(state_file)?;
        let hotset = match dir.open_optional_file_ro(HOTSET_FILE_NAME)? {
            Some(hf) => Some(HotSet::read_from_opened_file(hf, state.meta.ram_size)?),
            None => None,
        };
        Ok(Self { state, hotset })
    }

    pub fn load_from_fds(state_file: File, hotset_file: Option<File>) -> Result<Self, String> {
        let state = X86VmSnapshot::read_from_opened_file(state_file)?;
        let hotset = match hotset_file {
            Some(hf) => Some(HotSet::read_from_opened_file(hf, state.meta.ram_size)?),
            None => None,
        };
        Ok(Self { state, hotset })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_snapshot_roundtrip_and_crc_check() {
        let snap = X86VmSnapshot {
            meta: X86SnapshotMeta {
                host_page_size: 4096,
                phys_bits: 46,
                ecam_base: X86_ECAM_BASE,
                ecam_size: X86_ECAM_SIZE,
                ram_base: X86_RAM_BASE,
                ram_size: 512 * 1024 * 1024,
                ram_nonzero_pages: 1024,
                num_cpus: 2,
                guest_mac: [0x02, 0xdc, 0x72, 0x11, 0x22, 0x33],
                disk_sizes: vec![2 * 1024 * 1024 * 1024],
            },
            vm: X86VmStateSnapshot {
                clock_ns: 123_456_789,
                pic_master: vec![1, 2, 3, 4],
                pic_slave: vec![5, 6, 7, 8],
                ioapic: vec![9, 10, 11, 12],
                pit2: vec![13, 14],
            },
            vcpus: vec![
                X86VcpuSnapshot {
                    mp_state: 0,
                    regs: vec![0xaa; 144],
                    sregs: vec![0xbb; 312],
                    fpu: vec![0xcc; 416],
                    xsave: vec![0xdd; 4096],
                    xcrs: vec![0xee; 384],
                    lapic: vec![0x11; 1024],
                    events: vec![0x22; 64],
                    debugregs: vec![0x33; 128],
                    msrs: vec![(0x10, 999), (0xc000_0080, 0xd01)],
                },
                X86VcpuSnapshot {
                    mp_state: 3,
                    regs: vec![0xaa; 144],
                    sregs: vec![0xbb; 312],
                    fpu: vec![0xcc; 416],
                    xsave: Vec::new(),
                    xcrs: vec![0xee; 384],
                    lapic: vec![0x11; 1024],
                    events: vec![0x22; 64],
                    debugregs: vec![0x33; 128],
                    msrs: vec![(0x10, 999)],
                },
            ],
            devices: X86DevicesSnapshot {
                irq_sources: [0u64; MAX_SPIS],
                serial: Serial16550Snapshot {
                    rx_fifo: vec![b'x'],
                    ier: 3,
                    fcr: 0xc1,
                    lcr: 3,
                    mcr: 8,
                    scr: 0x55,
                    dll: 1,
                    dlm: 0,
                    thre_pending: true,
                },
                pci_cfg_addr: 0x8000_0800,
                pci: PciBusSnapshot {
                    host_bridge_config: [0u8; 256],
                    slots: Vec::new(),
                },
                domain_ip_cache: Vec::new(),
            },
        };

        let mut encoded = snap.encode().unwrap();
        // Verify common KIDOSNP1 prefix layout for slotpool.go compatibility:
        assert_eq!(&encoded[0..8], b"KIDOSNP1");
        let payload = &encoded[20..];
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), ARCH_X86_64);
        assert_eq!(payload[4], IRQCHIP_X86_APIC);
        assert_eq!(u64::from_le_bytes(payload[29..37].try_into().unwrap()), 0);
        assert_eq!(
            u64::from_le_bytes(payload[37..45].try_into().unwrap()),
            512 * 1024 * 1024
        );
        assert_eq!(u32::from_le_bytes(payload[53..57].try_into().unwrap()), 2);

        let decoded = X86VmSnapshot::decode(&encoded).unwrap();
        assert_eq!(decoded, snap);

        // Optional trailing domain_ip_cache TLV roundtrips identically on x86_64.
        let mut with_dns = snap.clone();
        with_dns.devices.domain_ip_cache = vec![DomainIpSnapshotEntry {
            domain: "registry.example.org".to_string(),
            ipv4: [93, 184, 216, 34],
            remaining_ttl_secs: 300,
        }];
        let ext_enc = with_dns.encode().unwrap();
        assert!(ext_enc.len() > encoded.len());
        assert_eq!(X86VmSnapshot::decode(&ext_enc).unwrap(), with_dns);

        // Optional trailing pci_msix TLV roundtrips MSI-X table, PBA, and queue vectors on x86_64.
        let mut with_msix = snap.clone();
        with_msix.devices.pci.slots.push(PciSlotSnapshot {
            dev_num: 1,
            pci_device_id: crate::pci::PCI_DEVICE_VIRTIO_BLK,
            config: [0u8; 256],
            virtio: VirtioPciSnapshot {
                device_feature_select: 0,
                driver_feature_select: 0,
                driver_features: crate::virtio::VIRTIO_F_VERSION_1,
                device_status: 0x0f,
                config_generation: 2,
                queue_select: 0,
                msix_config_vec: 0,
                queue_msix_vectors: vec![1],
                isr_status: 0,
                intx_disabled: false,
                bus_master: true,
                queues: vec![VirtQueueSnapshot {
                    size: 256,
                    enabled: true,
                    desc_table: 0x1000,
                    avail_ring: 0x2000,
                    used_ring: 0x3000,
                    next_avail: 4,
                    next_used: 4,
                }],
            },
            msix: Some(crate::pci_msi::MsixSnapshot {
                enabled: true,
                func_mask: false,
                table: [
                    [0xfee0_0000, 0, 0x41, 0],
                    [0xfee0_1000, 0, 0x42, 0],
                    [0, 0, 0, 1],
                    [0, 0, 0, 1],
                    [0, 0, 0, 1],
                    [0, 0, 0, 1],
                    [0, 0, 0, 1],
                    [0, 0, 0, 1],
                ],
                pba: 0x02,
            }),
        });
        let msix_enc = with_msix.encode().unwrap();
        assert_eq!(
            u32::from_le_bytes(encoded[8..12].try_into().unwrap()),
            SNAPSHOT_VERSION,
            "legacy INTx x86_64 snapshot must keep version 1"
        );
        assert_eq!(
            u32::from_le_bytes(msix_enc[8..12].try_into().unwrap()),
            X86_SNAPSHOT_VERSION_MSIX,
            "x86_64 snapshot emitting PCI_MSIX state must bump version to 2"
        );
        assert!(msix_enc.len() > encoded.len());
        assert_eq!(X86VmSnapshot::decode(&msix_enc).unwrap(), with_msix);

        // Downgrading the version header of an MSI-X snapshot back to v1 must fail closed.
        let mut bad_v1_msix = msix_enc.clone();
        bad_v1_msix[8..12].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        assert!(X86VmSnapshot::decode(&bad_v1_msix)
            .unwrap_err()
            .contains("must not carry PCI_MSIX"));

        // Corrupt 1 bit and ensure CRC rejects it.
        let last = encoded.len() - 1;
        encoded[last] ^= 0x01;
        assert!(X86VmSnapshot::decode(&encoded).is_err());

        // Reject invalid ECAM layout.
        let mut bad_ecam = snap.clone();
        bad_ecam.meta.ecam_base = 0x1000_0000;
        assert!(X86VmSnapshot::decode(&bad_ecam.encode().unwrap())
            .unwrap_err()
            .contains("ECAM"));

        // Reject zero or multicast guest_mac.
        let mut zero_mac = snap.clone();
        zero_mac.meta.guest_mac = [0; 6];
        assert!(X86VmSnapshot::decode(&zero_mac.encode().unwrap())
            .unwrap_err()
            .contains("guest_mac"));
        let mut mcast_mac = snap.clone();
        mcast_mac.meta.guest_mac = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
        assert!(X86VmSnapshot::decode(&mcast_mac.encode().unwrap())
            .unwrap_err()
            .contains("guest_mac"));

        // Reject non-PCI GSI irq_sources entry (outside 16..20), accept PCI GSI 17.
        let mut ok_irq = snap.clone();
        ok_irq.devices.irq_sources[17] = 1 << 1;
        assert!(X86VmSnapshot::decode(&ok_irq.encode().unwrap()).is_ok());

        let mut bad_irq = snap.clone();
        bad_irq.devices.irq_sources[4] = 1;
        assert!(X86VmSnapshot::decode(&bad_irq.encode().unwrap())
            .unwrap_err()
            .contains("irq_sources"));

        // Verify x86_64 supports >255.25 GiB RAM (512 GiB at 46-bit phys_bits) and >32 vCPUs.
        let mut big = snap.clone();
        big.meta.phys_bits = 46;
        big.meta.ram_size = 512u64 << 30;
        big.meta.num_cpus = 64;
        let template_vcpu = big.vcpus[0].clone();
        big.vcpus = vec![template_vcpu; 64];
        let dec_big = X86VmSnapshot::decode(&big.encode().unwrap()).unwrap();
        assert_eq!(dec_big.meta.ram_size, 512u64 << 30);
        assert_eq!(dec_big.meta.num_cpus, 64);

        // 39-bit phys_bits max RAM is 511 GiB (due to 1 GiB PCI hole 3..4 GiB).
        let mut bad_phys = snap.clone();
        bad_phys.meta.phys_bits = 39;
        bad_phys.meta.ram_size = 512u64 << 30;
        assert!(X86VmSnapshot::decode(&bad_phys.encode().unwrap()).is_err());

        // Exceeding MAX_SNAP_VCPUS must be rejected cleanly.
        let mut forged_cpus = snap;
        forged_cpus.meta.num_cpus = (MAX_SNAP_VCPUS + 1) as u32;
        assert!(X86VmSnapshot::decode(&forged_cpus.encode().unwrap()).is_err());
    }
}
