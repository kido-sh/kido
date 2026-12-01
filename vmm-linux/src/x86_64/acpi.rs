use crate::memory::GuestMemory;
use crate::x86_64::boot::{
    pci_intx_gsi, X86_ACPI_RESET_PORT, X86_ACPI_SLEEP_PORT, X86_ACPI_STAT_PORT, X86_ECAM_BASE,
    X86_ECAM_END_BUS, X86_IOAPIC_BASE, X86_LAPIC_BASE, X86_MMIO32_BASE, X86_MMIO32_SIZE,
    X86_RSDP_GPA,
};

pub const ACPI_XSDT_GPA: u64 = X86_RSDP_GPA + 0x0100;
pub const ACPI_FADT_GPA: u64 = X86_RSDP_GPA + 0x0200;
pub const ACPI_MADT_GPA: u64 = X86_RSDP_GPA + 0x0400;
pub const ACPI_MCFG_GPA: u64 = X86_RSDP_GPA + 0x1400;
pub const ACPI_DSDT_GPA: u64 = X86_RSDP_GPA + 0x1600;
const ACPI_TABLE_LIMIT: u64 = X86_RSDP_GPA + 0x10000;

/// Architectural 8-bit xAPIC ID ceiling (`0..=253`; `0xfe` IOAPIC/MSI, `0xff` broadcast).
pub const X86_MAX_VCPUS: usize = 254;

const ACPI_OEM_ID: &[u8; 6] = b"KIDO  ";
const ACPI_CREATOR_ID: &[u8; 4] = b"KIDO";
pub(crate) const ACPI_RESET_VALUE: u8 = 0x06;
const FADT_LEN: usize = 276;

const FADT_PWR_BTN: u32 = 1 << 4;
const FADT_SLP_BTN: u32 = 1 << 5;
const FADT_RESET_SUP: u32 = 1 << 10;
const FADT_HW_REDUCED: u32 = 1 << 20;

const AML_ZERO: u8 = 0x00;
const AML_ONE: u8 = 0x01;
const AML_NAME_OP: u8 = 0x08;
const AML_BYTE_PREFIX: u8 = 0x0a;
const AML_WORD_PREFIX: u8 = 0x0b;
const AML_DWORD_PREFIX: u8 = 0x0c;
const AML_SCOPE_OP: u8 = 0x10;
const AML_BUFFER_OP: u8 = 0x11;
const AML_PACKAGE_OP: u8 = 0x12;
const AML_EXT_OP: u8 = 0x5b;
const AML_DEVICE_OP: u8 = 0x82;

fn acpi_checksum(bytes: &[u8]) -> u8 {
    let sum = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    0u8.wrapping_sub(sum)
}

fn write_sdt_header(buf: &mut [u8], sig: &[u8; 4], rev: u8, table_id: &[u8; 8]) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(sig);
    buf[4..8].copy_from_slice(&len.to_le_bytes());
    buf[8] = rev;
    buf[9] = 0; // Checksum filled after payload is complete.
    buf[10..16].copy_from_slice(ACPI_OEM_ID);
    buf[16..24].copy_from_slice(table_id);
    buf[24..28].copy_from_slice(&1u32.to_le_bytes());
    buf[28..32].copy_from_slice(ACPI_CREATOR_ID);
    buf[32..36].copy_from_slice(&1u32.to_le_bytes());
}

fn finalize_sdt(buf: &mut [u8]) {
    buf[9] = 0;
    buf[9] = acpi_checksum(buf);
}

fn write_gas_io(dst: &mut [u8], port: u16) {
    dst[0] = 1; // SystemIO
    dst[1] = 8; // BitWidth
    dst[2] = 0; // BitOffset
    dst[3] = 1; // AccessSize = byte
    dst[4..12].copy_from_slice(&(port as u64).to_le_bytes());
}

pub fn build_rsdp(xsdt_gpa: u64) -> [u8; 36] {
    let mut b = [0u8; 36];
    b[0..8].copy_from_slice(b"RSD PTR ");
    b[9..15].copy_from_slice(ACPI_OEM_ID);
    b[15] = 2; // ACPI 2.0+
    b[20..24].copy_from_slice(&36u32.to_le_bytes());
    b[24..32].copy_from_slice(&xsdt_gpa.to_le_bytes());
    b[8] = acpi_checksum(&b[0..20]);
    b[32] = acpi_checksum(&b[0..36]);
    b
}

pub fn build_xsdt(entries: &[u64]) -> Vec<u8> {
    let mut buf = vec![0u8; 36 + entries.len() * 8];
    write_sdt_header(&mut buf, b"XSDT", 1, b"KIDOXSDT");
    for (i, &addr) in entries.iter().enumerate() {
        let off = 36 + i * 8;
        buf[off..off + 8].copy_from_slice(&addr.to_le_bytes());
    }
    finalize_sdt(&mut buf);
    buf
}

pub fn build_fadt(dsdt_gpa: u64) -> Vec<u8> {
    let mut buf = vec![0u8; FADT_LEN];
    write_sdt_header(&mut buf, b"FACP", 6, b"KIDOFADT");
    buf[40..44].copy_from_slice(&(dsdt_gpa as u32).to_le_bytes());
    buf[46..48].copy_from_slice(&9u16.to_le_bytes()); // SCI_INT
    let flags = FADT_PWR_BTN | FADT_SLP_BTN | FADT_RESET_SUP | FADT_HW_REDUCED;
    buf[112..116].copy_from_slice(&flags.to_le_bytes());
    write_gas_io(&mut buf[116..128], X86_ACPI_RESET_PORT);
    buf[128] = ACPI_RESET_VALUE;
    buf[131] = 2; // Minor version 6.2
    buf[140..148].copy_from_slice(&dsdt_gpa.to_le_bytes());
    write_gas_io(&mut buf[244..256], X86_ACPI_SLEEP_PORT);
    write_gas_io(&mut buf[256..268], X86_ACPI_STAT_PORT);
    buf[268..276].copy_from_slice(b"KIDO    ");
    finalize_sdt(&mut buf);
    buf
}

pub fn build_madt(num_cpus: usize) -> Result<Vec<u8>, String> {
    if num_cpus == 0 || num_cpus > X86_MAX_VCPUS {
        return Err(format!(
            "invalid MADT CPU count {num_cpus} (xAPIC supports 1..={X86_MAX_VCPUS})"
        ));
    }
    let mut buf = vec![0u8; 44];
    buf[36..40].copy_from_slice(&(X86_LAPIC_BASE as u32).to_le_bytes());
    buf[40..44].copy_from_slice(&1u32.to_le_bytes()); // PCAT_COMPAT

    // Type 0: Processor Local APIC
    for cpu in 0..num_cpus {
        let id = cpu as u8;
        buf.extend_from_slice(&[0, 8, id, id, 1, 0, 0, 0]);
    }
    // Type 1: I/O APIC
    let mut ioapic = [0u8; 12];
    ioapic[0] = 1;
    ioapic[1] = 12;
    ioapic[2] = 0; // IOAPIC ID
    ioapic[4..8].copy_from_slice(&(X86_IOAPIC_BASE as u32).to_le_bytes());
    ioapic[8..12].copy_from_slice(&0u32.to_le_bytes()); // GSI base 0
    buf.extend_from_slice(&ioapic);

    // Type 2: Interrupt Source Override (ISA IRQ 0 PIT -> GSI 2)
    let mut iso0 = [0u8; 10];
    iso0[0] = 2;
    iso0[1] = 10;
    iso0[2] = 0; // ISA bus
    iso0[3] = 0; // IRQ 0
    iso0[4..8].copy_from_slice(&2u32.to_le_bytes());
    iso0[8..10].copy_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&iso0);

    write_sdt_header(&mut buf, b"APIC", 4, b"KIDOMADT");
    finalize_sdt(&mut buf);
    Ok(buf)
}

pub fn build_mcfg() -> Vec<u8> {
    let mut buf = vec![0u8; 60];
    write_sdt_header(&mut buf, b"MCFG", 1, b"KIDOMCFG");
    // Bytes 36..44 reserved (zero). Entry starts at 44.
    buf[44..52].copy_from_slice(&X86_ECAM_BASE.to_le_bytes());
    buf[52..54].copy_from_slice(&0u16.to_le_bytes()); // Segment 0
    buf[54] = 0; // Start bus
    buf[55] = X86_ECAM_END_BUS; // End bus
    finalize_sdt(&mut buf);
    buf
}

fn encode_pkg_len(payload_len: usize) -> Vec<u8> {
    if payload_len + 1 < 64 {
        vec![(payload_len + 1) as u8]
    } else if payload_len + 2 < 4096 {
        let total = payload_len + 2;
        vec![0x40 | ((total & 0x0f) as u8), ((total >> 4) & 0xff) as u8]
    } else {
        let total = payload_len + 3;
        vec![
            0x80 | ((total & 0x0f) as u8),
            ((total >> 4) & 0xff) as u8,
            ((total >> 12) & 0xff) as u8,
        ]
    }
}

fn aml_int(val: u32) -> Vec<u8> {
    match val {
        0 => vec![AML_ZERO],
        1 => vec![AML_ONE],
        2..=0xff => vec![AML_BYTE_PREFIX, val as u8],
        0x100..=0xffff => {
            let mut v = vec![AML_WORD_PREFIX];
            v.extend_from_slice(&(val as u16).to_le_bytes());
            v
        }
        _ => {
            let mut v = vec![AML_DWORD_PREFIX];
            v.extend_from_slice(&val.to_le_bytes());
            v
        }
    }
}

fn aml_dword(val: u32) -> Vec<u8> {
    let mut v = vec![AML_DWORD_PREFIX];
    v.extend_from_slice(&val.to_le_bytes());
    v
}

fn aml_name(name: &[u8; 4], obj: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + obj.len());
    out.push(AML_NAME_OP);
    out.extend_from_slice(name);
    out.extend_from_slice(obj);
    out
}

fn aml_package(elements: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(elements.len() as u8);
    for elem in elements {
        body.extend_from_slice(elem);
    }
    let pkg_len = encode_pkg_len(body.len());
    let mut out = Vec::with_capacity(1 + pkg_len.len() + body.len());
    out.push(AML_PACKAGE_OP);
    out.extend_from_slice(&pkg_len);
    out.extend_from_slice(&body);
    out
}

fn aml_buffer(bytes: &[u8]) -> Vec<u8> {
    let len_obj = aml_int(bytes.len() as u32);
    let mut body = Vec::with_capacity(len_obj.len() + bytes.len());
    body.extend_from_slice(&len_obj);
    body.extend_from_slice(bytes);
    let pkg_len = encode_pkg_len(body.len());
    let mut out = Vec::with_capacity(1 + pkg_len.len() + body.len());
    out.push(AML_BUFFER_OP);
    out.extend_from_slice(&pkg_len);
    out.extend_from_slice(&body);
    out
}

fn aml_device(name: &[u8; 4], items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(name);
    for item in items {
        body.extend_from_slice(item);
    }
    let pkg_len = encode_pkg_len(body.len());
    let mut out = Vec::with_capacity(2 + pkg_len.len() + body.len());
    out.push(AML_EXT_OP);
    out.push(AML_DEVICE_OP);
    out.extend_from_slice(&pkg_len);
    out.extend_from_slice(&body);
    out
}

fn aml_scope(name: &[u8; 4], items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(name);
    for item in items {
        body.extend_from_slice(item);
    }
    let pkg_len = encode_pkg_len(body.len());
    let mut out = Vec::with_capacity(1 + pkg_len.len() + body.len());
    out.push(AML_SCOPE_OP);
    out.extend_from_slice(&pkg_len);
    out.extend_from_slice(&body);
    out
}

pub fn encode_eisa_id(id: &str) -> u32 {
    let b = id.as_bytes();
    assert_eq!(b.len(), 7);
    let c0 = b[0] - 0x40;
    let c1 = b[1] - 0x40;
    let c2 = b[2] - 0x40;
    let hex = u16::from_str_radix(&id[3..7], 16).expect("valid EISA hex");
    let b0 = (c0 << 2) | (c1 >> 3);
    let b1 = ((c1 & 0x7) << 5) | c2;
    let b2 = (hex >> 8) as u8;
    let b3 = (hex & 0xff) as u8;
    u32::from_le_bytes([b0, b1, b2, b3])
}

fn crs_word_bus(min: u16, max: u16) -> Vec<u8> {
    let len = max - min + 1;
    let mut v = vec![0x88, 0x0d, 0x00, 0x02, 0x0c, 0x00];
    v.extend_from_slice(&0u16.to_le_bytes()); // granularity
    v.extend_from_slice(&min.to_le_bytes());
    v.extend_from_slice(&max.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes()); // translation
    v.extend_from_slice(&len.to_le_bytes());
    v
}

fn crs_dword_space(res_type: u8, type_flags: u8, min: u32, max: u32) -> Vec<u8> {
    let len = max - min + 1;
    let mut v = vec![0x87, 0x17, 0x00, res_type, 0x0c, type_flags];
    v.extend_from_slice(&0u32.to_le_bytes()); // granularity
    v.extend_from_slice(&min.to_le_bytes());
    v.extend_from_slice(&max.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes()); // translation
    v.extend_from_slice(&len.to_le_bytes());
    v
}

pub fn build_dsdt() -> Vec<u8> {
    // Name (_S5, Package (4) { 0x05, 0x05, 0, 0 }) for clean ACPI S5 poweroff.
    let s5 = aml_name(
        b"_S5_",
        &aml_package(&[aml_int(5), aml_int(5), aml_int(0), aml_int(0)]),
    );

    // Device (COM1) at 0x3F8..0x3FF, IRQ 4
    let mut com1_crs = Vec::new();
    com1_crs.extend_from_slice(&[0x47, 0x01, 0xf8, 0x03, 0xf8, 0x03, 0x01, 0x08]);
    com1_crs.extend_from_slice(&[0x22, 0x10, 0x00]); // IRQNoFlags { 4 }
    com1_crs.extend_from_slice(&[0x79, 0x00]); // EndTag
    let com1 = aml_device(
        b"COM1",
        &[
            aml_name(b"_HID", &aml_dword(encode_eisa_id("PNP0501"))),
            aml_name(b"_UID", &aml_int(0)),
            aml_name(b"_STA", &aml_int(0x0f)),
            aml_name(b"_CRS", &aml_buffer(&com1_crs)),
        ],
    );

    // Device (PCI0): PCIe Root Bridge with 512 MiB MMIO32 window and static _PRT (GSIs 16..19).
    let mut pci_crs = Vec::new();
    pci_crs.extend_from_slice(&crs_word_bus(0, X86_ECAM_END_BUS as u16));
    pci_crs.extend_from_slice(&crs_dword_space(1, 0x03, 0x0000, 0x0cf7));
    pci_crs.extend_from_slice(&crs_dword_space(1, 0x03, 0x0d00, 0xffff));
    let mmio_min = X86_MMIO32_BASE as u32;
    let mmio_max = (X86_MMIO32_BASE + X86_MMIO32_SIZE - 1) as u32;
    pci_crs.extend_from_slice(&crs_dword_space(0, 0x01, mmio_min, mmio_max));
    pci_crs.extend_from_slice(&[0x79, 0x00]); // EndTag

    let mut prt_entries = Vec::with_capacity(31);
    for dev in 1u8..=31u8 {
        let addr = ((dev as u32) << 16) | 0xffff;
        let gsi = pci_intx_gsi(dev, 1);
        prt_entries.push(aml_package(&[
            aml_int(addr),
            aml_int(0), // INTA#
            aml_int(0), // Direct GSI (no PCI Link Device)
            aml_int(gsi),
        ]));
    }
    let pci0 = aml_device(
        b"PCI0",
        &[
            aml_name(b"_HID", &aml_dword(encode_eisa_id("PNP0A08"))),
            aml_name(b"_CID", &aml_dword(encode_eisa_id("PNP0A03"))),
            aml_name(b"_SEG", &aml_int(0)),
            aml_name(b"_BBN", &aml_int(0)),
            aml_name(b"_UID", &aml_int(0)),
            aml_name(b"_ADR", &aml_int(0)),
            aml_name(b"_CRS", &aml_buffer(&pci_crs)),
            aml_name(b"_PRT", &aml_package(&prt_entries)),
        ],
    );

    let sb = aml_scope(b"_SB_", &[com1, pci0]);

    let mut buf = vec![0u8; 36];
    buf.extend_from_slice(&s5);
    buf.extend_from_slice(&sb);
    write_sdt_header(&mut buf, b"DSDT", 2, b"KIDODSDT");
    finalize_sdt(&mut buf);
    buf
}

pub fn write_acpi_tables(mem: &GuestMemory, num_cpus: usize) -> Result<(), String> {
    let rsdp = build_rsdp(ACPI_XSDT_GPA);
    let xsdt = build_xsdt(&[ACPI_FADT_GPA, ACPI_MADT_GPA, ACPI_MCFG_GPA]);
    let fadt = build_fadt(ACPI_DSDT_GPA);
    let madt = build_madt(num_cpus)?;
    let mcfg = build_mcfg();
    let dsdt = build_dsdt();

    let tables: &[(u64, &[u8], &str)] = &[
        (X86_RSDP_GPA, &rsdp, "RSDP"),
        (ACPI_XSDT_GPA, &xsdt, "XSDT"),
        (ACPI_FADT_GPA, &fadt, "FADT"),
        (ACPI_MADT_GPA, &madt, "MADT"),
        (ACPI_MCFG_GPA, &mcfg, "MCFG"),
        (ACPI_DSDT_GPA, &dsdt, "DSDT"),
    ];
    for i in 0..tables.len() {
        let (gpa, bytes, name) = tables[i];
        let end = gpa + bytes.len() as u64;
        if end > ACPI_TABLE_LIMIT {
            return Err(format!("ACPI {name} overflows reserved ROM region"));
        }
        if i + 1 < tables.len() && end > tables[i + 1].0 {
            return Err(format!(
                "ACPI {name} ({gpa:#x}..{end:#x}) overlaps {}",
                tables[i + 1].2
            ));
        }
        mem.write_slice(gpa, bytes)
            .map_err(|e| format!("write ACPI {name} at {gpa:#x}: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum8(data: &[u8]) -> u8 {
        data.iter().fold(0u8, |a, &b| a.wrapping_add(b))
    }

    #[test]
    fn acpi_tables_have_valid_checksums_and_layout() {
        assert_eq!(encode_eisa_id("PNP0A08"), 0x080a_d041);
        assert_eq!(encode_eisa_id("PNP0A03"), 0x030a_d041);
        assert_eq!(encode_eisa_id("PNP0501"), 0x0105_d041);

        let rsdp = build_rsdp(ACPI_XSDT_GPA);
        assert_eq!(&rsdp[0..8], b"RSD PTR ");
        assert_eq!(sum8(&rsdp[0..20]), 0);
        assert_eq!(sum8(&rsdp), 0);

        let xsdt = build_xsdt(&[ACPI_FADT_GPA, ACPI_MADT_GPA, ACPI_MCFG_GPA]);
        assert_eq!(sum8(&xsdt), 0);
        let fadt = build_fadt(ACPI_DSDT_GPA);
        assert_eq!(fadt.len(), FADT_LEN);
        assert_eq!(sum8(&fadt), 0);
        let madt = build_madt(4).unwrap();
        assert_eq!(sum8(&madt), 0);
        let mcfg = build_mcfg();
        assert_eq!(sum8(&mcfg), 0);
        let dsdt = build_dsdt();
        assert_eq!(sum8(&dsdt), 0);
        assert!(dsdt.len() < 4096);

        let mem = GuestMemory::from_vec(0, vec![0u8; 2 * 1024 * 1024]);
        write_acpi_tables(&mem, 4).unwrap();
        let mut sig = [0u8; 8];
        mem.read_slice(X86_RSDP_GPA, &mut sig).unwrap();
        assert_eq!(&sig, b"RSD PTR ");
    }

    #[test]
    fn pkg_length_boundaries_encode_accurately() {
        assert_eq!(encode_pkg_len(62), vec![63]);
        assert_eq!(encode_pkg_len(63), vec![0x40 | (65 & 0x0f), (65 >> 4) as u8]);
        assert_eq!(
            encode_pkg_len(4093),
            vec![0x40 | ((4095usize & 0x0f) as u8), (4095usize >> 4) as u8]
        );
        assert_eq!(
            encode_pkg_len(4094),
            vec![
                0x80 | (4097 & 0x0f) as u8,
                ((4097 >> 4) & 0xff) as u8,
                ((4097 >> 12) & 0xff) as u8
            ]
        );
    }

    #[test]
    fn acpi_madt_supports_up_to_254_vcpus_without_overlap() {
        assert!(build_madt(0).is_err());
        assert!(build_madt(X86_MAX_VCPUS + 1).is_err());

        let madt64 = build_madt(64).unwrap();
        assert_eq!(sum8(&madt64), 0);
        assert_eq!(madt64.len(), 44 + 64 * 8 + 12 + 10);

        let madt254 = build_madt(X86_MAX_VCPUS).unwrap();
        assert_eq!(sum8(&madt254), 0);
        assert_eq!(madt254.len(), 44 + 254 * 8 + 12 + 10);
        assert!(
            ACPI_MADT_GPA + madt254.len() as u64 <= ACPI_MCFG_GPA,
            "254-vCPU MADT must not overlap MCFG"
        );
        for cpu in 0..X86_MAX_VCPUS {
            let off = 44 + cpu * 8;
            assert_eq!(madt254[off], 0);
            assert_eq!(madt254[off + 1], 8);
            assert_eq!(madt254[off + 2], cpu as u8);
            assert_eq!(madt254[off + 3], cpu as u8);
            assert_eq!(
                u32::from_le_bytes(madt254[off + 4..off + 8].try_into().unwrap()),
                1
            );
        }

        let mem = GuestMemory::from_vec(0, vec![0u8; 2 * 1024 * 1024]);
        write_acpi_tables(&mem, X86_MAX_VCPUS).unwrap();
        let mut mcfg_sig = [0u8; 4];
        mem.read_slice(ACPI_MCFG_GPA, &mut mcfg_sig).unwrap();
        assert_eq!(&mcfg_sig, b"MCFG");
        let mut dsdt_sig = [0u8; 4];
        mem.read_slice(ACPI_DSDT_GPA, &mut dsdt_sig).unwrap();
        assert_eq!(&dsdt_sig, b"DSDT");
    }
}
