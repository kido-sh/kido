use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::memory::GuestMemory;
use crate::x86_64::acpi::write_acpi_tables;

pub const X86_RAM_BASE: u64 = 0;
pub const X86_HOLE_START: u64 = 0xc000_0000;
pub const X86_HOLE_SIZE: u64 = 0x4000_0000;
pub const X86_HIGH_RAM_BASE: u64 = X86_HOLE_START + X86_HOLE_SIZE;

pub const X86_MMIO32_BASE: u64 = 0xc000_0000;
pub const X86_MMIO32_SIZE: u64 = 0x2000_0000;
pub const X86_ECAM_BASE: u64 = 0xe000_0000;
pub const X86_ECAM_SIZE: u64 = 0x0100_0000;
pub const X86_ECAM_END_BUS: u8 = 15;

pub const X86_IOAPIC_BASE: u64 = 0xfec0_0000;
pub const X86_LAPIC_BASE: u64 = 0xfee0_0000;
pub const X86_IDMAP_ADDR: u64 = 0xfffb_c000;
pub const X86_TSS_ADDR: u64 = 0xfffb_d000;

pub const X86_GDT_GPA: u64 = 0x0500;
pub const X86_IDT_GPA: u64 = 0x0540;
pub const X86_BOOT_STACK: u64 = 0x6ff0;
pub const X86_ZERO_PAGE: u64 = 0x7000;
pub const X86_PML4_GPA: u64 = 0x9000;
pub const X86_PDPT_GPA: u64 = 0xa000;
pub const X86_PD0_GPA: u64 = 0xb000;
pub const X86_CMDLINE_GPA: u64 = 0x0002_0000;
pub const X86_EBDA_START: u64 = 0x0009_fc00;
pub const X86_RSDP_GPA: u64 = 0x000e_0000;
pub const X86_HIGH_MEM: u64 = 0x0010_0000;
pub const X86_DEFAULT_KERN: u64 = 0x0100_0000;

pub const X86_ACPI_SLEEP_PORT: u16 = 0x0600;
pub const X86_ACPI_RESET_PORT: u16 = 0x0601;
pub const X86_ACPI_STAT_PORT: u16 = 0x0602;
pub const X86_COM1_IRQ: u32 = 4;
pub const X86_PCI_GSI_BASE: u32 = 16;

pub const X86_CR0_LONG: u64 = 0x8005_0033;
pub const X86_CR4_PAE: u64 = 0x0000_0020;
pub const X86_EFER_LONG: u64 = 0x0000_0500;

const BZ_BOOT_FLAG: u16 = 0xaa55;
const BZ_HDR_MAGIC: [u8; 4] = *b"HdrS";
const BZ_MIN_PROTO: u16 = 0x0206;
const BZ_XLF_KERNEL_64: u16 = 0x0001;
const BZ_LOAD_HIGH: u8 = 0x01;
const BZ_LOADER_CUSTOM: u8 = 0xff;
const BZ_STARTUP64_OFF: u64 = 0x200;
const BZ_MAX_CMDLINE: usize = 2047;

const E820_RAM: u32 = 1;
const E820_RESERVED: u32 = 2;

const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITE: u64 = 1 << 1;
const PTE_PS_2M: u64 = 1 << 7;

pub fn pci_intx_gsi(dev: u8, pin: u8) -> u32 {
    X86_PCI_GSI_BASE + (((dev as u32) + (pin as u32).saturating_sub(1)) % 4)
}

pub fn pci_cf8_ecam_offset(cfg_addr: u32, port: u16, len: usize) -> Option<u64> {
    if (cfg_addr & 0x8000_0000) == 0 || !(0x0cfc..=0x0cff).contains(&port) {
        return None;
    }
    let sub = (port - 0x0cfc) as usize;
    if !matches!(len, 1 | 2 | 4) || sub + len > 4 {
        return None;
    }
    let bus = ((cfg_addr >> 16) & 0xff) as u64;
    let dev = ((cfg_addr >> 11) & 0x1f) as u64;
    let func = ((cfg_addr >> 8) & 0x07) as u64;
    let reg = ((cfg_addr & 0xfc) | (sub as u32)) as u64;
    Some((bus << 20) | (dev << 15) | (func << 12) | reg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BzImageHeader {
    pub setup_bytes: usize,
    pub protocol: u16,
    pub loadflags: u8,
    pub code32_start: u32,
    pub kernel_alignment: u32,
    pub relocatable: bool,
    pub min_alignment: u8,
    pub xloadflags: u16,
    pub cmdline_size: u32,
    pub pref_address: u64,
    pub init_size: u32,
    pub setup_hdr_end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X86LoadedKernel {
    pub load_gpa: u64,
    pub entry_rip: u64,
    pub initrd_gpa: u64,
    pub initrd_size: u32,
}

fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap())
}

fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

pub fn parse_bzimage_header(bytes: &[u8]) -> Result<BzImageHeader, String> {
    if bytes.len() < 0x268 {
        return Err(format!(
            "x86_64 bzImage too small: {} bytes (need >= 616)",
            bytes.len()
        ));
    }
    let boot_flag = read_u16_le(bytes, 0x1fe);
    if boot_flag != BZ_BOOT_FLAG {
        return Err(format!(
            "invalid x86_64 bzImage boot_flag {boot_flag:#06x} (expected {BZ_BOOT_FLAG:#06x})"
        ));
    }
    if bytes[0x202..0x206] != BZ_HDR_MAGIC {
        return Err("invalid x86_64 bzImage magic (expected 'HdrS' at 0x202)".to_string());
    }
    let protocol = read_u16_le(bytes, 0x206);
    if protocol < BZ_MIN_PROTO {
        return Err(format!(
            "x86_64 bzImage boot protocol {protocol:#06x} too old (need >= {BZ_MIN_PROTO:#06x})"
        ));
    }
    let raw_sects = bytes[0x1f1];
    let setup_sects = if raw_sects == 0 {
        4usize
    } else {
        raw_sects as usize
    };
    let setup_bytes = (setup_sects + 1) * 512;
    if setup_bytes >= bytes.len() || bytes.len() - setup_bytes <= BZ_STARTUP64_OFF as usize {
        return Err(format!(
            "x86_64 bzImage payload too small for startup_64 (setup={setup_bytes:#x}, len={:#x})",
            bytes.len()
        ));
    }
    let jump_byte = bytes[0x201] as usize;
    let setup_hdr_end = (0x202 + jump_byte).min(0x290).min(bytes.len());
    let loadflags = bytes[0x211];
    let code32_start = read_u32_le(bytes, 0x214);
    let kernel_alignment = if protocol >= 0x0205 {
        read_u32_le(bytes, 0x230)
    } else {
        0x0020_0000
    };
    let relocatable = protocol >= 0x0205 && bytes[0x234] != 0;
    let min_alignment = if protocol >= 0x020a { bytes[0x235] } else { 21 };
    let xloadflags = if protocol >= 0x020c {
        let flags = read_u16_le(bytes, 0x236);
        if (flags & BZ_XLF_KERNEL_64) == 0 {
            return Err("bzImage does not advertise XLF_KERNEL_64 (64-bit entry)".to_string());
        }
        flags
    } else {
        0
    };
    let cmdline_size = if protocol >= 0x0206 {
        read_u32_le(bytes, 0x238)
    } else {
        255
    };
    let pref_address = if protocol >= 0x020a {
        read_u64_le(bytes, 0x258)
    } else {
        X86_DEFAULT_KERN
    };
    let init_size = if protocol >= 0x020a {
        read_u32_le(bytes, 0x260)
    } else {
        0
    };
    Ok(BzImageHeader {
        setup_bytes,
        protocol,
        loadflags,
        code32_start,
        kernel_alignment,
        relocatable,
        min_alignment,
        xloadflags,
        cmdline_size,
        pref_address,
        init_size,
        setup_hdr_end,
    })
}

#[inline]
fn align_up(val: u64, align: u64) -> Result<u64, String> {
    let a = align.max(1);
    val.checked_add(a - 1)
        .map(|v| v & !(a - 1))
        .ok_or_else(|| format!("alignment overflow for {val:#x}"))
}

pub fn write_gdt_and_page_tables(mem: &GuestMemory) -> Result<(), String> {
    // 64-bit GDT at X86_GDT_GPA:
    //   0x00: null
    //   0x08: 64-bit code (L=1, P=1, S=1, Type=0xB)
    //   0x10: 64-bit data (D/B=1, P=1, S=1, Type=0x3)
    //   0x18: 64-bit TSS (low + high 8B, Type=0xB busy)
    let gdt: [u64; 5] = [
        0x0000_0000_0000_0000,
        0x00af_9b00_0000_ffff,
        0x00cf_9300_0000_ffff,
        0x0000_8b00_0000_0067,
        0x0000_0000_0000_0000,
    ];
    let mut gdt_bytes = [0u8; 40];
    for (i, entry) in gdt.iter().enumerate() {
        gdt_bytes[i * 8..i * 8 + 8].copy_from_slice(&entry.to_le_bytes());
    }
    mem.write_slice(X86_GDT_GPA, &gdt_bytes)
        .map_err(|e| format!("write GDT: {e}"))?;

    // Identity-map 0..4 GiB using 2 MiB PSE pages (PML4 -> PDPT -> 4 PDs).
    let mut pml4 = [0u8; 4096];
    let pml4e0 = X86_PDPT_GPA | PTE_PRESENT | PTE_WRITE;
    pml4[0..8].copy_from_slice(&pml4e0.to_le_bytes());
    mem.write_slice(X86_PML4_GPA, &pml4)
        .map_err(|e| format!("write PML4: {e}"))?;

    let mut pdpt = [0u8; 4096];
    for i in 0..4u64 {
        let pd_gpa = X86_PD0_GPA + i * 4096;
        let pdpte = pd_gpa | PTE_PRESENT | PTE_WRITE;
        let off = (i as usize) * 8;
        pdpt[off..off + 8].copy_from_slice(&pdpte.to_le_bytes());

        let mut pd = [0u8; 4096];
        for j in 0..512u64 {
            let phys = (i << 30) + (j << 21);
            let pde = phys | PTE_PRESENT | PTE_WRITE | PTE_PS_2M;
            let poff = (j as usize) * 8;
            pd[poff..poff + 8].copy_from_slice(&pde.to_le_bytes());
        }
        mem.write_slice(pd_gpa, &pd)
            .map_err(|e| format!("write PD{i}: {e}"))?;
    }
    mem.write_slice(X86_PDPT_GPA, &pdpt)
        .map_err(|e| format!("write PDPT: {e}"))?;
    Ok(())
}

fn push_e820(zero_page: &mut [u8; 4096], count: &mut usize, addr: u64, size: u64, typ: u32) {
    let off = 0x2d0 + (*count) * 20;
    zero_page[off..off + 8].copy_from_slice(&addr.to_le_bytes());
    zero_page[off + 8..off + 16].copy_from_slice(&size.to_le_bytes());
    zero_page[off + 16..off + 20].copy_from_slice(&typ.to_le_bytes());
    *count += 1;
}

pub fn load_x86_boot_state_bytes(
    mem: &GuestMemory,
    kernel_bytes: &[u8],
    initrd_bytes: &[u8],
    boot_args: &str,
    num_cpus: usize,
) -> Result<X86LoadedKernel, String> {
    let hdr = parse_bzimage_header(kernel_bytes)?;
    let max_cmd = (hdr.cmdline_size as usize).min(BZ_MAX_CMDLINE);
    if boot_args.len() > max_cmd {
        return Err(format!(
            "bootargs too long: {} bytes (max {max_cmd})",
            boot_args.len()
        ));
    }
    if boot_args.contains('\0') {
        return Err("bootargs must not contain NUL bytes".to_string());
    }

    let ram_len = mem.len() as u64;
    let low_ram_end = ram_len.min(X86_HOLE_START);
    if low_ram_end <= X86_HIGH_MEM {
        return Err(format!(
            "x86_64 guest low RAM {low_ram_end:#x} must exceed {X86_HIGH_MEM:#x}"
        ));
    }
    let payload = &kernel_bytes[hdr.setup_bytes..];
    let payload_len = payload.len() as u64;
    let span = payload_len.max(hdr.init_size as u64);

    let load_gpa = if hdr.relocatable {
        let pref = hdr.pref_address;
        let align = if hdr.kernel_alignment.is_power_of_two() && hdr.kernel_alignment >= 0x20_0000 {
            hdr.kernel_alignment as u64
        } else {
            1u64 << hdr.min_alignment.clamp(12, 24)
        };
        if pref >= X86_HIGH_MEM
            && (pref & (align - 1)) == 0
            && pref.checked_add(span).is_some_and(|end| end <= low_ram_end)
        {
            pref
        } else {
            align_up(X86_HIGH_MEM, align)?
        }
    } else {
        let fixed = hdr.code32_start as u64;
        if fixed >= X86_HIGH_MEM {
            fixed
        } else {
            X86_HIGH_MEM
        }
    };

    let kern_end = load_gpa
        .checked_add(span)
        .ok_or_else(|| "x86_64 kernel address overflow".to_string())?;
    if kern_end > low_ram_end {
        return Err(format!(
            "x86_64 kernel ({span:#x} bytes at {load_gpa:#x}) exceeds low RAM {low_ram_end:#x}"
        ));
    }

    mem.write_slice(load_gpa, payload)
        .map_err(|e| format!("write x86_64 kernel payload: {e}"))?;

    let (initrd_gpa, initrd_size) = if initrd_bytes.is_empty() {
        (0u64, 0u32)
    } else {
        let gpa = align_up(kern_end, 4096)?;
        let end = gpa
            .checked_add(initrd_bytes.len() as u64)
            .ok_or_else(|| "initrd GPA overflow".to_string())?;
        if end > low_ram_end {
            return Err(format!(
                "initrd ({} bytes at {gpa:#x}) exceeds low RAM {low_ram_end:#x}",
                initrd_bytes.len()
            ));
        }
        mem.write_slice(gpa, initrd_bytes)
            .map_err(|e| format!("write initrd: {e}"))?;
        let sz = u32::try_from(initrd_bytes.len())
            .map_err(|_| "initrd exceeds 4 GiB".to_string())?;
        (gpa, sz)
    };

    // Write NUL-terminated command line at X86_CMDLINE_GPA.
    let mut cmd_buf = Vec::with_capacity(boot_args.len() + 1);
    cmd_buf.extend_from_slice(boot_args.as_bytes());
    cmd_buf.push(0);
    mem.write_slice(X86_CMDLINE_GPA, &cmd_buf)
        .map_err(|e| format!("write cmdline: {e}"))?;

    write_gdt_and_page_tables(mem)?;
    write_acpi_tables(mem, num_cpus)?;

    // Construct Linux boot_params ("zero page") at X86_ZERO_PAGE.
    let mut zp = [0u8; 4096];
    // Copy setup header from bzImage [0x1f1 .. setup_hdr_end].
    zp[0x1f1..hdr.setup_hdr_end].copy_from_slice(&kernel_bytes[0x1f1..hdr.setup_hdr_end]);
    // boot_params.acpi_rsdp_addr (offset 0x070, protocol >= 2.14).
    zp[0x070..0x078].copy_from_slice(&X86_RSDP_GPA.to_le_bytes());
    // hdr.type_of_loader = 0xFF (custom).
    zp[0x210] = BZ_LOADER_CUSTOM;
    // hdr.loadflags |= LOADED_HIGH.
    zp[0x211] = hdr.loadflags | BZ_LOAD_HIGH;
    // hdr.code32_start = load_gpa.
    zp[0x214..0x218].copy_from_slice(&(load_gpa as u32).to_le_bytes());
    // hdr.ramdisk_image & hdr.ramdisk_size.
    zp[0x218..0x21c].copy_from_slice(&(initrd_gpa as u32).to_le_bytes());
    zp[0x21c..0x220].copy_from_slice(&initrd_size.to_le_bytes());
    // hdr.cmd_line_ptr.
    zp[0x228..0x22c].copy_from_slice(&(X86_CMDLINE_GPA as u32).to_le_bytes());

    let mut e820_count = 0usize;
    push_e820(&mut zp, &mut e820_count, 0, X86_EBDA_START, E820_RAM);
    push_e820(
        &mut zp,
        &mut e820_count,
        X86_EBDA_START,
        X86_HIGH_MEM - X86_EBDA_START,
        E820_RESERVED,
    );
    push_e820(
        &mut zp,
        &mut e820_count,
        X86_HIGH_MEM,
        low_ram_end - X86_HIGH_MEM,
        E820_RAM,
    );
    if ram_len > X86_HOLE_START {
        push_e820(
            &mut zp,
            &mut e820_count,
            X86_HIGH_RAM_BASE,
            ram_len - X86_HOLE_START,
            E820_RAM,
        );
    }
    zp[0x1e8] = e820_count as u8;

    mem.write_slice(X86_ZERO_PAGE, &zp)
        .map_err(|e| format!("write boot_params zero page: {e}"))?;

    Ok(X86LoadedKernel {
        load_gpa,
        entry_rip: load_gpa + BZ_STARTUP64_OFF,
        initrd_gpa,
        initrd_size,
    })
}

fn read_regular_bounded(path: &Path, label: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open {label} '{}': {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("stat {label} '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{label} '{}' is not a regular file", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{label} '{}' size {} exceeds limit {max_bytes}",
            path.display(),
            meta.len()
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    let mut limited = f.take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {label} '{}': {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "{label} '{}' grew past limit {max_bytes}",
            path.display()
        ));
    }
    Ok(buf)
}

pub fn load_x86_boot_state(
    mem: &GuestMemory,
    kernel_path: &Path,
    initrd_path: Option<&Path>,
    boot_args: &str,
    num_cpus: usize,
) -> Result<X86LoadedKernel, String> {
    let kernel_bytes = read_regular_bounded(kernel_path, "kernel", X86_HOLE_START)?;
    let initrd_bytes = match initrd_path {
        Some(p) => read_regular_bounded(p, "initrd", X86_HOLE_START)?,
        None => Vec::new(),
    };
    load_x86_boot_state_bytes(mem, &kernel_bytes, &initrd_bytes, boot_args, num_cpus)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fake_bzimage(setup_sects: u8, payload_len: usize, pref_addr: u64, init_size: u32) -> Vec<u8> {
        let setup_bytes = ((setup_sects as usize) + 1) * 512;
        let mut buf = vec![0u8; setup_bytes + payload_len];
        buf[0x1f1] = setup_sects;
        buf[0x1fe..0x200].copy_from_slice(&BZ_BOOT_FLAG.to_le_bytes());
        buf[0x201] = 0x6a;
        buf[0x202..0x206].copy_from_slice(&BZ_HDR_MAGIC);
        buf[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
        buf[0x211] = BZ_LOAD_HIGH;
        buf[0x214..0x218].copy_from_slice(&0x0010_0000u32.to_le_bytes());
        buf[0x230..0x234].copy_from_slice(&0x0100_0000u32.to_le_bytes());
        buf[0x234] = 1; // relocatable
        buf[0x235] = 21; // 2 MiB min align
        buf[0x236..0x238].copy_from_slice(&0x003bu16.to_le_bytes());
        buf[0x238..0x23c].copy_from_slice(&0x07ffu32.to_le_bytes());
        buf[0x258..0x260].copy_from_slice(&pref_addr.to_le_bytes());
        buf[0x260..0x264].copy_from_slice(&init_size.to_le_bytes());
        for (i, b) in buf[setup_bytes..].iter_mut().enumerate() {
            *b = (i & 0xff) as u8;
        }
        buf
    }

    #[test]
    fn loads_bzimage_initrd_page_tables_and_boot_params() {
        let mem = GuestMemory::allocate(0, 64 * 1024 * 1024)
            .unwrap()
            .with_hole(X86_HOLE_START, X86_HOLE_SIZE);
        let bz = make_fake_bzimage(31, 8192, X86_DEFAULT_KERN, 0x0020_0000);
        let initrd = b"FAKEINITRD";

        let loaded = load_x86_boot_state_bytes(&mem, &bz, initrd, "console=ttyS0,115200", 2).unwrap();
        assert_eq!(loaded.load_gpa, X86_DEFAULT_KERN);
        assert_eq!(loaded.entry_rip, X86_DEFAULT_KERN + 0x200);
        assert_eq!(loaded.initrd_gpa, X86_DEFAULT_KERN + 0x0020_0000);
        assert_eq!(loaded.initrd_size, initrd.len() as u32);

        let mut got_initrd = [0u8; 10];
        mem.read_slice(loaded.initrd_gpa, &mut got_initrd).unwrap();
        assert_eq!(&got_initrd, initrd);

        let mut zp = [0u8; 4096];
        mem.read_slice(X86_ZERO_PAGE, &mut zp).unwrap();
        assert_eq!(zp[0x1e8], 3); // 3 e820 entries (< 3 GiB)
        assert_eq!(read_u64_le(&zp, 0x070), X86_RSDP_GPA);
        assert_eq!(read_u32_le(&zp, 0x228), X86_CMDLINE_GPA as u32);
        assert_eq!(read_u32_le(&zp, 0x218), loaded.initrd_gpa as u32);
        assert_eq!(read_u32_le(&zp, 0x21c), initrd.len() as u32);

        // Verify PML4[0] -> PDPT and PD0[0] = 0x0 | P | W | PS
        let mut pml4e0 = [0u8; 8];
        mem.read_slice(X86_PML4_GPA, &mut pml4e0).unwrap();
        assert_eq!(u64::from_le_bytes(pml4e0), X86_PDPT_GPA | PTE_PRESENT | PTE_WRITE);
        let mut pde1 = [0u8; 8];
        mem.read_slice(X86_PD0_GPA + 8, &mut pde1).unwrap();
        assert_eq!(u64::from_le_bytes(pde1), (1u64 << 21) | PTE_PRESENT | PTE_WRITE | PTE_PS_2M);
    }

    #[test]
    fn rejects_invalid_bzimage_magic() {
        let mut bad = vec![0u8; 2048];
        bad[0x1fe..0x200].copy_from_slice(&BZ_BOOT_FLAG.to_le_bytes());
        assert!(parse_bzimage_header(&bad).is_err());
    }

    #[test]
    fn pci_gsi_swizzle_maps_into_ioapic_pci_range() {
        assert_eq!(pci_intx_gsi(1, 1), 17);
        assert_eq!(pci_intx_gsi(2, 1), 18);
        assert_eq!(pci_intx_gsi(3, 1), 19);
        assert_eq!(pci_intx_gsi(4, 1), 16);
        assert_eq!(pci_intx_gsi(31, 1), 19);
    }

    #[test]
    fn rejects_overflow_pref_address_truncated_payload_and_32bit_xloadflags() {
        // 1. Truncated payload (< startup_64 +0x200) must fail.
        let trunc = make_fake_bzimage(31, 0x200, X86_DEFAULT_KERN, 0x0020_0000);
        assert!(parse_bzimage_header(&trunc)
            .unwrap_err()
            .contains("startup_64"));

        // 2. Protocol >= 0x020c with xloadflags == 0 (32-bit only) must fail.
        let mut x32 = make_fake_bzimage(31, 8192, X86_DEFAULT_KERN, 0x0020_0000);
        x32[0x236..0x238].copy_from_slice(&0u16.to_le_bytes());
        assert!(parse_bzimage_header(&x32)
            .unwrap_err()
            .contains("XLF_KERNEL_64"));

        // 3. Overflowing pref_address (u64::MAX - 0x100) and unaligned pref_address must safely
        //    fall back to aligned X86_HIGH_MEM without arithmetic overflow.
        let mem = GuestMemory::allocate(0, 64 * 1024 * 1024)
            .unwrap()
            .with_hole(X86_HOLE_START, X86_HOLE_SIZE);
        let ovf = make_fake_bzimage(31, 8192, u64::MAX - 0x100, 0x0020_0000);
        let loaded = load_x86_boot_state_bytes(&mem, &ovf, &[], "console=ttyS0,115200", 2).unwrap();
        assert_eq!(loaded.load_gpa, 0x0100_0000);
        assert_eq!(loaded.entry_rip, 0x0100_0200);

        let unaligned = make_fake_bzimage(31, 8192, 0x0100_1000, 0x0020_0000);
        let loaded2 =
            load_x86_boot_state_bytes(&mem, &unaligned, &[], "console=ttyS0,115200", 2).unwrap();
        assert_eq!(loaded2.load_gpa, 0x0100_0000);

        // 4. PCI Config Mechanism #1 bounds (0x0cfc..=0x0cff).
        assert_eq!(pci_cf8_ecam_offset(0x8000_0800, 0x0cfc, 4), Some(0x0000_8000));
        assert_eq!(pci_cf8_ecam_offset(0x8000_0800, 0x0cfe, 2), Some(0x0000_8002));
        assert_eq!(pci_cf8_ecam_offset(0x8000_0800, 0x0cff, 1), Some(0x0000_8003));
        assert_eq!(pci_cf8_ecam_offset(0x8000_0800, 0x0cfe, 4), None);
        assert_eq!(pci_cf8_ecam_offset(0x8000_0800, 0x0cfd, 4), None);
        assert_eq!(pci_cf8_ecam_offset(0x8000_0800, 0x0cfc, 3), None);
        assert_eq!(pci_cf8_ecam_offset(0x0000_0800, 0x0cfc, 4), None);

        // 5. Bounded regular-file loader rejects non-regular files (directories).
        assert!(read_regular_bounded(Path::new("/"), "kernel", 1024).is_err());
    }
}
