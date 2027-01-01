//! 64-bit Mach-O kernelcache parser, fileset/symbol resolver, External
//! TrustCache v1/v2 merger, and minimal ARMv9.2-A KVM compatibility patches.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use crate::vma2::im4p::unwrap_im4p_or_raw;
use crate::vma2::profile::{VerifiedPatchSite, Vma2ResolvedProfile};

const MH_MAGIC_64: u32 = 0xfeed_facf;
const MACH_HEADER_64_SIZE: usize = 32;
const LC_SYMTAB: u32 = 0x2;
const LC_UNIXTHREAD: u32 = 0x5;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UUID: u32 = 0x1b;
const LC_FILESET_ENTRY: u32 = 0x8000_0035;
const LC_SEGMENT_64_MIN_SIZE: usize = 72;
const NLIST_64_SIZE: usize = 16;
const ARM_THREAD_STATE64: u32 = 6;
const ARM_THREAD_STATE64_PC_OFF: usize = 16 + 32 * 8;

const TRUSTCACHE_V1_ENTRY_SIZE: usize = 22;
const TRUSTCACHE_V2_ENTRY_SIZE: usize = 24;
const TRUSTCACHE_HDR_SIZE: usize = 24;
const TRUSTCACHE_CDHASH_LEN: usize = 20;

const INSN_HVC_0: u32 = 0xd400_0002;
const INSN_CBNZ_X0_SELF: u32 = 0xb500_0000;
const INSN_MOV_X0_0: u32 = 0xd280_0000;
#[cfg(test)]
const INSN_RET: u32 = 0xd65f_03c0;

/// Default SIP configuration (`CSR_DISABLE_FLAGS`, equivalent to `csrutil disable`)
/// written to `/chosen/asmb/lp-sip0` when `--vma2-full-os` is enabled without an
/// explicit `--vma2-sip` override.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub const VMA2_DEFAULT_FULL_OS_SIP: u64 = 0x6f;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachoKernelInfo {
    pub virt_base: u64,
    pub entry_va: u64,
    pub virt_span: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachoSegmentSpan {
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
}

pub fn parse_macho_kernelcache(raw: &[u8]) -> Result<MachoKernelInfo, String> {
    if raw.len() < MACH_HEADER_64_SIZE {
        return Err(format!(
            "Mach-O kernelcache too small ({} bytes)",
            raw.len()
        ));
    }
    let magic = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    if magic != MH_MAGIC_64 {
        return Err(format!(
            "invalid Mach-O 64-bit magic {magic:#010x} (expected {MH_MAGIC_64:#010x})"
        ));
    }
    let ncmds = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
    let mut off = MACH_HEADER_64_SIZE;
    let mut virt_base = 0u64;
    let mut virt_end = 0u64;
    let mut entry_va = 0u64;

    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|end| end > raw.len()) {
            return Err("truncated Mach-O load command".to_string());
        }
        let cmd = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(raw[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|end| end > raw.len()) {
            return Err(format!("invalid Mach-O load command size {cmdsize}"));
        }
        if cmd == LC_SEGMENT_64 && cmdsize >= LC_SEGMENT_64_MIN_SIZE {
            let segname_raw = &raw[off + 8..off + 24];
            let seg_end = segname_raw.iter().position(|&b| b == 0).unwrap_or(16);
            let segname = std::str::from_utf8(&segname_raw[..seg_end]).unwrap_or("");
            let vmaddr = u64::from_le_bytes(raw[off + 24..off + 32].try_into().unwrap());
            let vmsize = u64::from_le_bytes(raw[off + 32..off + 40].try_into().unwrap());
            let filesize = u64::from_le_bytes(raw[off + 48..off + 56].try_into().unwrap());
            if segname != "__PAGEZERO" && (vmsize > 0 || filesize > 0) {
                if segname == "__TEXT" && virt_base == 0 {
                    virt_base = vmaddr;
                }
                let seg_ve = vmaddr
                    .checked_add(vmsize.max(filesize))
                    .ok_or_else(|| format!("Mach-O segment '{segname}' vmaddr overflow"))?;
                if seg_ve > virt_end {
                    virt_end = seg_ve;
                }
            }
        } else if cmd == LC_UNIXTHREAD && cmdsize >= ARM_THREAD_STATE64_PC_OFF + 8 {
            let flavor = u32::from_le_bytes(raw[off + 8..off + 12].try_into().unwrap());
            if flavor == ARM_THREAD_STATE64 {
                entry_va = u64::from_le_bytes(
                    raw[off + ARM_THREAD_STATE64_PC_OFF..off + ARM_THREAD_STATE64_PC_OFF + 8]
                        .try_into()
                        .unwrap(),
                );
            }
        }
        off += cmdsize;
    }

    if virt_base == 0 {
        return Err("Mach-O kernelcache missing __TEXT segment".to_string());
    }
    if entry_va < virt_base || entry_va >= virt_end {
        return Err(format!(
            "Mach-O kernelcache invalid entry VA {entry_va:#x} (outside {virt_base:#x}..{virt_end:#x})"
        ));
    }
    Ok(MachoKernelInfo {
        virt_base,
        entry_va,
        virt_span: virt_end - virt_base,
    })
}

/// Extracts the 16-byte `LC_UUID` from a 64-bit Mach-O header, if present.
pub(crate) fn parse_macho_uuid(kc: &[u8]) -> Option<[u8; 16]> {
    if kc.len() < MACH_HEADER_64_SIZE {
        return None;
    }
    if u32::from_le_bytes(kc[0..4].try_into().ok()?) != MH_MAGIC_64 {
        return None;
    }
    let ncmds = u32::from_le_bytes(kc[16..20].try_into().ok()?) as usize;
    let mut off = MACH_HEADER_64_SIZE;
    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|end| end > kc.len()) {
            return None;
        }
        let cmd = u32::from_le_bytes(kc[off..off + 4].try_into().ok()?);
        let cmdsize = u32::from_le_bytes(kc[off + 4..off + 8].try_into().ok()?) as usize;
        if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|end| end > kc.len()) {
            return None;
        }
        if cmd == LC_UUID && cmdsize >= 24 {
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(&kc[off + 8..off + 24]);
            return Some(uuid);
        }
        off += cmdsize;
    }
    None
}

/// Finds a named `LC_SEGMENT_64` in a 64-bit Mach-O header starting at `header_off`.
pub(crate) fn find_segment_at(
    kc: &[u8],
    header_off: usize,
    seg_name: &str,
) -> Option<MachoSegmentSpan> {
    if header_off
        .checked_add(MACH_HEADER_64_SIZE)
        .is_none_or(|end| end > kc.len())
    {
        return None;
    }
    if u32::from_le_bytes(kc[header_off..header_off + 4].try_into().ok()?) != MH_MAGIC_64 {
        return None;
    }
    let ncmds = u32::from_le_bytes(kc[header_off + 16..header_off + 20].try_into().ok()?) as usize;
    let mut off = header_off + MACH_HEADER_64_SIZE;
    let needle = seg_name.as_bytes();
    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|end| end > kc.len()) {
            return None;
        }
        let cmd = u32::from_le_bytes(kc[off..off + 4].try_into().ok()?);
        let cmdsize = u32::from_le_bytes(kc[off + 4..off + 8].try_into().ok()?) as usize;
        if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|end| end > kc.len()) {
            return None;
        }
        if cmd == LC_SEGMENT_64 && cmdsize >= LC_SEGMENT_64_MIN_SIZE {
            let segname_raw = &kc[off + 8..off + 24];
            let seg_end = segname_raw.iter().position(|&b| b == 0).unwrap_or(16);
            if &segname_raw[..seg_end] == needle {
                return Some(MachoSegmentSpan {
                    vmaddr: u64::from_le_bytes(kc[off + 24..off + 32].try_into().ok()?),
                    vmsize: u64::from_le_bytes(kc[off + 32..off + 40].try_into().ok()?),
                    fileoff: u64::from_le_bytes(kc[off + 40..off + 48].try_into().ok()?),
                    filesize: u64::from_le_bytes(kc[off + 48..off + 56].try_into().ok()?),
                });
            }
        }
        off += cmdsize;
    }
    None
}

/// Finds a named `LC_SEGMENT_64` in the outer kernelcache Mach-O header.
pub(crate) fn find_segment(kc: &[u8], seg_name: &str) -> Option<MachoSegmentSpan> {
    find_segment_at(kc, 0, seg_name)
}

/// Locates the Mach-O header file offset of a named `LC_FILESET_ENTRY` bundle.
pub(crate) fn find_fileset_header_offset(kc: &[u8], bundle_id: &str) -> Option<usize> {
    if kc.len() < MACH_HEADER_64_SIZE {
        return None;
    }
    if u32::from_le_bytes(kc[0..4].try_into().ok()?) != MH_MAGIC_64 {
        return None;
    }
    let ncmds = u32::from_le_bytes(kc[16..20].try_into().ok()?) as usize;
    let mut off = MACH_HEADER_64_SIZE;
    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|end| end > kc.len()) {
            return None;
        }
        let cmd = u32::from_le_bytes(kc[off..off + 4].try_into().ok()?);
        let cmdsize = u32::from_le_bytes(kc[off + 4..off + 8].try_into().ok()?) as usize;
        if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|end| end > kc.len()) {
            return None;
        }
        if cmd == LC_FILESET_ENTRY && cmdsize >= 32 {
            let fileoff = u64::from_le_bytes(kc[off + 16..off + 24].try_into().ok()?) as usize;
            let str_off = u32::from_le_bytes(kc[off + 24..off + 28].try_into().ok()?) as usize;
            if str_off >= 32 && str_off < cmdsize {
                let name_slice = &kc[off + str_off..off + cmdsize];
                let name_end = name_slice
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_slice.len());
                if std::str::from_utf8(&name_slice[..name_end]).ok() == Some(bundle_id) {
                    return Some(fileoff);
                }
            }
        }
        off += cmdsize;
    }
    None
}

/// Finds a named `LC_SEGMENT_64` inside a fileset entry bundle.
pub(crate) fn find_fileset_segment(
    kc: &[u8],
    bundle_id: &str,
    seg_name: &str,
) -> Option<MachoSegmentSpan> {
    let hdr_off = find_fileset_header_offset(kc, bundle_id)?;
    find_segment_at(kc, hdr_off, seg_name)
}

fn scan_macho_symtab_for_queries(
    kc: &[u8],
    header_off: usize,
    entry_id: &str,
    queries: &[(Option<&str>, &str)],
    by_name: &HashMap<&[u8], Vec<usize>>,
    resolved: &mut [Option<u64>],
    remaining: &mut usize,
) {
    if *remaining == 0 {
        return;
    }
    if header_off
        .checked_add(MACH_HEADER_64_SIZE)
        .is_none_or(|end| end > kc.len())
    {
        return;
    }
    if u32::from_le_bytes(kc[header_off..header_off + 4].try_into().unwrap()) != MH_MAGIC_64 {
        return;
    }
    let ncmds = u32::from_le_bytes(kc[header_off + 16..header_off + 20].try_into().unwrap()) as usize;
    let mut off = header_off + MACH_HEADER_64_SIZE;
    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|end| end > kc.len()) {
            return;
        }
        let cmd = u32::from_le_bytes(kc[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(kc[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|end| end > kc.len()) {
            return;
        }
        if cmd == LC_SYMTAB && cmdsize >= 24 {
            let symoff = u32::from_le_bytes(kc[off + 8..off + 12].try_into().unwrap()) as usize;
            let nsyms = u32::from_le_bytes(kc[off + 12..off + 16].try_into().unwrap()) as usize;
            let stroff = u32::from_le_bytes(kc[off + 16..off + 20].try_into().unwrap()) as usize;
            let strsize = u32::from_le_bytes(kc[off + 20..off + 24].try_into().unwrap()) as usize;
            let sym_end = symoff.saturating_add(nsyms.saturating_mul(NLIST_64_SIZE));
            let str_end = stroff.saturating_add(strsize);
            if sym_end <= kc.len() && str_end <= kc.len() {
                let strtab = &kc[stroff..str_end];
                for i in 0..nsyms {
                    let ent = symoff + i * NLIST_64_SIZE;
                    let n_value =
                        u64::from_le_bytes(kc[ent + 8..ent + 16].try_into().unwrap());
                    if n_value == 0 {
                        continue;
                    }
                    let strx = u32::from_le_bytes(kc[ent..ent + 4].try_into().unwrap()) as usize;
                    if strx >= strtab.len() {
                        continue;
                    }
                    let rest = &strtab[strx..];
                    let Some(nul) = rest.iter().position(|&b| b == 0) else {
                        continue;
                    };
                    let sym_bytes = &rest[..nul];
                    if let Some(indices) = by_name.get(sym_bytes) {
                        for &qi in indices {
                            if resolved[qi].is_some() {
                                continue;
                            }
                            let bundle_ok =
                                queries[qi].0.is_none_or(|want| want == entry_id);
                            if bundle_ok {
                                resolved[qi] = Some(n_value);
                                *remaining -= 1;
                                if *remaining == 0 {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
        off += cmdsize;
    }
}

/// Resolves a batch of `(Option<bundle_id>, symbol_name)` queries in a single pass
/// over `LC_FILESET_ENTRY` members and their `LC_SYMTAB` tables.
pub(crate) fn resolve_fileset_symbols(
    kc: &[u8],
    queries: &[(Option<&str>, &str)],
) -> Result<Vec<u64>, String> {
    if queries.is_empty() {
        return Ok(Vec::new());
    }
    if kc.len() < MACH_HEADER_64_SIZE {
        return Err("kernelcache truncated before Mach-O header".to_string());
    }
    if u32::from_le_bytes(kc[0..4].try_into().unwrap()) != MH_MAGIC_64 {
        return Err("invalid Mach-O magic while searching fileset symbols".to_string());
    }

    let mut by_name: HashMap<&[u8], Vec<usize>> = HashMap::with_capacity(queries.len());
    for (idx, &(_, name)) in queries.iter().enumerate() {
        by_name.entry(name.as_bytes()).or_default().push(idx);
    }
    let mut resolved = vec![None; queries.len()];
    let mut remaining = queries.len();

    let ncmds = u32::from_le_bytes(kc[16..20].try_into().unwrap()) as usize;
    let mut off = MACH_HEADER_64_SIZE;
    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|end| end > kc.len()) {
            return Err("truncated fileset load command table".to_string());
        }
        let cmd = u32::from_le_bytes(kc[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(kc[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|end| end > kc.len()) {
            return Err(format!("invalid fileset load command size {cmdsize}"));
        }
        if cmd == LC_FILESET_ENTRY && cmdsize >= 32 {
            let fileoff = u64::from_le_bytes(kc[off + 16..off + 24].try_into().unwrap()) as usize;
            let str_off = u32::from_le_bytes(kc[off + 24..off + 28].try_into().unwrap()) as usize;
            if str_off >= 32 && str_off < cmdsize {
                let name_slice = &kc[off + str_off..off + cmdsize];
                let name_end = name_slice
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_slice.len());
                let entry_id = std::str::from_utf8(&name_slice[..name_end]).unwrap_or("");
                let any_for_entry = queries
                    .iter()
                    .enumerate()
                    .any(|(i, (bf, _))| resolved[i].is_none() && bf.is_none_or(|w| w == entry_id));
                if any_for_entry {
                    scan_macho_symtab_for_queries(
                        kc,
                        fileoff,
                        entry_id,
                        queries,
                        &by_name,
                        &mut resolved,
                        &mut remaining,
                    );
                    if remaining == 0 {
                        break;
                    }
                }
            }
        }
        off += cmdsize;
    }

    let mut out = Vec::with_capacity(queries.len());
    for (idx, val) in resolved.into_iter().enumerate() {
        match val {
            Some(va) => out.push(va),
            None => {
                let (bf, name) = queries[idx];
                return Err(format!(
                    "missing fileset symbol '{name}' (bundle={})",
                    bf.unwrap_or("*")
                ));
            }
        }
    }
    Ok(out)
}

/// Resolves a single symbol virtual address inside an `MH_FILESET` Mach-O kernelcache
/// by scanning `LC_FILESET_ENTRY` members and their `LC_SYMTAB` tables.
pub fn find_fileset_symbol(
    kc: &[u8],
    bundle_filter: Option<&str>,
    sym_name: &str,
) -> Result<u64, String> {
    let vals = resolve_fileset_symbols(kc, &[(bundle_filter, sym_name)])?;
    Ok(vals[0])
}

pub(crate) fn apply_verified_site(
    buf: &mut [u8],
    kc_virt_base: u64,
    site: &VerifiedPatchSite,
) -> Result<bool, String> {
    if site.expect.len() != site.replace.len() {
        return Err(format!(
            "patch site '{}' expect len {} != replace len {}",
            site.label,
            site.expect.len(),
            site.replace.len()
        ));
    }
    let rel = site.va.checked_sub(kc_virt_base).ok_or_else(|| {
        format!(
            "patch site '{}' VA {:#x} below kernelcache base {kc_virt_base:#x}",
            site.label, site.va
        )
    })?;
    let fo = usize::try_from(rel).map_err(|_| {
        format!("patch site '{}' offset {rel:#x} overflows usize", site.label)
    })?;
    let byte_len = site.expect.len() * 4;
    if fo.checked_add(byte_len).is_none_or(|end| end > buf.len()) {
        return Err(format!(
            "patch site '{}' ({:#x}+{byte_len:#x}) exceeds kernelcache ({:#x} bytes)",
            site.label,
            site.va,
            buf.len()
        ));
    }
    let mut matches_expect = true;
    let mut matches_replace = true;
    for i in 0..site.expect.len() {
        let off = fo + i * 4;
        let cur = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        if cur != site.expect[i] {
            matches_expect = false;
        }
        if cur != site.replace[i] {
            matches_replace = false;
        }
    }
    if matches_replace && !matches_expect {
        return Ok(false);
    }
    if !matches_expect {
        let got0 = if byte_len >= 4 {
            u32::from_le_bytes(buf[fo..fo + 4].try_into().unwrap())
        } else {
            0
        };
        return Err(format!(
            "patch site '{}' mismatch at {:#x}: expected {:#010x} or {:#010x}, found {got0:#010x}",
            site.label,
            site.va,
            site.expect.first().copied().unwrap_or(0),
            site.replace.first().copied().unwrap_or(0),
        ));
    }
    for (i, &rep) in site.replace.iter().enumerate() {
        let off = fo + i * 4;
        buf[off..off + 4].copy_from_slice(&rep.to_le_bytes());
    }
    Ok(true)
}

/// Applies ARMv9.2-A KVM compatibility patches and, when `full_os_services` is true,
/// the dynamically resolved full-OS APFS service sites (`AppleVPKeyStore`,
/// `AppleKeyStore::secureRoot`, `AppleFairplayTextCrypter`, `FairPlayIOKit`).
/// Every site fails closed if expected instruction words do not match either the
/// original pre-patch words or the canonical replacement words.
pub fn apply_kvm_compat_patches_ex(
    kc: &mut [u8],
    kc_virt_base: u64,
    profile: &Vma2ResolvedProfile,
    full_os_services: bool,
) -> Result<usize, String> {
    let mut patched = 0usize;

    // 1. Generic scan across the Mach-O image: rewrite Apple 0xC100xxxx PV hypercalls
    //    (`hvc #0; cbnz x0, #0`) to `mov x0, #0; cbnz x0, #0`. Linux KVM returns
    //    SMCCC_RET_NOT_SUPPORTED (-1) in-kernel for unknown vendor HVCs, whereas PSCI
    //    `hvc #0` sites are never followed by `cbnz x0, #0`.
    if kc.len() >= 8 {
        for fo in (0..kc.len() - 4).step_by(4) {
            let w0 = u32::from_le_bytes(kc[fo..fo + 4].try_into().unwrap());
            if w0 == INSN_HVC_0 {
                let w1 = u32::from_le_bytes(kc[fo + 4..fo + 8].try_into().unwrap());
                if w1 == INSN_CBNZ_X0_SELF {
                    kc[fo..fo + 4].copy_from_slice(&INSN_MOV_X0_0.to_le_bytes());
                    patched += 1;
                }
            }
        }
    }

    // 2. Apply dynamically resolved compatibility sites.
    for site in &profile.kvm_compat_sites {
        if apply_verified_site(kc, kc_virt_base, site)? {
            patched += 1;
        }
    }

    // 3. Apply dynamically resolved full-OS APFS service sites when opted in via --vma2-full-os.
    if full_os_services {
        for site in &profile.full_os_service_sites {
            if apply_verified_site(kc, kc_virt_base, site)? {
                patched += 1;
            }
        }
    }

    // 4. Skip corecrypto __TEXT_EXEC FIPS self-check panic only when __TEXT_EXEC was patched.
    if patched > 0 {
        patched += apply_fips_self_check_skip(kc, kc_virt_base, profile)?;
    }

    Ok(patched)
}

/// Skips corecrypto `__TEXT_EXEC` FIPS self-check traps at dynamically resolved sites
/// when KVM compatibility patches modified `__TEXT_EXEC`.
pub(crate) fn apply_fips_self_check_skip(
    kc: &mut [u8],
    kc_virt_base: u64,
    profile: &Vma2ResolvedProfile,
) -> Result<usize, String> {
    let mut patched = 0usize;
    for site in &profile.fips_hmac_sites {
        if apply_verified_site(kc, kc_virt_base, site)? {
            patched += 1;
        }
    }
    Ok(patched)
}

pub(crate) fn find_text_exec_file_range(kc: &[u8]) -> Option<(usize, usize)> {
    let seg = find_segment(kc, "__TEXT_EXEC")?;
    let fileoff = usize::try_from(seg.fileoff).ok()?;
    let filesz = usize::try_from(seg.filesize).ok()?;
    let end = fileoff.checked_add(filesz)?.min(kc.len());
    Some((fileoff, end))
}

/// Extracts one or more raw TrustCache v1/v2 modules from a raw module or an
/// External TrustCache container (`num_modules`, `offset[0..n]`, payloads).
fn extract_trustcache_modules(unwrapped: Vec<u8>) -> Result<Vec<Vec<u8>>, String> {
    let is_valid_raw = |buf: &[u8]| -> bool {
        if buf.len() < TRUSTCACHE_HDR_SIZE {
            return false;
        }
        let ver = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let ent_sz = match ver {
            1 => TRUSTCACHE_V1_ENTRY_SIZE,
            2 => TRUSTCACHE_V2_ENTRY_SIZE,
            _ => return false,
        };
        let cnt = u32::from_le_bytes(buf[20..24].try_into().unwrap()) as usize;
        cnt.checked_mul(ent_sz)
            .and_then(|b| b.checked_add(TRUSTCACHE_HDR_SIZE))
            .is_some_and(|exp| exp == buf.len())
    };

    if is_valid_raw(&unwrapped) {
        return Ok(vec![unwrapped]);
    }

    // Check External TrustCache (.ext) container header: u32 num_modules, u32 offsets[num_modules].
    if unwrapped.len() >= 8 + TRUSTCACHE_HDR_SIZE {
        let num_mods = u32::from_le_bytes(unwrapped[0..4].try_into().unwrap()) as usize;
        if (1..=64).contains(&num_mods) {
            let hdr_len = 4 + num_mods * 4;
            if unwrapped.len() >= hdr_len {
                let mut offsets = Vec::with_capacity(num_mods);
                for i in 0..num_mods {
                    let o = u32::from_le_bytes(
                        unwrapped[4 + i * 4..8 + i * 4].try_into().unwrap(),
                    ) as usize;
                    offsets.push(o);
                }
                let mut extracted = Vec::with_capacity(num_mods);
                let mut all_ok = true;
                for (i, &start) in offsets.iter().enumerate() {
                    if start < hdr_len || start + TRUSTCACHE_HDR_SIZE > unwrapped.len() {
                        all_ok = false;
                        break;
                    }
                    let ver = u32::from_le_bytes(unwrapped[start..start + 4].try_into().unwrap());
                    let ent_sz = match ver {
                        1 => TRUSTCACHE_V1_ENTRY_SIZE,
                        2 => TRUSTCACHE_V2_ENTRY_SIZE,
                        _ => {
                            all_ok = false;
                            break;
                        }
                    };
                    let cnt = u32::from_le_bytes(
                        unwrapped[start + 20..start + 24].try_into().unwrap(),
                    ) as usize;
                    let Some(mod_len) = cnt
                        .checked_mul(ent_sz)
                        .and_then(|b| b.checked_add(TRUSTCACHE_HDR_SIZE))
                    else {
                        all_ok = false;
                        break;
                    };
                    let next_bound = offsets.get(i + 1).copied().unwrap_or(unwrapped.len());
                    if start.checked_add(mod_len).is_none_or(|end| end > next_bound || end > unwrapped.len()) {
                        all_ok = false;
                        break;
                    }
                    extracted.push(unwrapped[start..start + mod_len].to_vec());
                }
                if all_ok && !extracted.is_empty() {
                    return Ok(extracted);
                }
            }
        }
    }

    Err("unsupported TrustCache format (expected raw v1/v2 or external .ext container)".to_string())
}

/// Unwraps and merges one or more Apple External TrustCache v1/v2 files (raw,
/// IM4P-wrapped, or pre-merged `.ext` containers) into a single sorted
/// TrustCache v2 Module 0 container so XNU loads 100% of entries.
pub fn merge_trustcaches(paths: &[PathBuf]) -> Result<Vec<u8>, String> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let mut modules = Vec::with_capacity(paths.len());
    for p in paths {
        let raw = std::fs::read(p)
            .map_err(|e| format!("read trustcache '{}': {e}", p.display()))?;
        let unwrapped = unwrap_im4p_or_raw(&raw)
            .map_err(|e| format!("unwrap trustcache '{}': {e}", p.display()))?;
        let mut extracted = extract_trustcache_modules(unwrapped)
            .map_err(|e| format!("parse trustcache '{}': {e}", p.display()))?;
        modules.append(&mut extracted);
    }

    let all_v1_or_v2 = modules.iter().all(|m| {
        m.len() >= TRUSTCACHE_HDR_SIZE
            && matches!(u32::from_le_bytes(m[0..4].try_into().unwrap()), 1 | 2)
    });
    if !all_v1_or_v2 {
        return Err("unsupported TrustCache version (expected v1 or v2)".to_string());
    }

    let base_uuid = &modules[0][4..20];
    let mut by_hash = BTreeMap::<[u8; TRUSTCACHE_CDHASH_LEN], [u8; TRUSTCACHE_V2_ENTRY_SIZE]>::new();

    for m in &modules {
        let ver = u32::from_le_bytes(m[0..4].try_into().unwrap());
        let cnt = u32::from_le_bytes(m[20..24].try_into().unwrap()) as usize;
        let ent_sz = if ver == 1 {
            TRUSTCACHE_V1_ENTRY_SIZE
        } else {
            TRUSTCACHE_V2_ENTRY_SIZE
        };
        let expected = cnt
            .checked_mul(ent_sz)
            .and_then(|bytes| bytes.checked_add(TRUSTCACHE_HDR_SIZE))
            .ok_or_else(|| format!("TrustCache v{ver} entry count {cnt} overflows"))?;
        if m.len() != expected {
            return Err(format!(
                "TrustCache v{ver} size mismatch: {} bytes for {cnt} entries (expected {expected})",
                m.len()
            ));
        }
        for i in 0..cnt {
            let start = TRUSTCACHE_HDR_SIZE + i * ent_sz;
            let mut ent = [0u8; TRUSTCACHE_V2_ENTRY_SIZE];
            ent[..TRUSTCACHE_CDHASH_LEN].copy_from_slice(&m[start..start + TRUSTCACHE_CDHASH_LEN]);
            ent[20] = m[start + 20]; // hash_type
            ent[21] = m[start + 21]; // flags
            // Clear constraint_category and padding for unsealed virtual boots.
            ent[22] = 0;
            ent[23] = 0;
            let mut key = [0u8; TRUSTCACHE_CDHASH_LEN];
            key.copy_from_slice(&ent[..TRUSTCACHE_CDHASH_LEN]);
            by_hash.entry(key).or_insert(ent);
        }
    }

    let merged_cnt = u32::try_from(by_hash.len())
        .map_err(|_| "merged TrustCache entry count overflows u32".to_string())?;
    let mut out =
        Vec::with_capacity(8 + TRUSTCACHE_HDR_SIZE + by_hash.len() * TRUSTCACHE_V2_ENTRY_SIZE);
    // External TrustCache container header: u32 num_modules = 1, u32 offset[0] = 8
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&8u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(base_uuid);
    out.extend_from_slice(&merged_cnt.to_le_bytes());
    for ent in by_hash.values() {
        out.extend_from_slice(ent);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vma2::profile::INSN_ORR_W8_W8_PFM64;

    #[test]
    fn merge_mixed_v1_and_v2_trustcaches_into_sorted_module_zero() {
        let dir = std::env::temp_dir().join(format!("kido-vmm-tc-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let tc1_path = dir.join("v1.tc");
        let tc2_path = dir.join("v2.tc");

        let mut tc1 = Vec::new();
        tc1.extend_from_slice(&1u32.to_le_bytes());
        tc1.extend_from_slice(&[0x11u8; 16]);
        tc1.extend_from_slice(&1u32.to_le_bytes());
        tc1.extend_from_slice(&[0xbbu8; 20]);
        tc1.extend_from_slice(&[2, 0]);
        std::fs::write(&tc1_path, &tc1).unwrap();

        let mut tc2 = Vec::new();
        tc2.extend_from_slice(&2u32.to_le_bytes());
        tc2.extend_from_slice(&[0x22u8; 16]);
        tc2.extend_from_slice(&2u32.to_le_bytes());
        tc2.extend_from_slice(&[0xaau8; 20]);
        tc2.extend_from_slice(&[2, 1, 7, 0]);
        tc2.extend_from_slice(&[0xbbu8; 20]);
        tc2.extend_from_slice(&[2, 0, 9, 0]);
        std::fs::write(&tc2_path, &tc2).unwrap();

        let merged = merge_trustcaches(&[tc1_path, tc2_path]).unwrap();

        // Pre-merged .ext container must also round-trip cleanly through merge_trustcaches.
        let ext_path = dir.join("merged.ext");
        std::fs::write(&ext_path, &merged).unwrap();
        let remerged = merge_trustcaches(&[ext_path]).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(remerged, merged);
        assert_eq!(u32::from_le_bytes(merged[0..4].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(merged[4..8].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(merged[8..12].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(merged[28..32].try_into().unwrap()), 2);
        assert_eq!(&merged[32..52], &[0xaau8; 20]);
        assert_eq!(&merged[52..56], &[2, 1, 0, 0]);
        assert_eq!(&merged[56..76], &[0xbbu8; 20]);
        assert_eq!(&merged[76..80], &[2, 0, 0, 0]);
    }

    #[test]
    fn kvm_patch_rewrites_only_pv_hvc_spin_pattern() {
        let mut kc = Vec::new();
        kc.extend_from_slice(&INSN_HVC_0.to_le_bytes());
        kc.extend_from_slice(&INSN_CBNZ_X0_SELF.to_le_bytes());
        kc.extend_from_slice(&INSN_HVC_0.to_le_bytes());
        kc.extend_from_slice(&INSN_RET.to_le_bytes());

        let empty = Vma2ResolvedProfile::empty_for_test(0xffff_fe00_0700_4000);
        let count =
            apply_kvm_compat_patches_ex(&mut kc, 0xffff_fe00_0700_4000, &empty, false).unwrap();
        assert_eq!(count, 1);
        assert_eq!(u32::from_le_bytes(kc[0..4].try_into().unwrap()), INSN_MOV_X0_0);
        assert_eq!(u32::from_le_bytes(kc[8..12].try_into().unwrap()), INSN_HVC_0);
    }

    #[test]
    fn parse_macho_rejects_bad_magic_and_out_of_range_entry() {
        assert!(parse_macho_kernelcache(&[0u8; 16]).is_err());
        assert!(parse_macho_kernelcache(&[0u8; 64]).is_err());

        // Valid MH_MAGIC_64 with __TEXT + LC_UNIXTHREAD pointing inside __TEXT.
        let mut raw = vec![0u8; 32 + 72 + 280];
        raw[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        raw[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
        // LC_SEGMENT_64 __TEXT
        raw[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        raw[36..40].copy_from_slice(&72u32.to_le_bytes());
        raw[40..46].copy_from_slice(b"__TEXT");
        raw[56..64].copy_from_slice(&0xffff_fe00_0700_4000u64.to_le_bytes());
        raw[64..72].copy_from_slice(&0x4000u64.to_le_bytes());
        // LC_UNIXTHREAD flavor=6
        let ut = 32 + 72;
        raw[ut..ut + 4].copy_from_slice(&LC_UNIXTHREAD.to_le_bytes());
        raw[ut + 4..ut + 8].copy_from_slice(&280u32.to_le_bytes());
        raw[ut + 8..ut + 12].copy_from_slice(&ARM_THREAD_STATE64.to_le_bytes());
        raw[ut + ARM_THREAD_STATE64_PC_OFF..ut + ARM_THREAD_STATE64_PC_OFF + 8]
            .copy_from_slice(&0xffff_fe00_0700_4100u64.to_le_bytes());

        let info = parse_macho_kernelcache(&raw).unwrap();
        assert_eq!(info.virt_base, 0xffff_fe00_0700_4000);
        assert_eq!(info.entry_va, 0xffff_fe00_0700_4100);
        assert_eq!(info.virt_span, 0x4000);

        // Out-of-range entry VA must fail closed.
        raw[ut + ARM_THREAD_STATE64_PC_OFF..ut + ARM_THREAD_STATE64_PC_OFF + 8]
            .copy_from_slice(&0xffff_fe00_9999_0000u64.to_le_bytes());
        assert!(parse_macho_kernelcache(&raw).is_err());
    }

    #[test]
    fn verified_site_applies_only_on_exact_word_match() {
        let pfm_site = VerifiedPatchSite {
            label: "iopci_add_host_bridge_pfm64",
            va: 0xffff_fe00_0953_7a04,
            expect: vec![0xb940_9268, 0x1212_7908, 0xb900_9268],
            replace: vec![0xb940_9268, INSN_ORR_W8_W8_PFM64, 0xb900_9268],
        };
        let mut buf = vec![0u8; 64];
        for (i, &w) in pfm_site.expect.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        // Corrupt first word -> must fail closed with Err and leave buffer untouched.
        let orig0 = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        buf[0..4].copy_from_slice(&(orig0 ^ 1).to_le_bytes());
        let snap = buf.clone();
        assert!(apply_verified_site(&mut buf, pfm_site.va, &pfm_site).is_err());
        assert_eq!(buf, snap);

        // Restore exact words -> applies once (Ok(true)), then accepts idempotent
        // re-check on canonical replacement (Ok(false)).
        buf[0..4].copy_from_slice(&orig0.to_le_bytes());
        assert!(apply_verified_site(&mut buf, pfm_site.va, &pfm_site).unwrap());
        assert_eq!(
            u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            INSN_ORR_W8_W8_PFM64
        );
        assert!(!apply_verified_site(&mut buf, pfm_site.va, &pfm_site).unwrap());

        // Mutating an already-patched word to an unexpected value fails closed.
        buf[4..8].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        assert!(apply_verified_site(&mut buf, pfm_site.va, &pfm_site).is_err());
    }
}
