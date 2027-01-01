//! `kido-ipsw`: Clean-room Mac-free Apple UniversalMac `.ipsw` inspector,
//! `vma2` boot bundle builder, kernelcache verifier, and `AEA1`/`UDIF` extractor.

use std::env;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use kido_vmm::ipsw::aea1::{extract_aea1_profile1_stream_with_progress, AeaHeader};
use kido_vmm::ipsw::bundle::{
    build_vma2_bundle_with_progress, inspect_ipsw_with_progress, render_inspect_json,
    stage_cryptex1_from_ipsw_with_progress, validate_preboot_uuid, verify_kernelcache_bytes,
    BundleBuildOptions, Cryptex1StageOptions, Cryptex1StageSummary, RootfsFormatProbe,
};
use kido_vmm::ipsw::progress::{compute_pct, stderr_json_progress, ProgressSink};
use kido_vmm::ipsw::range_io::{FileRangeReader, RangeReader};
use kido_vmm::ipsw::udif::extract_udif_to_sparse_with_progress;

const MAX_FCS_KEY_PEM_BYTES: usize = 64 * 1024;

fn print_usage() {
    eprintln!(
        "kido-ipsw - Clean-room Mac-free Apple UniversalMac IPSW builder for Kido vma2\n\n\
         Usage:\n\
           kido-ipsw inspect <ipsw-url-or-path> [--skip-fcs-probe] [--json] [--progress-json]\n\
           kido-ipsw init <ipsw-url-or-path> --out <dir> [--unpack-raw] [--extract-os] [--extract-cryptex] [--preboot-uuid <UUID>] [--skip-fcs-probe] [--progress-json]\n\
           kido-ipsw stage-cryptex <ipsw-url-or-path> --out <dir> [--preboot-uuid <UUID>] [--extract-images] [--fcs-key-pem <path>] [--key-hex <64hex>] [--progress-json]\n\
           kido-ipsw verify-kc <kernelcache-path>\n\
           kido-ipsw extract-dmg <dmg-or-aea-path> --out <raw.img> [--fcs-key-pem <path>] [--key-hex <64hex>] [--progress-json]\n"
    );
}

fn read_bounded_file(path: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let f = File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let mut limited = f.take((max_bytes as u64).saturating_add(1));
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {path}: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("{path} exceeds maximum size of {max_bytes} bytes"));
    }
    Ok(buf)
}

fn parse_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != 64 {
        return Err(format!("expected 64 hex chars (32 bytes), got {}", bytes.len()));
    }
    let hex_nibble = |b: u8, off: usize| -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("invalid hex byte at offset {off}")),
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2], i * 2)?;
        let lo = hex_nibble(bytes[i * 2 + 1], i * 2 + 1)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn format_mib(bytes: u64) -> String {
    format!("{:.2} MiB", (bytes as f64) / (1024.0 * 1024.0))
}

fn print_rootfs_probe(rootfs: &RootfsFormatProbe) {
    match rootfs {
        RootfsFormatProbe::Aea1 {
            zip_entry_size,
            profile,
            fcs_key_url,
            root,
            apfs,
            probe_note,
        } => {
            println!(
                "  Rootfs OS:       AEA1 profile={profile} (zip_size={})",
                format_mib(*zip_entry_size)
            );
            if let Some(url) = fcs_key_url {
                println!("  FCS Key URL:     {url}");
            }
            if let Some(r) = root {
                println!(
                    "  AEA1 Root:       raw={} ({} B), comp={}, chk={}, seg={} B x {}",
                    format_mib(r.raw_size),
                    r.raw_size,
                    r.compression_name(),
                    r.checksum_name(),
                    r.segment_size,
                    r.segments_per_cluster
                );
            }
            if let Some(a) = apfs {
                println!(
                    "  APFS Container:  NXSB block_size={} blocks={} total={} uuid={}",
                    a.block_size,
                    a.block_count,
                    format_mib(a.total_bytes),
                    a.container_uuid
                );
            }
            if let Some(n) = probe_note {
                println!("  Rootfs Note:     {n}");
            }
        }
        RootfsFormatProbe::Udif {
            zip_entry_size,
            sector_count,
            partitions,
        } => {
            println!(
                "  Rootfs OS:       UDIF koly (zip_size={}, sectors={}, raw={})",
                format_mib(*zip_entry_size),
                sector_count,
                format_mib(*sector_count * 512)
            );
            println!("  UDIF Partitions: {}", partitions.join(", "));
        }
        RootfsFormatProbe::RawApfs {
            zip_entry_size,
            apfs,
        } => {
            println!(
                "  Rootfs OS:       Raw APFS NXSB (zip_size={}, blocks={}, uuid={})",
                format_mib(*zip_entry_size),
                apfs.block_count,
                apfs.container_uuid
            );
        }
        RootfsFormatProbe::Other {
            zip_entry_size,
            method,
            note,
        } => {
            println!(
                "  Rootfs OS:       method={method} zip_size={} ({note})",
                format_mib(*zip_entry_size)
            );
        }
    }
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("inspect requires <ipsw-url-or-path>".to_string());
    }
    let source = &args[0];
    let mut skip_fcs = false;
    let mut json_out = false;
    let mut progress_json = false;
    for arg in &args[1..] {
        match arg.as_str() {
            "--skip-fcs-probe" => skip_fcs = true,
            "--json" => json_out = true,
            "--progress-json" => progress_json = true,
            other => return Err(format!("unknown inspect option: {other}")),
        }
    }
    let mut sink = progress_json.then(stderr_json_progress);
    let rep = inspect_ipsw_with_progress(
        source,
        skip_fcs,
        sink.as_mut().map(|s| s as &mut dyn ProgressSink),
    )?;
    if json_out {
        println!("{}", render_inspect_json(&rep));
        return Ok(());
    }
    println!("IPSW Inspection Report");
    println!("  Source:          {}", rep.source);
    println!(
        "  Archive Size:    {} ({} B, {} ZIP entries)",
        format_mib(rep.ipsw_size),
        rep.ipsw_size,
        rep.zip_entries
    );
    println!(
        "  macOS Build:     {} ({}) [{} / {}]",
        rep.manifest.product_version,
        rep.manifest.product_build_version,
        rep.manifest.device_class,
        rep.manifest.variant
    );
    println!("  KernelCache:     {}", rep.manifest.kernelcache.path);
    println!("  DeviceTree:      {}", rep.manifest.devicetree.path);
    if let Some(ref tc) = rep.manifest.static_trustcache {
        println!("  TrustCache:      {}", tc.path);
    }
    if let Some(ref ticket) = rep.cryptex_ticket_path {
        println!("  Cryptex1 Ticket: {ticket}");
    }
    if let Some(ref sys_os) = rep.manifest.cryptex_system_os {
        println!("  Cryptex1 SysOS:  {}", sys_os.path);
    }
    if let Some(ref sys_rh) = rep.manifest.cryptex_system_volume {
        println!("  Cryptex1 SysRH:  {}", sys_rh.path);
    }
    if let Some(ref app_os) = rep.manifest.cryptex_app_os {
        println!("  Cryptex1 AppOS:  {}", app_os.path);
    }
    if let Some(ref app_rh) = rep.manifest.cryptex_app_volume {
        println!("  Cryptex1 AppRH:  {}", app_rh.path);
    }
    println!("  OS DMG:          {}", rep.manifest.os_dmg.path);
    print_rootfs_probe(&rep.rootfs);
    println!(
        "  Transfer:        {} ({} B) across {} range requests in {} ms",
        format_mib(rep.stats.bytes_read),
        rep.stats.bytes_read,
        rep.stats.requests,
        rep.elapsed_ms
    );
    Ok(())
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("init requires <ipsw-url-or-path> --out <dir>".to_string());
    }
    let source = &args[0];
    let mut out_dir: Option<PathBuf> = None;
    let mut opts = BundleBuildOptions::default();
    let mut progress_json = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| "--out requires a directory path".to_string())?;
                out_dir = Some(PathBuf::from(v));
            }
            "--unpack-raw" => opts.unpack_raw = true,
            "--extract-os" => opts.extract_os = true,
            "--extract-cryptex" => opts.extract_cryptex = true,
            "--preboot-uuid" => {
                i += 1;
                let u = args
                    .get(i)
                    .ok_or_else(|| "--preboot-uuid requires a canonical UUID".to_string())?;
                opts.preboot_uuid = Some(validate_preboot_uuid(u)?);
            }
            "--skip-fcs-probe" => opts.skip_fcs_probe = true,
            "--progress-json" => progress_json = true,
            "--fcs-key-pem" => {
                i += 1;
                let p = args.get(i).ok_or_else(|| "--fcs-key-pem requires a file path".to_string())?;
                opts.fcs_key_pem_override = Some(read_bounded_file(p, MAX_FCS_KEY_PEM_BYTES)?);
            }
            "--key-hex" => {
                i += 1;
                let h = args.get(i).ok_or_else(|| "--key-hex requires 64 hex chars".to_string())?;
                opts.aea_sym_key_override = Some(parse_hex_32(h)?);
            }
            other => return Err(format!("unknown init option: {other}")),
        }
        i += 1;
    }
    let out_dir = out_dir.ok_or_else(|| "init requires --out <dir>".to_string())?;
    if opts.preboot_uuid.is_some() && !opts.extract_cryptex {
        return Err("--preboot-uuid requires --extract-cryptex".to_string());
    }
    if opts.extract_os && opts.extract_cryptex && opts.aea_sym_key_override.is_some() {
        return Err(
            "--key-hex cannot be combined with both --extract-os and --extract-cryptex (each AEA1 archive uses a distinct symmetric key; use --fcs-key-pem or stage-cryptex separately)"
                .to_string(),
        );
    }
    let mut sink = progress_json.then(stderr_json_progress);
    let rep = build_vma2_bundle_with_progress(
        source,
        &out_dir,
        &opts,
        sink.as_mut().map(|s| s as &mut dyn ProgressSink),
    )?;

    println!("Kido vma2 Bundle Ready: {}", rep.out_dir.display());
    println!(
        "  macOS Build:     {} ({}) [{}]",
        rep.manifest.product_version, rep.manifest.product_build_version, rep.manifest.device_class
    );
    println!(
        "  KernelCache:     PASS (uuid={}, raw={}, virt_base={:#x}, kvm_sites={}, full_os={}, fips={})",
        rep.kernel.uuid,
        format_mib(rep.kernel.raw_macho_bytes as u64),
        rep.kernel.virt_base,
        rep.kernel.kvm_compat_sites,
        rep.kernel.full_os_service_sites,
        rep.kernel.fips_hmac_sites
    );
    println!(
        "  DeviceTree:      PASS (model={}, props={}, children={}, raw={} B)",
        rep.devicetree.model.as_deref().unwrap_or("unknown"),
        rep.devicetree.root_properties,
        rep.devicetree.root_children,
        rep.devicetree.raw_bytes
    );
    if let Some(ref tc) = rep.trustcache {
        println!(
            "  TrustCache:      PASS (v{}, entries={}, uuid={}, raw={} B)",
            tc.version, tc.entry_count, tc.uuid, tc.raw_bytes
        );
    }
    if let Some(ref c1) = rep.cryptex1 {
        print_cryptex1_summary(c1);
    }
    print_rootfs_probe(&rep.rootfs);
    if let Some(ref ext) = rep.os_extract {
        println!(
            "  OS Extracted:    raw={}, written={}, sparse_zero={}, clusters={}, segments={}",
            format_mib(ext.raw_bytes),
            format_mib(ext.written_non_zero_bytes),
            format_mib(ext.sparse_zero_bytes),
            ext.clusters_processed,
            ext.segments_processed
        );
    }
    println!(
        "  Boot Transfer:   {} ({} B) out of {} ({:.3}% of IPSW)",
        format_mib(rep.boot_assets_bytes_transferred),
        rep.boot_assets_bytes_transferred,
        format_mib(rep.ipsw_size),
        (rep.boot_assets_bytes_transferred as f64) * 100.0 / (rep.ipsw_size.max(1) as f64)
    );
    println!(
        "  Total Transfer:  {} ({} B) across {} range requests in {} ms",
        format_mib(rep.total_bytes_transferred),
        rep.total_bytes_transferred,
        rep.http_requests,
        rep.elapsed_ms
    );
    Ok(())
}

fn print_cryptex1_summary(c1: &Cryptex1StageSummary) {
    println!("  Cryptex1 Dir:    {}", c1.current_dir.display());
    if let Some(ref uuid) = c1.preboot_uuid {
        println!("  Preboot UUID:    {uuid}");
    }
    if let Some(ref t) = c1.ticket_filename {
        println!(
            "  Cryptex1 Ticket: {t} ({} B, os_version={})",
            c1.ticket_bytes,
            c1.os_version.as_deref().unwrap_or("unknown")
        );
    }
    if let Some(ref tag) = c1.os_root_hash_tag {
        println!("  OS Root Hash:    os.dmg.root_hash (IM4P {tag})");
    }
    if let Some(ref tc) = c1.os_trustcache {
        println!(
            "  OS TrustCache:   os.dmg.trustcache (v{}, entries={})",
            tc.version, tc.entry_count
        );
    }
    if let Some(ref tag) = c1.app_root_hash_tag {
        println!("  App Root Hash:   app.dmg.root_hash (IM4P {tag})");
    }
    if let Some(ref tc) = c1.app_trustcache {
        println!(
            "  App TrustCache:  app.dmg.trustcache (v{}, entries={})",
            tc.version, tc.entry_count
        );
    }
    if let Some(ref img) = c1.os_image {
        println!(
            "  OS Cryptex DMG:  {} ({}, {}, uuid={})",
            img.output_file,
            img.format,
            format_mib(img.raw_bytes),
            img.apfs.container_uuid
        );
    }
    if let Some(ref img) = c1.app_image {
        println!(
            "  App Cryptex DMG: {} ({}, {}, uuid={})",
            img.output_file,
            img.format,
            format_mib(img.raw_bytes),
            img.apfs.container_uuid
        );
    }
}

fn cmd_stage_cryptex(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("stage-cryptex requires <ipsw-url-or-path> --out <dir>".to_string());
    }
    let source = &args[0];
    let mut out_dir: Option<PathBuf> = None;
    let mut opts = Cryptex1StageOptions::default();
    let mut progress_json = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--out requires a directory path".to_string())?;
                out_dir = Some(PathBuf::from(v));
            }
            "--preboot-uuid" => {
                i += 1;
                let u = args
                    .get(i)
                    .ok_or_else(|| "--preboot-uuid requires a canonical UUID".to_string())?;
                opts.preboot_uuid = Some(validate_preboot_uuid(u)?);
            }
            "--extract-images" => opts.extract_images = true,
            "--progress-json" => progress_json = true,
            "--fcs-key-pem" => {
                i += 1;
                let p = args
                    .get(i)
                    .ok_or_else(|| "--fcs-key-pem requires a file path".to_string())?;
                opts.fcs_key_pem_override = Some(read_bounded_file(p, MAX_FCS_KEY_PEM_BYTES)?);
            }
            "--key-hex" => {
                i += 1;
                let h = args
                    .get(i)
                    .ok_or_else(|| "--key-hex requires 64 hex chars".to_string())?;
                opts.aea_sym_key_override = Some(parse_hex_32(h)?);
            }
            other => return Err(format!("unknown stage-cryptex option: {other}")),
        }
        i += 1;
    }
    let out_dir = out_dir.ok_or_else(|| "stage-cryptex requires --out <dir>".to_string())?;
    let mut sink = progress_json.then(stderr_json_progress);
    let sum = stage_cryptex1_from_ipsw_with_progress(
        source,
        &out_dir,
        &opts,
        sink.as_mut().map(|s| s as &mut dyn ProgressSink),
    )?;
    println!("Kido vma2 Sealed Cryptex1 Staged:");
    print_cryptex1_summary(&sum);
    Ok(())
}

fn cmd_verify_kc(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("verify-kc requires <kernelcache-path>".to_string());
    }
    let data = fs::read(&args[0]).map_err(|e| format!("read {}: {e}", args[0]))?;
    let (_, summary) = verify_kernelcache_bytes(&data)?;
    println!("KernelCache Verification PASS: {}", args[0]);
    println!("  UUID:            {}", summary.uuid);
    println!("  Raw Mach-O:      {} ({} B)", format_mib(summary.raw_macho_bytes as u64), summary.raw_macho_bytes);
    println!("  virt_base:       {:#x}", summary.virt_base);
    println!("  fairplay_start:  {:#x}", summary.fairplay_start_va);
    println!("  timebase_cave:   {:#x}", summary.timebase_cave_va);
    if let Some(el0) = summary.el0_sync_vector_va {
        println!("  el0_sync_vec:    {el0:#x}");
    }
    println!(
        "  Patch Sites:     kvm_compat={} full_os={} fips_hmac={}",
        summary.kvm_compat_sites, summary.full_os_service_sites, summary.fips_hmac_sites
    );
    Ok(())
}

fn cmd_extract_dmg(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("extract-dmg requires <dmg-or-aea-path> --out <raw.img>".to_string());
    }
    let src = Path::new(&args[0]);
    let mut out_path: Option<PathBuf> = None;
    let mut fcs_pem: Option<Vec<u8>> = None;
    let mut sym_key: Option<[u8; 32]> = None;
    let mut progress_json = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| "--out requires a path".to_string())?;
                out_path = Some(PathBuf::from(v));
            }
            "--progress-json" => progress_json = true,
            "--fcs-key-pem" => {
                i += 1;
                let p = args.get(i).ok_or_else(|| "--fcs-key-pem requires a path".to_string())?;
                fcs_pem = Some(read_bounded_file(p, MAX_FCS_KEY_PEM_BYTES)?);
            }
            "--key-hex" => {
                i += 1;
                let h = args.get(i).ok_or_else(|| "--key-hex requires 64 hex chars".to_string())?;
                sym_key = Some(parse_hex_32(h)?);
            }
            other => return Err(format!("unknown extract-dmg option: {other}")),
        }
        i += 1;
    }
    let out_path = out_path.ok_or_else(|| "extract-dmg requires --out <raw.img>".to_string())?;
    let mut sink = progress_json.then(stderr_json_progress);
    let rr = FileRangeReader::open(src)?;
    let head = rr.read_range(0, rr.len().min(16) as usize)?;
    if head.starts_with(b"AEA1") {
        let hdr = AeaHeader::read_from_range(&rr, 0, rr.len())?;
        let key = if let Some(k) = sym_key {
            k
        } else if let Some(ref pem) = fcs_pem {
            hdr.unwrap_fcs_key_with_pem(pem)?
        } else {
            hdr.fetch_and_unwrap_public_fcs_key()?
        };
        let f = File::open(src).map_err(|e| format!("open {}: {e}", src.display()))?;
        let mut br = BufReader::with_capacity(256 * 1024, f);
        let sum = extract_aea1_profile1_stream_with_progress(
            &mut br,
            &key,
            &out_path,
            None,
            |_| {},
            |done, total| {
                if let Some(ref mut s) = sink {
                    s.report(
                        "extract_dmg",
                        done,
                        total,
                        compute_pct("extract_dmg", done, total),
                        "decrypting AEA1",
                    );
                }
            },
        )?;
        if let Some(ref mut s) = sink {
            s.report("done", sum.raw_bytes, sum.raw_bytes, 100.0, "AEA1 extraction complete");
        }
        println!(
            "Extracted AEA1 -> {} (raw={}, written={}, sparse_zero={}, clusters={}, segments={})",
            out_path.display(),
            format_mib(sum.raw_bytes),
            format_mib(sum.written_non_zero_bytes),
            format_mib(sum.sparse_zero_bytes),
            sum.clusters_processed,
            sum.segments_processed
        );
        Ok(())
    } else {
        let sum = extract_udif_to_sparse_with_progress(
            &rr,
            0,
            rr.len(),
            &out_path,
            None,
            |done, total| {
                if let Some(ref mut s) = sink {
                    s.report(
                        "extract_dmg",
                        done,
                        total,
                        compute_pct("extract_dmg", done, total),
                        "extracting UDIF",
                    );
                }
            },
        )?;
        if let Some(ref mut s) = sink {
            s.report("done", sum.output_bytes, sum.output_bytes, 100.0, "UDIF extraction complete");
        }
        println!(
            "Extracted UDIF -> {} (raw={}, written={}, sparse_zero={}, chunks={})",
            out_path.display(),
            format_mib(sum.output_bytes),
            format_mib(sum.written_bytes),
            format_mib(sum.sparse_zero_bytes),
            sum.chunks_processed
        );
        Ok(())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    let res = match args[0].as_str() {
        "inspect" => cmd_inspect(&args[1..]),
        "init" => cmd_init(&args[1..]),
        "stage-cryptex" => cmd_stage_cryptex(&args[1..]),
        "verify-kc" => cmd_verify_kc(&args[1..]),
        "extract-dmg" => cmd_extract_dmg(&args[1..]),
        other => Err(format!("unknown subcommand: {other}")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kido-ipsw: error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_32_rejects_non_ascii_64_byte_utf8_without_panicking() {
        // 32 copies of a 2-byte UTF-8 character = 64 UTF-8 bytes, invalid hex, must not panic.
        let non_ascii_64 = "\u{00e9}".repeat(32);
        assert_eq!(non_ascii_64.len(), 64);
        assert!(parse_hex_32(&non_ascii_64).is_err());

        // Odd multi-byte UTF-8 boundary spanning slice indices.
        let mut tricky = "a".to_string();
        tricky.push_str(&"\u{2603}".repeat(21)); // 1 + 63 = 64 bytes
        assert_eq!(tricky.len(), 64);
        assert!(parse_hex_32(&tricky).is_err());

        let valid = "0123456789abcdefABCDEF01234567890123456789abcdefABCDEF0123456789";
        let bytes = parse_hex_32(valid).unwrap();
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[31], 0x89);
    }

    #[test]
    fn read_bounded_file_rejects_oversized_pem() {
        let path = std::env::temp_dir().join(format!(
            "kido_ipsw_oversized_pem_{}.pem",
            std::process::id()
        ));
        fs::write(&path, vec![b'A'; MAX_FCS_KEY_PEM_BYTES + 1]).unwrap();
        let err = read_bounded_file(path.to_str().unwrap(), MAX_FCS_KEY_PEM_BYTES).unwrap_err();
        let _ = fs::remove_file(&path);
        assert!(err.contains("exceeds maximum size"), "unexpected err: {err}");
    }
}
