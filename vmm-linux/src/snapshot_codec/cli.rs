//! CLI subcommands for `KLSN0001` snapshot archiving, extraction, and codec policy inspection.

use std::path::PathBuf;

use crate::snapshot_codec::parallel::{archive_ram_file, extract_ram_file_with_stats};
use crate::snapshot_codec::policy::{HardwareProfile, SnapshotCodecPolicy, TransferTarget};

/// Runs `kido-vmm migration archive-ram [flags]`.
pub fn cmd_archive_ram(args: &[String], default_page_size: usize) -> Result<(), String> {
    let mut ram_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut state_path: Option<PathBuf> = None;
    let mut page_size = default_page_size;
    let mut chunk_bytes: Option<usize> = None;
    let mut threads: Option<usize> = None;
    let mut sync = true;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--ram" => {
                i += 1;
                ram_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing value for --ram".to_string())?,
                ));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing value for --out".to_string())?,
                ));
            }
            "--state" => {
                i += 1;
                state_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing value for --state".to_string())?,
                ));
            }
            "--page-size" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --page-size".to_string())?;
                page_size = s
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --page-size '{s}'"))?;
            }
            "--chunk-mib" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --chunk-mib".to_string())?;
                let mib = s
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --chunk-mib '{s}'"))?;
                chunk_bytes = Some(
                    mib.checked_mul(1024 * 1024)
                        .ok_or_else(|| format!("--chunk-mib '{s}' overflow"))?,
                );
            }
            "--threads" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --threads".to_string())?;
                threads = Some(
                    s.parse::<usize>()
                        .map_err(|_| format!("invalid --threads '{s}'"))?,
                );
            }
            "--no-sync" => {
                sync = false;
            }
            other => return Err(format!("unknown flag '{other}' for migration archive-ram")),
        }
        i += 1;
    }

    let ram = ram_path.ok_or_else(|| "--ram PATH is required".to_string())?;
    let out = out_path.ok_or_else(|| "--out PATH is required".to_string())?;
    let meta = std::fs::symlink_metadata(&ram)
        .map_err(|e| format!("stat '{}': {e}", ram.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "source RAM '{}' is not a regular file",
            ram.display()
        ));
    }
    let policy = SnapshotCodecPolicy::for_local_host(TransferTarget::ArchiveStorage, meta.len())
        .with_overrides(threads, chunk_bytes, None)?;
    let stats = archive_ram_file(&ram, &out, state_path.as_deref(), page_size, &policy, sync)?;
    let effective_workers = policy.worker_threads.min(stats.num_chunks as usize).max(1);
    println!(
        "{{\"format\":\"KLSN0001\",\"ram_size\":{},\"page_size\":{},\"chunk_pages\":{},\"num_chunks\":{},\"nonzero_pages\":{},\"zero_chunks\":{},\"lz4_chunks\":{},\"raw_chunks\":{},\"archive_bytes\":{},\"workers\":{},\"payload_crc32c\":\"{:#010x}\"}}",
        stats.ram_size,
        stats.page_size,
        stats.chunk_pages,
        stats.num_chunks,
        stats.nonzero_pages,
        stats.zero_chunks,
        stats.lz4_chunks,
        stats.raw_chunks,
        stats.archive_bytes,
        effective_workers,
        stats.payload_crc32c,
    );
    Ok(())
}

/// Runs `kido-vmm migration extract-ram [flags]`.
pub fn cmd_extract_ram(args: &[String]) -> Result<(), String> {
    let mut archive_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut state_out: Option<PathBuf> = None;
    let mut threads: Option<usize> = None;
    let mut sync = true;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--archive" => {
                i += 1;
                archive_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing value for --archive".to_string())?,
                ));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing value for --out".to_string())?,
                ));
            }
            "--state-out" => {
                i += 1;
                state_out = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing value for --state-out".to_string())?,
                ));
            }
            "--threads" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --threads".to_string())?;
                threads = Some(
                    s.parse::<usize>()
                        .map_err(|_| format!("invalid --threads '{s}'"))?,
                );
            }
            "--no-sync" => {
                sync = false;
            }
            other => return Err(format!("unknown flag '{other}' for migration extract-ram")),
        }
        i += 1;
    }

    let arc = archive_path.ok_or_else(|| "--archive PATH is required".to_string())?;
    let out = out_path.ok_or_else(|| "--out PATH is required".to_string())?;
    let policy = SnapshotCodecPolicy::for_local_host(TransferTarget::ArchiveStorage, 4 << 30)
        .with_overrides(threads, None, None)?;
    let res = extract_ram_file_with_stats(&arc, &out, state_out.as_deref(), &policy, sync)?;
    println!(
        "{{\"format\":\"KLSN0001\",\"ram_size\":{},\"page_size\":{},\"num_chunks\":{},\"has_state\":{},\"workers\":{},\"payload_crc32c\":\"{:#010x}\"}}",
        res.header.ram_size,
        res.header.page_size,
        res.header.num_chunks,
        res.header.has_state(),
        res.workers_used,
        res.header.payload_crc32c,
    );
    Ok(())
}

/// Runs `kido-vmm migration codec-policy [flags]`.
pub fn cmd_codec_policy(args: &[String]) -> Result<(), String> {
    let mut target = TransferTarget::ArchiveStorage;
    let mut ram_mib: u64 = 4096;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --target".to_string())?;
                target = TransferTarget::parse(s)?;
            }
            "--ram-mib" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --ram-mib".to_string())?;
                ram_mib = s
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --ram-mib '{s}'"))?;
            }
            other => return Err(format!("unknown flag '{other}' for migration codec-policy")),
        }
        i += 1;
    }

    let ram_bytes = ram_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| format!("--ram-mib {ram_mib} overflow"))?;
    let hw = HardwareProfile::probe();
    let policy = SnapshotCodecPolicy::resolve(&hw, target, ram_bytes);
    println!("{}", policy.to_json());
    Ok(())
}
