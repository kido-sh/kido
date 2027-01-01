// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! CLI for offline ARMv8.3+ (`arm64e`) to ARMv8.2-A (Cortex-A76) translation
//! and verification of 64-bit Mach-O / `vma2` kernelcache images.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use vma2_xlate::a76::ExecSpace;
use vma2_xlate::macho::{
    MachoReport, rewrite_macho_exec_sections, rewrite_macho_text_exec, scan_macho_text_exec,
};

fn usage() {
    eprintln!(
        "usage:\n  \
         vma2-xlate scan [--user] <input-macho>\n  \
         vma2-xlate rewrite [--user] [--all-exec] [--json] <input-macho> <output-macho>"
    );
}

fn print_report(report: &MachoReport, elapsed_ms: f64, as_json: bool) {
    let s = &report.stats;
    if as_json {
        println!(
            "{{\"words_scanned\":{},\"total_rewritten\":{},\"ret_auth\":{},\"eret_auth\":{},\"br_auth\":{},\"blr_auth\":{},\"pac_aut_xpac\":{},\"pacga\":{},\"spec_barrier\":{},\"tlbi_range_is\":{},\"tlbi_range_local\":{},\"sys_pstate\":{},\"ecv_counter\":{},\"ldr_auth_detected\":{},\"hint_pauth_intact\":{},\"verified_clean\":{},\"elapsed_ms\":{:.2}}}",
            s.words_scanned,
            s.total_rewritten(),
            s.ret_auth,
            s.eret_auth,
            s.br_auth,
            s.blr_auth,
            s.pac_aut_xpac,
            s.pacga,
            s.spec_barrier,
            s.tlbi_range_is,
            s.tlbi_range_local,
            s.sys_pstate,
            s.ecv_counter,
            s.ldr_auth_detected,
            s.hint_pauth_intact,
            report
                .verify
                .as_ref()
                .is_some_and(vma2_xlate::a76::VerifyReport::is_clean),
            elapsed_ms,
        );
        return;
    }

    for span in &report.spans {
        println!(
            "span={} fileoff=0x{:x} filesize=0x{:x} vmaddr=0x{:x}",
            span.name, span.fileoff, span.filesize, span.vmaddr
        );
    }
    println!("{s}");
    if let Some(v) = &report.verify {
        println!(
            "verify: checked={} remaining_rewritable={} ldr_auth_sites={} clean={} ({elapsed_ms:.2} ms)",
            v.words_checked,
            v.remaining_rewritable,
            v.ldr_auth_count,
            v.is_clean(),
        );
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("xlate.tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return Err("missing subcommand".to_owned());
    }

    let subcmd = args[0].as_str();
    let mut space = ExecSpace::Kernel;
    let mut all_exec = false;
    let mut as_json = false;
    let mut positional: Vec<PathBuf> = Vec::new();

    for arg in &args[1..] {
        match arg.as_str() {
            "--user" => space = ExecSpace::User,
            "--all-exec" => all_exec = true,
            "--json" => as_json = true,
            "-h" | "--help" => {
                usage();
                return Ok(());
            }
            s if s.starts_with('-') => return Err(format!("unknown flag: {s}")),
            other => positional.push(PathBuf::from(other)),
        }
    }

    match subcmd {
        "scan" => {
            if positional.len() != 1 {
                usage();
                return Err("scan expects exactly 1 input path".to_owned());
            }
            let t0 = Instant::now();
            let buf = fs::read(&positional[0])
                .map_err(|e| format!("failed to read {}: {e}", positional[0].display()))?;
            let report = scan_macho_text_exec(&buf, space).map_err(|e| e.to_string())?;
            print_report(&report, t0.elapsed().as_secs_f64() * 1000.0, as_json);
            Ok(())
        }
        "rewrite" => {
            if positional.len() != 2 {
                usage();
                return Err("rewrite expects <input-macho> <output-macho>".to_owned());
            }
            let t0 = Instant::now();
            let mut buf = fs::read(&positional[0])
                .map_err(|e| format!("failed to read {}: {e}", positional[0].display()))?;
            let report = if all_exec {
                rewrite_macho_exec_sections(&mut buf, space)
            } else {
                rewrite_macho_text_exec(&mut buf, space)
            }
            .map_err(|e| e.to_string())?;
            if let Some(parent) = positional[1].parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
                }
            }
            write_atomic(&positional[1], &buf)
                .map_err(|e| format!("failed to write {}: {e}", positional[1].display()))?;
            print_report(&report, t0.elapsed().as_secs_f64() * 1000.0, as_json);
            Ok(())
        }
        other => {
            usage();
            Err(format!("unknown subcommand: {other}"))
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
