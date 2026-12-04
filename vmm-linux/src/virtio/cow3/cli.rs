use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::cow_io::IsolationProfile;
use crate::cow3::config::{Cow3Config, Cow3ConfigPatch, Cow3Profile};
use crate::cow3::disk::{
    generate_strict_key_file, read_strict_key_file, zeroize_and_unlink_key_file, Cow3Arena,
    Cow3InspectInfo, DirtyBlock, HEADER_FILE_NAME, MANIFEST_FILE_NAME,
};
use crate::cow3::format::HDR_FLAG_ENC;
use crate::crypto::{sha256_hex, ZeroizingKey};

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn uuid_string(u: &[u8; 16]) -> String {
    format!(
        "{}-{}-{}-{}-{}",
        hex_bytes(&u[0..4]),
        hex_bytes(&u[4..6]),
        hex_bytes(&u[6..8]),
        hex_bytes(&u[8..10]),
        hex_bytes(&u[10..16])
    )
}

/// Resolves a sparse `Cow3ConfigPatch` from preset/profile, optional `kido-disk.conf`, repeatable
/// `--disk-opt`, and optional base isolation, enforcing monotonic `strict` isolation while
/// preserving unspecified arena-header tunables on runtime opens.
pub fn resolve_cow3_cli_patch(
    profile: Option<Cow3Profile>,
    conf_path: Option<&Path>,
    disk_opts: &[String],
    isolation: Option<IsolationProfile>,
) -> Result<(Cow3ConfigPatch, IsolationProfile), String> {
    let mut patch = Cow3ConfigPatch::default();
    if let Some(iso) = isolation {
        patch.isolation = Some(iso);
    }
    if let Some(prof) = profile {
        patch.apply_profile(prof);
    }
    if let Some(p) = conf_path {
        patch.merge_conf_file(p, profile.is_some())?;
    }
    for opt in disk_opts {
        patch.apply_disk_opt(opt)?;
    }
    // Validate bounds and strict+dedup invariants immediately even for sparse patches.
    let _ = patch.to_full_config()?;
    let eff_iso = patch.isolation.unwrap_or(IsolationProfile::Standard);
    Ok((patch, eff_iso))
}

/// Resolves a full `Cow3Config` from preset/profile, optional `kido-disk.conf`, repeatable
/// `--disk-opt`, and base isolation, enforcing monotonic `strict` isolation.
pub fn resolve_cow3_cli_config(
    profile: Option<Cow3Profile>,
    conf_path: Option<&Path>,
    disk_opts: &[String],
    isolation: IsolationProfile,
) -> Result<(Cow3Config, IsolationProfile), String> {
    let base_iso = isolation.is_hardened().then_some(isolation);
    let (patch, eff_iso) = resolve_cow3_cli_patch(profile, conf_path, disk_opts, base_iso)?;
    let cfg = patch.to_full_config()?;
    Ok((cfg, eff_iso))
}

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    if let Some((k, v)) = arg.split_once('=') {
        if k.starts_with("--") {
            return (k, Some(v));
        }
    }
    (arg, None)
}

fn next_val<'a, I: Iterator<Item = &'a String>>(
    flag: &str,
    inline: Option<&'a str>,
    iter: &mut I,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v.to_string());
    }
    iter.next()
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn load_opt_key(key_file: Option<&Path>) -> Result<Option<ZeroizingKey>, String> {
    match key_file {
        Some(p) => Ok(Some(read_strict_key_file(p)?)),
        None => Ok(None),
    }
}

pub fn run_cow3_cli(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        return Err(
            "usage: kido-vmm cow3 <init|snapshot|branch|delete|gc|compact|inspect|flatten|export-delta|import-delta> [OPTIONS]"
                .to_string(),
        );
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    match sub {
        "init" => cmd_init(rest),
        "snapshot" => cmd_snapshot(rest),
        "branch" => cmd_branch(rest),
        "delete" => cmd_delete(rest),
        "gc" => cmd_gc(rest),
        "compact" => cmd_compact(rest),
        "inspect" => cmd_inspect(rest),
        "flatten" => cmd_flatten(rest),
        "export-delta" => cmd_export_delta(rest),
        "import-delta" => cmd_import_delta(rest),
        other => Err(format!(
            "unknown cow3 subcommand '{other}' (expected init|snapshot|branch|delete|gc|compact|inspect|flatten|export-delta|import-delta)"
        )),
    }
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let mut arena_dir: Option<PathBuf> = None;
    let mut base_path: Option<PathBuf> = None;
    let mut profile: Option<Cow3Profile> = None;
    let mut conf_path: Option<PathBuf> = None;
    let mut disk_opts: Vec<String> = Vec::new();
    let mut isolation: Option<IsolationProfile> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut gen_key_file: Option<PathBuf> = None;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        match flag {
            "--json" => json_out = true,
            "--arena" => arena_dir = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--base" => base_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--disk-preset" | "--disk-profile" => {
                profile = Some(Cow3Profile::parse(&next_val(flag, inline, &mut iter)?)?);
            }
            "--disk-conf" => conf_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--disk-opt" => disk_opts.push(next_val(flag, inline, &mut iter)?),
            "--isolation" => {
                let parsed = IsolationProfile::parse(&next_val(flag, inline, &mut iter)?)?;
                if let Some(prev) = isolation {
                    if parsed < prev {
                        return Err(format!(
                            "cow3 init: cannot downgrade isolation from {} to {}",
                            prev.as_str(),
                            parsed.as_str()
                        ));
                    }
                }
                isolation = Some(parsed);
            }
            "--key-file" => key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--gen-key-file" => {
                gen_key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?));
            }
            other => return Err(format!("cow3 init: unknown flag '{other}'")),
        }
    }

    let arena_dir = arena_dir.ok_or_else(|| "cow3 init: --arena is required".to_string())?;
    let base_path = base_path.ok_or_else(|| "cow3 init: --base is required".to_string())?;
    if key_file.is_some() && gen_key_file.is_some() {
        return Err("cow3 init: --key-file and --gen-key-file cannot be combined".to_string());
    }

    let base_iso = isolation.filter(|i| i.is_hardened());
    let (patch, eff_iso) =
        resolve_cow3_cli_patch(profile, conf_path.as_deref(), &disk_opts, base_iso)?;
    let cfg = patch.to_full_config()?;
    let mut generated_key_path: Option<PathBuf> = None;
    let strict_key = match eff_iso {
        IsolationProfile::Standard => {
            if key_file.is_some() || gen_key_file.is_some() {
                return Err(
                    "cow3 init: --key-file/--gen-key-file requires --isolation=tenant or --isolation=strict"
                        .to_string(),
                );
            }
            None
        }
        IsolationProfile::Tenant | IsolationProfile::Strict => {
            if let Some(ref kp) = gen_key_file {
                let key = generate_strict_key_file(kp)?;
                generated_key_path = Some(kp.clone());
                Some(key)
            } else if let Some(ref kp) = key_file {
                Some(read_strict_key_file(kp)?)
            } else {
                return Err(format!(
                    "cow3 init: --isolation={} requires --key-file or --gen-key-file",
                    eff_iso.as_str()
                ));
            }
        }
    };

    let create_res = Cow3Arena::create_with_key(&arena_dir, &base_path, cfg, strict_key.as_ref());
    let arena = match create_res {
        Ok(a) => a,
        Err(e) => {
            if let Some(ref kp) = generated_key_path {
                zeroize_and_unlink_key_file(kp);
            }
            return Err(e);
        }
    };
    let hdr = arena.header();
    if json_out {
        println!(
            "{{\"arena_dir\":{},\"arena_uuid\":{},\"format\":\"KIDOCOW3\",\"version\":{},\"profile\":{},\"isolation\":{},\"encrypted\":{},\"block_bytes\":{},\"subcluster_bits\":{},\"segment_max_bytes\":{},\"disk_bytes\":{},\"base_sha256\":{},\"base_sparse_hash\":{}}}",
            json_escape(&arena_dir.display().to_string()),
            json_escape(&uuid_string(&hdr.arena_uuid)),
            crate::cow3::format::COW3_VERSION,
            json_escape(hdr.profile.as_str()),
            json_escape(hdr.isolation.as_str()),
            (hdr.flags & HDR_FLAG_ENC) != 0,
            hdr.block_bytes,
            hdr.subcluster_bits,
            hdr.segment_max_bytes,
            hdr.disk_bytes,
            json_escape(&sha256_hex(&hdr.base_sha256)),
            hdr.has_sparse_base_hash(),
        );
    } else {
        println!(
            "arena={} uuid={} profile={} isolation={} encrypted={} disk_bytes={}",
            arena_dir.display(),
            uuid_string(&hdr.arena_uuid),
            hdr.profile.as_str(),
            hdr.isolation.as_str(),
            (hdr.flags & HDR_FLAG_ENC) != 0,
            hdr.disk_bytes
        );
    }
    Ok(())
}

fn cmd_snapshot(args: &[String]) -> Result<(), String> {
    let mut arena_dir: Option<PathBuf> = None;
    let mut base_path: Option<PathBuf> = None;
    let mut parent_id: Option<u64> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut conf_path: Option<PathBuf> = None;
    let mut disk_opts: Vec<String> = Vec::new();
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        match flag {
            "--json" => json_out = true,
            "--arena" => arena_dir = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--base" => base_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--parent" => {
                let raw = next_val(flag, inline, &mut iter)?;
                parent_id = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("cow3 snapshot: invalid --parent '{raw}'"))?,
                );
            }
            "--key-file" => key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--disk-conf" => conf_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--disk-opt" => disk_opts.push(next_val(flag, inline, &mut iter)?),
            other => return Err(format!("cow3 snapshot: unknown flag '{other}'")),
        }
    }

    let arena_dir = arena_dir.ok_or_else(|| "cow3 snapshot: --arena is required".to_string())?;
    let patch = if conf_path.is_some() || !disk_opts.is_empty() {
        Some(resolve_cow3_cli_patch(None, conf_path.as_deref(), &disk_opts, None)?.0)
    } else {
        None
    };
    let key = load_opt_key(key_file.as_deref())?;
    let mut arena = if let Some(ref bp) = base_path {
        Cow3Arena::open_rw_blocking(&arena_dir, bp, patch.as_ref(), key.as_ref())?
    } else {
        Cow3Arena::open_meta_rw_blocking(&arena_dir, patch.as_ref(), key.as_ref())?
    };
    let parent = parent_id.unwrap_or_else(|| arena.latest_snap_id());
    let empty: BTreeMap<u64, DirtyBlock> = BTreeMap::new();
    let snap_id = arena.commit_dirty_blocks(parent, &empty)?;
    let rec = arena
        .snapshot_record(snap_id)
        .ok_or_else(|| "committed KIDOCOW3 snapshot missing from manifest".to_string())?;
    if json_out {
        println!(
            "{{\"snap_id\":{},\"parent_id\":{},\"epoch\":{},\"merkle_root\":{}}}",
            rec.snap_id,
            rec.parent_id,
            rec.epoch,
            json_escape(&sha256_hex(&rec.merkle_root)),
        );
    } else {
        println!("snap_id={} parent_id={} epoch={}", rec.snap_id, rec.parent_id, rec.epoch);
    }
    Ok(())
}

fn cmd_branch(args: &[String]) -> Result<(), String> {
    let mut arena_dir: Option<PathBuf> = None;
    let mut parent_id: Option<u64> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut desc_out: Option<PathBuf> = None;
    let mut arena_rel: Option<String> = None;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        match flag {
            "--json" => json_out = true,
            "--arena" => arena_dir = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--parent" => {
                let raw = next_val(flag, inline, &mut iter)?;
                parent_id = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("cow3 branch: invalid --parent '{raw}'"))?,
                );
            }
            "--key-file" => key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--desc-out" => desc_out = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--arena-rel" => arena_rel = Some(next_val(flag, inline, &mut iter)?),
            other => return Err(format!("cow3 branch: unknown flag '{other}'")),
        }
    }

    let arena_dir = arena_dir.ok_or_else(|| "cow3 branch: --arena is required".to_string())?;
    let parent = parent_id.ok_or_else(|| "cow3 branch: --parent is required".to_string())?;
    let key = load_opt_key(key_file.as_deref())?;
    let mut arena = Cow3Arena::open_meta_rw_blocking(&arena_dir, None, key.as_ref())?;
    let empty: BTreeMap<u64, DirtyBlock> = BTreeMap::new();
    let snap_id = arena.commit_dirty_blocks(parent, &empty)?;
    if let Some(ref dp) = desc_out {
        let rel = arena_rel.as_deref().unwrap_or("");
        if let Err(e) = arena.write_descriptor(dp, snap_id, rel) {
            let _ = arena.delete_snapshot(snap_id);
            return Err(e);
        }
    }
    let epoch = arena.epoch();
    if json_out {
        println!("{{\"snap_id\":{snap_id},\"parent_id\":{parent},\"epoch\":{epoch}}}");
    } else {
        println!("snap_id={snap_id} parent_id={parent} epoch={epoch}");
    }
    Ok(())
}

fn cmd_delete(args: &[String]) -> Result<(), String> {
    let mut arena_dir: Option<PathBuf> = None;
    let mut snap_id: Option<u64> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut prune_if_empty = false;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        match flag {
            "--json" => json_out = true,
            "--prune-if-empty" => prune_if_empty = true,
            "--arena" => arena_dir = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--snap-id" | "--snap" => {
                let raw = next_val(flag, inline, &mut iter)?;
                snap_id = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("cow3 delete: invalid --snap-id '{raw}'"))?,
                );
            }
            "--key-file" => key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            other => return Err(format!("cow3 delete: unknown flag '{other}'")),
        }
    }

    let arena_dir = arena_dir.ok_or_else(|| "cow3 delete: --arena is required".to_string())?;
    let snap_id = snap_id.ok_or_else(|| "cow3 delete: --snap-id is required".to_string())?;
    if snap_id == 0 {
        return Err("cow3 delete: cannot delete base snapshot 0".to_string());
    }
    let key = load_opt_key(key_file.as_deref())?;
    let mut arena = Cow3Arena::open_meta_rw_blocking(&arena_dir, None, key.as_ref())?;
    arena.delete_snapshot(snap_id)?;
    let epoch = arena.epoch();
    let count = arena.snapshot_count();
    let pruned = if prune_if_empty {
        let local_key_name = key_file.as_deref().and_then(|kp| {
            if kp.parent() == Some(arena_dir.as_path()) {
                let name = kp.file_name()?.to_str()?;
                if name != HEADER_FILE_NAME && name != MANIFEST_FILE_NAME {
                    return Some(name);
                }
            }
            None
        });
        arena.prune_if_empty(local_key_name)?
    } else {
        false
    };
    if json_out {
        println!(
            "{{\"deleted_snap_id\":{snap_id},\"epoch\":{epoch},\"snapshot_count\":{count},\"pruned\":{pruned}}}"
        );
    } else {
        println!("deleted_snap_id={snap_id} epoch={epoch} snapshot_count={count} pruned={pruned}");
    }
    Ok(())
}

fn cmd_gc(args: &[String]) -> Result<(), String> {
    let mut arena_dir: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut conf_path: Option<PathBuf> = None;
    let mut disk_opts: Vec<String> = Vec::new();
    let mut grace_epochs: Option<u64> = None;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        match flag {
            "--json" => json_out = true,
            "--arena" => arena_dir = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--key-file" => key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--disk-conf" => conf_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--disk-opt" => disk_opts.push(next_val(flag, inline, &mut iter)?),
            "--grace-epochs" => {
                let raw = next_val(flag, inline, &mut iter)?;
                grace_epochs = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("cow3 gc: invalid --grace-epochs '{raw}'"))?,
                );
            }
            other => return Err(format!("cow3 gc: unknown flag '{other}'")),
        }
    }

    let arena_dir = arena_dir.ok_or_else(|| "cow3 gc: --arena is required".to_string())?;
    if let Some(gr) = grace_epochs {
        disk_opts.push(format!("gc_grace_epochs={gr}"));
    }
    let patch = if conf_path.is_some() || !disk_opts.is_empty() {
        Some(resolve_cow3_cli_patch(None, conf_path.as_deref(), &disk_opts, None)?.0)
    } else {
        None
    };
    let key = load_opt_key(key_file.as_deref())?;
    let mut arena = Cow3Arena::open_meta_rw_blocking(&arena_dir, patch.as_ref(), key.as_ref())?;
    let seg_before = arena
        .total_segment_bytes()
        .map_err(|e| format!("stat segments before gc: {e}"))?;
    let stats = arena.run_gc()?;
    let seg_after = arena
        .total_segment_bytes()
        .map_err(|e| format!("stat segments after gc: {e}"))?;
    if json_out {
        println!(
            "{{\"arena_dir\":{},\"live_snaps\":{},\"visited_radix_nodes\":{},\"live_data_bytes\":{},\"live_meta_bytes\":{},\"dead_segments_quarantined\":{},\"segments_compacted\":{},\"segments_unlinked\":{},\"bytes_reclaimed\":{},\"dedup_extents_saved\":{},\"dedup_bytes_saved\":{},\"segment_bytes_before\":{},\"segment_bytes_after\":{}}}",
            json_escape(&arena_dir.display().to_string()),
            stats.live_snaps,
            stats.visited_radix_nodes,
            stats.live_data_bytes,
            stats.live_meta_bytes,
            stats.dead_segments_quarantined,
            stats.segments_compacted,
            stats.segments_unlinked,
            stats.bytes_reclaimed,
            stats.dedup_extents_saved,
            stats.dedup_bytes_saved,
            seg_before,
            seg_after,
        );
    } else {
        println!(
            "arena={} live_snaps={} compacted={} quarantined={} unlinked={} reclaimed_bytes={}",
            arena_dir.display(),
            stats.live_snaps,
            stats.segments_compacted,
            stats.dead_segments_quarantined,
            stats.segments_unlinked,
            stats.bytes_reclaimed
        );
    }
    Ok(())
}

fn cmd_compact(args: &[String]) -> Result<(), String> {
    let mut arena_dir: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut conf_path: Option<PathBuf> = None;
    let mut disk_opts: Vec<String> = Vec::new();
    let mut live_ratio: Option<u8> = None;
    let mut grace_epochs: Option<u64> = None;
    let mut dedup = false;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        match flag {
            "--json" => json_out = true,
            "--dedup" => dedup = true,
            "--arena" => arena_dir = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--key-file" => key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--disk-conf" => conf_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--disk-opt" => disk_opts.push(next_val(flag, inline, &mut iter)?),
            "--live-ratio" => {
                let raw = next_val(flag, inline, &mut iter)?;
                live_ratio = Some(
                    raw.parse::<u8>()
                        .map_err(|_| format!("cow3 compact: invalid --live-ratio '{raw}'"))?,
                );
            }
            "--grace-epochs" => {
                let raw = next_val(flag, inline, &mut iter)?;
                grace_epochs = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("cow3 compact: invalid --grace-epochs '{raw}'"))?,
                );
            }
            other => return Err(format!("cow3 compact: unknown flag '{other}'")),
        }
    }

    let arena_dir = arena_dir.ok_or_else(|| "cow3 compact: --arena is required".to_string())?;
    let patch = if conf_path.is_some() || !disk_opts.is_empty() {
        Some(resolve_cow3_cli_patch(None, conf_path.as_deref(), &disk_opts, None)?.0)
    } else {
        None
    };
    let key = load_opt_key(key_file.as_deref())?;
    let mut arena = Cow3Arena::open_meta_rw_blocking(&arena_dir, patch.as_ref(), key.as_ref())?;
    let eff_live_ratio = live_ratio.or_else(|| {
        if patch.as_ref().and_then(|p| p.gc_live_ratio_pct).is_some() {
            None
        } else {
            Some(95)
        }
    });
    let res = arena.compact(eff_live_ratio, dedup, grace_epochs)?;
    if json_out {
        println!(
            "{{\"arena_dir\":{},\"live_snaps\":{},\"visited_radix_nodes\":{},\"live_data_bytes\":{},\"live_meta_bytes\":{},\"dead_segments_quarantined\":{},\"segments_compacted\":{},\"segments_unlinked\":{},\"bytes_reclaimed\":{},\"dedup_extents_saved\":{},\"dedup_bytes_saved\":{},\"segment_bytes_before\":{},\"segment_bytes_after\":{},\"manifest_bytes_before\":{},\"manifest_bytes_after\":{}}}",
            json_escape(&arena_dir.display().to_string()),
            res.gc.live_snaps,
            res.gc.visited_radix_nodes,
            res.gc.live_data_bytes,
            res.gc.live_meta_bytes,
            res.gc.dead_segments_quarantined,
            res.gc.segments_compacted,
            res.gc.segments_unlinked,
            res.gc.bytes_reclaimed,
            res.gc.dedup_extents_saved,
            res.gc.dedup_bytes_saved,
            res.segment_bytes_before,
            res.segment_bytes_after,
            res.manifest_bytes_before,
            res.manifest_bytes_after,
        );
    } else {
        println!(
            "arena={} compacted={} unlinked={} reclaimed_bytes={} manifest={}->{}",
            arena_dir.display(),
            res.gc.segments_compacted,
            res.gc.segments_unlinked,
            res.gc.bytes_reclaimed,
            res.manifest_bytes_before,
            res.manifest_bytes_after
        );
    }
    Ok(())
}

fn format_inspect_json(info: &Cow3InspectInfo) -> String {
    let mut snaps = String::from("[");
    for (idx, s) in info.snapshots.iter().enumerate() {
        if idx > 0 {
            snaps.push(',');
        }
        snaps.push_str(&format!(
            "{{\"snap_id\":{},\"parent_id\":{},\"epoch\":{},\"delta_bytes_written\":{},\"merkle_root\":{}}}",
            s.snap_id,
            s.parent_id,
            s.epoch,
            s.delta_bytes_written,
            json_escape(&sha256_hex(&s.merkle_root)),
        ));
    }
    snaps.push(']');
    format!(
        "{{\"arena_dir\":{},\"arena_uuid\":{},\"format\":\"KIDOCOW3\",\"version\":{},\"profile\":{},\"isolation\":{},\"encrypted\":{},\"dedup_offline\":{},\"block_bytes\":{},\"subcluster_bits\":{},\"segment_max_bytes\":{},\"disk_bytes\":{},\"base_sha256\":{},\"base_sparse_hash\":{},\"epoch\":{},\"latest_snap_id\":{},\"snapshot_count\":{},\"snapshots\":{},\"segment_count\":{},\"segment_bytes\":{},\"allocated_bytes\":{},\"quarantined_segments\":{},\"manifest_bytes\":{},\"active_leases\":{},\"fd_lru_cap\":{},\"read_coalesce_bytes\":{},\"radix_cache_entries\":{},\"gc_live_ratio_pct\":{},\"gc_geometric_ratio\":{},\"gc_grace_epochs\":{}}}",
        json_escape(&info.arena_dir.display().to_string()),
        json_escape(&uuid_string(&info.arena_uuid)),
        info.version,
        json_escape(info.profile.as_str()),
        json_escape(info.isolation.as_str()),
        info.encrypted,
        info.dedup_offline,
        info.block_bytes,
        info.subcluster_bits,
        info.segment_max_bytes,
        info.disk_bytes,
        json_escape(&sha256_hex(&info.base_sha256)),
        info.base_sparse_hash,
        info.epoch,
        info.latest_snap_id,
        info.snapshot_count,
        snaps,
        info.segment_count,
        info.segment_bytes,
        info.allocated_bytes,
        info.quarantined_segments,
        info.manifest_bytes,
        info.active_leases,
        info.fd_lru_cap,
        info.read_coalesce_bytes,
        info.radix_cache_entries,
        info.gc_live_ratio_pct,
        info.gc_geometric_ratio,
        info.gc_grace_epochs,
    )
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let mut arena_dir: Option<PathBuf> = None;
    let mut base_path: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        match flag {
            "--json" => json_out = true,
            "--arena" => arena_dir = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--base" => base_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--key-file" => key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            other => return Err(format!("cow3 inspect: unknown flag '{other}'")),
        }
    }

    let arena_dir = arena_dir.ok_or_else(|| "cow3 inspect: --arena is required".to_string())?;
    let key = load_opt_key(key_file.as_deref())?;
    let info = Cow3Arena::inspect(&arena_dir, base_path.as_deref(), key.as_ref())?;
    if json_out {
        println!("{}", format_inspect_json(&info));
    } else {
        println!(
            "arena={} uuid={} profile={} isolation={} encrypted={} block={}B snaps={} segs={} ({} B) manifest={} B leases={}",
            info.arena_dir.display(),
            uuid_string(&info.arena_uuid),
            info.profile.as_str(),
            info.isolation.as_str(),
            info.encrypted,
            info.block_bytes,
            info.snapshot_count,
            info.segment_count,
            info.segment_bytes,
            info.manifest_bytes,
            info.active_leases,
        );
    }
    Ok(())
}

fn cmd_flatten(args: &[String]) -> Result<(), String> {
    let mut arena_dir: Option<PathBuf> = None;
    let mut base_path: Option<PathBuf> = None;
    let mut snap_id: Option<u64> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        match flag {
            "--json" => json_out = true,
            "--arena" => arena_dir = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--base" => base_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--snap-id" | "--snap" => {
                let raw = next_val(flag, inline, &mut iter)?;
                snap_id = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("cow3 flatten: invalid --snap-id '{raw}'"))?,
                );
            }
            "--out" => out_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--key-file" => key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            other => return Err(format!("cow3 flatten: unknown flag '{other}'")),
        }
    }

    let arena_dir = arena_dir.ok_or_else(|| "cow3 flatten: --arena is required".to_string())?;
    let base_path = base_path.ok_or_else(|| "cow3 flatten: --base is required".to_string())?;
    let snap_id = snap_id.ok_or_else(|| "cow3 flatten: --snap-id is required".to_string())?;
    let out_path = out_path.ok_or_else(|| "cow3 flatten: --out is required".to_string())?;
    let key = load_opt_key(key_file.as_deref())?;
    let mut arena =
        Cow3Arena::open_with_patch(&arena_dir, &base_path, None, true, key.as_ref())?;
    let disk_bytes = arena.disk_bytes();
    let written_bytes = arena.flatten_snapshot(snap_id, &out_path)?;
    if json_out {
        println!(
            "{{\"snap_id\":{snap_id},\"disk_bytes\":{disk_bytes},\"written_bytes\":{written_bytes},\"out\":{}}}",
            json_escape(&out_path.display().to_string()),
        );
    } else {
        println!(
            "snap_id={snap_id} disk_bytes={disk_bytes} written_bytes={written_bytes} out={}",
            out_path.display()
        );
    }
    Ok(())
}

fn cmd_export_delta(args: &[String]) -> Result<(), String> {
    let mut arena_dir: Option<PathBuf> = None;
    let mut base_path: Option<PathBuf> = None;
    let mut snap_id: Option<u64> = None;
    let mut parent_snap_id: u64 = 0;
    let mut out_path: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        match flag {
            "--json" => json_out = true,
            "--arena" => arena_dir = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--base" => base_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--snap-id" | "--snap" => {
                let raw = next_val(flag, inline, &mut iter)?;
                snap_id = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("cow3 export-delta: invalid --snap-id '{raw}'"))?,
                );
            }
            "--parent-snap-id" | "--parent" => {
                let raw = next_val(flag, inline, &mut iter)?;
                parent_snap_id = raw
                    .parse::<u64>()
                    .map_err(|_| format!("cow3 export-delta: invalid --parent '{raw}'"))?;
            }
            "--out" => out_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--key-file" => key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            other => return Err(format!("cow3 export-delta: unknown flag '{other}'")),
        }
    }

    let arena_dir = arena_dir.ok_or_else(|| "cow3 export-delta: --arena is required".to_string())?;
    let out_path = out_path.ok_or_else(|| "cow3 export-delta: --out is required".to_string())?;
    let key = load_opt_key(key_file.as_deref())?;
    let mut arena = if let Some(ref bp) = base_path {
        Cow3Arena::open_with_patch(&arena_dir, bp, None, true, key.as_ref())?
    } else {
        Cow3Arena::open_meta_ro(&arena_dir, None, key.as_ref())?
    };
    let target = snap_id.unwrap_or_else(|| arena.latest_snap_id());
    let stats = arena.export_delta(target, parent_snap_id, &out_path)?;
    if json_out {
        println!(
            "{{\"format\":\"KC3DLT01\",\"source_snap_id\":{},\"parent_snap_id\":{},\"disk_bytes\":{},\"extent_count\":{},\"data_blocks\":{},\"tombstone_blocks\":{},\"bytes_written\":{},\"subtrees_skipped_l0\":{},\"subtrees_skipped_l1\":{},\"units_skipped\":{},\"base_sha256\":{},\"stream_sha256\":{},\"out\":{}}}",
            stats.source_snap_id,
            stats.parent_snap_id,
            stats.disk_bytes,
            stats.extent_count,
            stats.data_blocks,
            stats.tombstone_blocks,
            stats.bytes_written,
            stats.subtrees_skipped_l0,
            stats.subtrees_skipped_l1,
            stats.units_skipped,
            json_escape(&sha256_hex(&stats.base_sha256)),
            json_escape(&sha256_hex(&stats.stream_sha256)),
            json_escape(&out_path.display().to_string()),
        );
    } else {
        println!(
            "source_snap_id={} parent_snap_id={} extents={} data_blocks={} tombstones={} bytes={} sha256={} out={}",
            stats.source_snap_id,
            stats.parent_snap_id,
            stats.extent_count,
            stats.data_blocks,
            stats.tombstone_blocks,
            stats.bytes_written,
            sha256_hex(&stats.stream_sha256),
            out_path.display(),
        );
    }
    Ok(())
}

fn cmd_import_delta(args: &[String]) -> Result<(), String> {
    let mut arena_dir: Option<PathBuf> = None;
    let mut base_path: Option<PathBuf> = None;
    let mut delta_path: Option<PathBuf> = None;
    let mut parent_snap_id: u64 = 0;
    let mut key_file: Option<PathBuf> = None;
    let mut desc_out: Option<PathBuf> = None;
    let mut arena_rel: Option<String> = None;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        match flag {
            "--json" => json_out = true,
            "--arena" => arena_dir = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--base" => base_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--delta" | "--in" => {
                delta_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?));
            }
            "--parent-snap-id" | "--parent" => {
                let raw = next_val(flag, inline, &mut iter)?;
                parent_snap_id = raw
                    .parse::<u64>()
                    .map_err(|_| format!("cow3 import-delta: invalid --parent '{raw}'"))?;
            }
            "--key-file" => key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--desc-out" => desc_out = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--arena-rel" => arena_rel = Some(next_val(flag, inline, &mut iter)?),
            other => return Err(format!("cow3 import-delta: unknown flag '{other}'")),
        }
    }

    let arena_dir = arena_dir.ok_or_else(|| "cow3 import-delta: --arena is required".to_string())?;
    let delta_path =
        delta_path.ok_or_else(|| "cow3 import-delta: --delta is required".to_string())?;
    let key = load_opt_key(key_file.as_deref())?;
    let mut arena = if let Some(ref bp) = base_path {
        Cow3Arena::open_rw_blocking(&arena_dir, bp, None, key.as_ref())?
    } else {
        Cow3Arena::open_meta_rw_blocking(&arena_dir, None, key.as_ref())?
    };
    let stats = arena.import_delta(&delta_path, parent_snap_id)?;
    if let Some(ref dp) = desc_out {
        let rel = arena_rel.as_deref().unwrap_or("");
        if let Err(e) = arena.write_descriptor(dp, stats.snap_id, rel) {
            let _ = arena.delete_snapshot(stats.snap_id);
            return Err(e);
        }
    }
    if json_out {
        println!(
            "{{\"format\":\"KC3DLT01\",\"snap_id\":{},\"parent_snap_id\":{},\"disk_bytes\":{},\"extent_count\":{},\"data_blocks\":{},\"tombstone_blocks\":{},\"base_sha256\":{},\"stream_sha256\":{}}}",
            stats.snap_id,
            stats.parent_snap_id,
            stats.disk_bytes,
            stats.extent_count,
            stats.data_blocks,
            stats.tombstone_blocks,
            json_escape(&sha256_hex(&stats.base_sha256)),
            json_escape(&sha256_hex(&stats.stream_sha256)),
        );
    } else {
        println!(
            "snap_id={} parent_snap_id={} extents={} data_blocks={} tombstones={} sha256={}",
            stats.snap_id,
            stats.parent_snap_id,
            stats.extent_count,
            stats.data_blocks,
            stats.tombstone_blocks,
            sha256_hex(&stats.stream_sha256),
        );
    }
    Ok(())
}
