#![allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use kido_vmm::cow_io::{IsolationProfile, COW_BLOCK_SIZE_USIZE};
use kido_vmm::cow3::{Cow3Arena, Cow3Config, Cow3Disk, DirtyBlock};
use kido_vmm::crypto::read_urandom_seed;

#[derive(Clone, Copy)]
struct Rng64(u64);

impl Rng64 {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    #[inline]
    fn range(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound.max(1)
    }
}

fn fill_pseudo(buf: &mut [u8], seed: u64) {
    let mut r = Rng64::new(seed);
    for chunk in buf.chunks_exact_mut(8) {
        chunk.copy_from_slice(&r.next_u64().to_le_bytes());
    }
}

fn percentile_us(sorted_ns: &[u64], pct: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ns.len() - 1) as f64) * pct).round() as usize;
    sorted_ns[idx.min(sorted_ns.len() - 1)] as f64 / 1000.0
}

fn create_base_disk(path: &Path, size_bytes: u64) -> Result<(), String> {
    let mut f = File::create(path).map_err(|e| format!("create base disk: {e}"))?;
    // Populate first 16 MiB with real data so base-fallthrough reads exercise real storage,
    // and sparse-extend the remainder up to `size_bytes` for large-blob capacity.
    let seed_bytes = size_bytes.min(16 * 1024 * 1024) as usize;
    let mut buf = vec![0u8; 1024 * 1024];
    let mut written = 0usize;
    while written < seed_bytes {
        let n = (seed_bytes - written).min(buf.len());
        fill_pseudo(&mut buf[..n], 0x51a7_0000 + written as u64);
        f.write_all(&buf[..n])
            .map_err(|e| format!("write base disk: {e}"))?;
        written += n;
    }
    f.set_len(size_bytes)
        .map_err(|e| format!("extend base disk: {e}"))?;
    f.sync_all().map_err(|e| format!("sync base disk: {e}"))?;
    Ok(())
}

fn measure_rand_reads_4k(
    arena: &mut Cow3Arena,
    snap_id: u64,
    max_blk: u64,
    count: usize,
    seed: u64,
    cold_cache: bool,
) -> (f64, f64, f64) {
    if cold_cache {
        arena.clear_radix_cache();
    }
    let mut rng = Rng64::new(seed);
    let mut buf = [0u8; COW_BLOCK_SIZE_USIZE];
    let mut lat_ns = Vec::with_capacity(count);
    let t_all = Instant::now();
    for _ in 0..count {
        let blk = rng.range(max_blk);
        let t0 = Instant::now();
        arena
            .read_snapshot_range(snap_id, blk * 4096, &mut buf)
            .expect("read_snapshot_range");
        lat_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let total_s = t_all.elapsed().as_secs_f64().max(1e-9);
    lat_ns.sort_unstable();
    let p50 = percentile_us(&lat_ns, 0.50);
    let p99 = percentile_us(&lat_ns, 0.99);
    let iops = (count as f64) / total_s;
    (p50, p99, iops)
}

fn bench_small_file_hell(
    root: &Path,
    base: &Path,
    name: &str,
    base_cfg: &Cow3Config,
    is_sd: bool,
) -> String {
    let arena_dir = root.join(format!("sf-{name}"));
    let _ = fs::remove_dir_all(&arena_dir);
    let mut cfg = base_cfg.clone();
    cfg.sync_on_commit = true;
    let arena = Cow3Arena::create(&arena_dir, base, cfg, None).expect("create sf arena");
    let mut disk = Cow3Disk::from_arena(arena, None, false).expect("open sf disk");
    let mut rng = Rng64::new(0x1111_2222);

    // 1. npm_install: scattered 4K-16K small files across 32 MiB namespace.
    let npm_commits = if is_sd { 2 } else { 4 };
    let npm_files_per_commit = if is_sd { 128 } else { 256 };
    let mut npm_logical = 0u64;
    let mut page = [0u8; 4096];
    disk.arena().reset_io_counters();
    let t_npm = Instant::now();
    for c in 0..npm_commits {
        for f in 0..npm_files_per_commit {
            let blks = 1 + (rng.next_u64() % 4); // 4..16 KiB file
            let base_blk = rng.range(8192 - 4);
            for b in 0..blks {
                fill_pseudo(&mut page, (c as u64) << 32 | (f as u64) << 8 | b);
                disk.write_at((base_blk + b) * 4096, &page).unwrap();
                npm_logical += 4096;
            }
        }
        disk.commit_snapshot().unwrap();
    }
    let npm_ms = t_npm.elapsed().as_secs_f64() * 1000.0;
    let npm_phys = disk.arena().total_phys_bytes_written();
    let npm_waf = npm_phys as f64 / npm_logical.max(1) as f64;

    // 2. cargo_build: incremental 8K..64K object artifacts + small metadata updates.
    let cargo_commits = if is_sd { 2 } else { 4 };
    let cargo_objs = if is_sd { 64 } else { 128 };
    let mut cargo_logical = 0u64;
    disk.arena().reset_io_counters();
    let t_cargo = Instant::now();
    for c in 0..cargo_commits {
        for o in 0..cargo_objs {
            let blks = 2 + (rng.next_u64() % 15); // 8..64 KiB
            let base_blk = 8192 + rng.range(16384 - 16);
            for b in 0..blks {
                fill_pseudo(&mut page, 0xca00_0000 ^ ((c as u64) << 24) ^ ((o as u64) << 8) ^ b);
                disk.write_at((base_blk + b) * 4096, &page).unwrap();
                cargo_logical += 4096;
            }
        }
        disk.commit_snapshot().unwrap();
    }
    let cargo_ms = t_cargo.elapsed().as_secs_f64() * 1000.0;
    let cargo_phys = disk.arena().total_phys_bytes_written();
    let cargo_waf = cargo_phys as f64 / cargo_logical.max(1) as f64;

    // 3. git_branch_checkout: sparse 4K-8K overwrites across working tree + branch switches.
    let git_commits = if is_sd { 10 } else { 20 };
    let mut git_logical = 0u64;
    let branch_base = disk.active_snap_id();
    disk.arena().reset_io_counters();
    let t_git = Instant::now();
    for g in 0..git_commits {
        if g == git_commits / 2 {
            disk.checkout_snapshot(branch_base).unwrap();
        }
        for k in 0..32u64 {
            let blk = rng.range(16384);
            fill_pseudo(&mut page, 0x9170_0000 ^ ((g as u64) << 12) ^ k);
            disk.write_at(blk * 4096, &page).unwrap();
            git_logical += 4096;
        }
        disk.commit_snapshot().unwrap();
    }
    let git_ms = t_git.elapsed().as_secs_f64() * 1000.0;
    let git_phys = disk.arena().total_phys_bytes_written();
    let git_waf = git_phys as f64 / git_logical.max(1) as f64;

    // 4. sqlite_4k_txns: random 4 KiB page transactions with durable commit (worst-case WAF).
    let sql_txns = if is_sd { 40 } else { 150 };
    let mut sql_logical = 0u64;
    disk.arena().reset_io_counters();
    let t_sql = Instant::now();
    for tx in 0..sql_txns {
        for p in 0..4u64 {
            let blk = rng.range(24576);
            fill_pseudo(&mut page, 0x5917_0000 ^ ((tx as u64) << 8) ^ p);
            disk.write_at(blk * 4096, &page).unwrap();
            sql_logical += 4096;
        }
        disk.commit_snapshot().unwrap();
    }
    let sql_ms = t_sql.elapsed().as_secs_f64() * 1000.0;
    let sql_phys = disk.arena().total_phys_bytes_written();
    let sql_waf = sql_phys as f64 / sql_logical.max(1) as f64;

    // 5. Small-file 4 KiB random reads (warm and cold radix cache).
    let head = disk.active_snap_id();
    let rd_cnt = if is_sd { 1000 } else { 4000 };
    let (warm_p50, warm_p99, warm_iops) =
        measure_rand_reads_4k(disk.arena_mut(), head, 24576, rd_cnt, 0xabcd, false);
    let (cold_p50, cold_p99, cold_iops) =
        measure_rand_reads_4k(disk.arena_mut(), head, 24576, rd_cnt / 2, 0xdcba, true);
    let total_mib = disk.arena().total_segment_bytes().unwrap_or(0) as f64 / (1024.0 * 1024.0);
    drop(disk);
    let _ = fs::remove_dir_all(&arena_dir);

    format!(
        "{{\"npm_ms\":{npm_ms:.2},\"npm_waf\":{npm_waf:.2},\"cargo_ms\":{cargo_ms:.2},\"cargo_waf\":{cargo_waf:.2},\"git_ms\":{git_ms:.2},\"git_waf\":{git_waf:.2},\"sqlite_ms\":{sql_ms:.2},\"sqlite_waf\":{sql_waf:.2},\"rand_rd_warm_p50_us\":{warm_p50:.2},\"rand_rd_warm_p99_us\":{warm_p99:.2},\"rand_rd_warm_iops\":{warm_iops:.0},\"rand_rd_cold_p50_us\":{cold_p50:.2},\"rand_rd_cold_p99_us\":{cold_p99:.2},\"rand_rd_cold_iops\":{cold_iops:.0},\"arena_mib\":{total_mib:.2}}}"
    )
}

fn bench_large_blob(
    root: &Path,
    base: &Path,
    name: &str,
    base_cfg: &Cow3Config,
    blob_mib: u64,
    is_sd: bool,
) -> String {
    let arena_dir = root.join(format!("blob-{name}"));
    let _ = fs::remove_dir_all(&arena_dir);
    let mut cfg = base_cfg.clone();
    cfg.sync_on_commit = true;
    cfg.ram_budget = 64 * 1024 * 1024;
    let arena = Cow3Arena::create(&arena_dir, base, cfg, None).expect("create blob arena");
    let mut disk = Cow3Disk::from_arena(arena, None, false).expect("open blob disk");

    // Stream blob in 32 MiB commit chunks (simulating large dataset/model write into volume).
    let chunk_mib = 32u64.min(blob_mib);
    let chunk_bytes = (chunk_mib * 1024 * 1024) as usize;
    let mut io_buf = vec![0u8; 1024 * 1024];
    fill_pseudo(&mut io_buf, 0x0b10_b001);

    let total_bytes = blob_mib * 1024 * 1024;
    disk.arena().reset_io_counters();
    let t_w = Instant::now();
    let mut off = 0u64;
    while off < total_bytes {
        let mut sub = 0usize;
        while sub < chunk_bytes && off < total_bytes {
            let n = io_buf.len().min((total_bytes - off) as usize);
            disk.write_at(off, &io_buf[..n]).unwrap();
            off += n as u64;
            sub += n;
        }
        disk.commit_snapshot().unwrap();
    }
    let w_s = t_w.elapsed().as_secs_f64().max(1e-9);
    let seq_w_mibs = (blob_mib as f64) / w_s;
    let seq_w_waf = disk.arena().total_phys_bytes_written() as f64 / total_bytes as f64;

    // Sequential read of the full blob in 1 MiB coalesced calls.
    let head = disk.active_snap_id();
    let t_r = Instant::now();
    let mut r_off = 0u64;
    let mut checksum = 0u64;
    while r_off < total_bytes {
        let n = io_buf.len().min((total_bytes - r_off) as usize);
        disk.arena_mut()
            .read_snapshot_range(head, r_off, &mut io_buf[..n])
            .unwrap();
        checksum ^= u64::from_le_bytes(io_buf[0..8].try_into().unwrap());
        r_off += n as u64;
    }
    let r_s = t_r.elapsed().as_secs_f64().max(1e-9);
    let seq_r_mibs = (blob_mib as f64) / r_s;
    std::hint::black_box(checksum);

    // Random 4 KiB reads across the full blob.
    let total_blks = total_bytes / 4096;
    let rd_cnt = if is_sd { 1000 } else { 3000 };
    let (rr_p50, rr_p99, rr_iops) =
        measure_rand_reads_4k(disk.arena_mut(), head, total_blks, rd_cnt, 0xfeed_face, false);

    // Random 4 KiB overwrites scattered across the large blob + durable commit.
    let rw_cnt = if is_sd { 128u64 } else { 512u64 };
    let mut rng = Rng64::new(0xdead_beef);
    let mut page = [0u8; 4096];
    fill_pseudo(&mut page, 0x4242);
    disk.arena().reset_io_counters();
    let t_rw = Instant::now();
    for _ in 0..rw_cnt {
        let blk = rng.range(total_blks);
        disk.write_at(blk * 4096, &page).unwrap();
    }
    disk.commit_snapshot().unwrap();
    let rw_ms = t_rw.elapsed().as_secs_f64() * 1000.0;
    let rw_waf = disk.arena().total_phys_bytes_written() as f64 / (rw_cnt * 4096) as f64;

    drop(disk);
    let _ = fs::remove_dir_all(&arena_dir);
    format!(
        "{{\"blob_mib\":{blob_mib},\"seq_w_mibs\":{seq_w_mibs:.1},\"seq_w_waf\":{seq_w_waf:.3},\"seq_r_mibs\":{seq_r_mibs:.1},\"rand_r_p50_us\":{rr_p50:.2},\"rand_r_p99_us\":{rr_p99:.2},\"rand_r_iops\":{rr_iops:.0},\"rand_w_4k_ms\":{rw_ms:.2},\"rand_w_4k_waf\":{rw_waf:.2}}}"
    )
}

fn bench_mixed(
    root: &Path,
    base: &Path,
    name: &str,
    base_cfg: &Cow3Config,
    is_sd: bool,
) -> String {
    let arena_dir = root.join(format!("mix-{name}"));
    let _ = fs::remove_dir_all(&arena_dir);
    let mut cfg = base_cfg.clone();
    cfg.sync_on_commit = true;
    let arena = Cow3Arena::create(&arena_dir, base, cfg, None).expect("create mix arena");
    let mut disk = Cow3Disk::from_arena(arena, None, false).expect("open mix disk");

    // 50% large sequential blob + 50% scattered 4K-16K small files across 4 commits.
    let rounds = 4u64;
    let blob_per_round_mib = if is_sd { 4u64 } else { 16u64 };
    let small_per_round_mib = blob_per_round_mib;
    let mut big_buf = vec![0u8; 1024 * 1024];
    fill_pseudo(&mut big_buf, 0x7777);
    let mut small_page = [0u8; 4096];
    let mut rng = Rng64::new(0x5555_aaaa);
    let mut logical_total = 0u64;

    disk.arena().reset_io_counters();
    let t0 = Instant::now();
    for r in 0..rounds {
        // Large blob half at upper region [64 MiB ..).
        let blob_base = 64 * 1024 * 1024 + r * blob_per_round_mib * 1024 * 1024;
        for m in 0..blob_per_round_mib {
            disk.write_at(blob_base + m * 1024 * 1024, &big_buf).unwrap();
            logical_total += 1024 * 1024;
        }
        // Small-file half scattered across lower [0 .. 64 MiB).
        let small_blks = (small_per_round_mib * 1024 * 1024) / 4096;
        let mut done = 0u64;
        while done < small_blks {
            let run = (1 + (rng.next_u64() % 4)).min(small_blks - done);
            let start_blk = rng.range(16384 - 4);
            for b in 0..run {
                fill_pseudo(&mut small_page, (r << 20) ^ (done + b));
                disk.write_at((start_blk + b) * 4096, &small_page).unwrap();
            }
            done += run;
            logical_total += run * 4096;
        }
        disk.commit_snapshot().unwrap();
    }
    let write_s = t0.elapsed().as_secs_f64().max(1e-9);
    let write_mibs = (logical_total as f64 / (1024.0 * 1024.0)) / write_s;
    let waf = disk.arena().total_phys_bytes_written() as f64 / logical_total as f64;

    let head = disk.active_snap_id();
    let rd_cnt = if is_sd { 1000 } else { 3000 };
    let (p50, p99, iops) =
        measure_rand_reads_4k(disk.arena_mut(), head, 16384, rd_cnt, 0x9999, false);

    let seq_bytes = rounds * blob_per_round_mib * 1024 * 1024;
    let t_sr = Instant::now();
    let mut off = 64 * 1024 * 1024;
    let end = off + seq_bytes;
    while off < end {
        let n = big_buf.len().min((end - off) as usize);
        disk.arena_mut()
            .read_snapshot_range(head, off, &mut big_buf[..n])
            .unwrap();
        off += n as u64;
    }
    let seq_r_mibs = (seq_bytes as f64 / (1024.0 * 1024.0)) / t_sr.elapsed().as_secs_f64().max(1e-9);

    drop(disk);
    let _ = fs::remove_dir_all(&arena_dir);
    format!(
        "{{\"logical_mib\":{:.1},\"write_mibs\":{write_mibs:.1},\"waf\":{waf:.2},\"rand_r_p50_us\":{p50:.2},\"rand_r_p99_us\":{p99:.2},\"rand_r_iops\":{iops:.0},\"seq_r_mibs\":{seq_r_mibs:.1}}}",
        logical_total as f64 / (1024.0 * 1024.0)
    )
}

fn bench_depth_and_gc(
    root: &Path,
    base: &Path,
    name: &str,
    base_cfg: &Cow3Config,
    is_sd: bool,
) -> String {
    let arena_dir = root.join(format!("depth-{name}"));
    let _ = fs::remove_dir_all(&arena_dir);
    let mut cfg = base_cfg.clone();
    cfg.segment_max_bytes = 4 * 1024 * 1024; // 4 MiB segments to exercise multi-segment FD LRU
    cfg.fd_lru_cap = 16;
    cfg.radix_cache_entries = 1024;
    cfg.gc_live_ratio_pct = 65;
    cfg.gc_grace_epochs = 0;
    // Use unsynced batch commits during 1000-depth chain build to avoid 2000 fsyncs on SD,
    // syncing explicitly at measured checkpoints 1, 10, 100, 1000.
    cfg.sync_on_commit = false;

    let arena = Cow3Arena::create(&arena_dir, base, cfg, None).expect("create depth arena");
    let mut disk = Cow3Disk::from_arena(arena, None, false).expect("open depth disk");

    let mut snap_ids = Vec::with_capacity(1000);
    let mut rng = Rng64::new(0x3141_5926);
    let mut page = [0u8; 4096];
    let rd_cnt = if is_sd { 800 } else { 2000 };
    let mut depth_json = Vec::new();
    let mut d1_p50 = 0.0f64;
    let mut d1000_p50 = 0.0f64;

    for depth in 1..=1000u64 {
        for k in 0..4u64 {
            let blk = rng.range(16384);
            fill_pseudo(&mut page, (depth << 8) | k);
            disk.write_at(blk * 4096, &page).unwrap();
        }
        let sid = disk.commit_snapshot().unwrap();
        snap_ids.push(sid);

        if matches!(depth, 1 | 10 | 100 | 1000) {
            let (warm_p50, warm_p99, warm_iops) =
                measure_rand_reads_4k(disk.arena_mut(), sid, 16384, rd_cnt, 0x1000 + depth, false);
            let (cold_p50, cold_p99, cold_iops) = measure_rand_reads_4k(
                disk.arena_mut(),
                sid,
                16384,
                rd_cnt / 2,
                0x2000 + depth,
                true,
            );
            if depth == 1 {
                d1_p50 = warm_p50;
            } else if depth == 1000 {
                d1000_p50 = warm_p50;
            }
            let open_fds = disk.arena().open_ro_fd_count();
            let radix_kib = disk.arena().radix_cache_ram_bytes() as f64 / 1024.0;
            let arena_mib =
                disk.arena().total_segment_bytes().unwrap_or(0) as f64 / (1024.0 * 1024.0);
            depth_json.push(format!(
                "\"d{depth}\":{{\"warm_p50_us\":{warm_p50:.2},\"warm_p99_us\":{warm_p99:.2},\"warm_iops\":{warm_iops:.0},\"cold_p50_us\":{cold_p50:.2},\"cold_p99_us\":{cold_p99:.2},\"cold_iops\":{cold_iops:.0},\"open_ro_fds\":{open_fds},\"radix_kib\":{radix_kib:.1},\"arena_mib\":{arena_mib:.2}}}"
            ));
        }
    }

    let delta_pct = if d1_p50 > 0.0 {
        ((d1000_p50 - d1_p50) / d1_p50) * 100.0
    } else {
        0.0
    };

    // Delete 50% of intermediate snapshots (all 500 odd depths S1, S3, ..., S999).
    let mut del_ns = Vec::with_capacity(500);
    for &sid in snap_ids.iter().step_by(2) {
        let t0 = Instant::now();
        disk.arena_mut().delete_snapshot(sid).unwrap();
        del_ns.push(t0.elapsed().as_nanos() as u64);
    }
    del_ns.sort_unstable();
    let del_p50_us = percentile_us(&del_ns, 0.50);
    let del_p99_us = percentile_us(&del_ns, 0.99);
    let del_max_us = *del_ns.last().unwrap_or(&0) as f64 / 1000.0;

    // Verify reads at S1000 after deleting 500 odd ancestors.
    let (post_del_p50, post_del_p99, _) =
        measure_rand_reads_4k(disk.arena_mut(), snap_ids[999], 16384, rd_cnt, 0x3333, false);

    // Run live GC on abandoned divergent branches (50% deleted) to measure real space reclamation
    // and foreground 4 KiB read tail impact.
    let mut gc_dir = root.join(format!("gcrec-{name}"));
    let _ = fs::remove_dir_all(&gc_dir);
    let mut gcfg = base_cfg.clone();
    gcfg.segment_max_bytes = 4 * 1024 * 1024;
    gcfg.gc_live_ratio_pct = 65;
    gcfg.gc_grace_epochs = 0;
    gcfg.sync_on_commit = false;
    let g_arena = Cow3Arena::create(&gc_dir, base, gcfg, None).expect("create gcrec arena");
    let mut g_disk = Cow3Disk::from_arena(g_arena, None, false).expect("open gcrec disk");
    let branch_mib = if is_sd { 2u64 } else { 4u64 };
    let mut blk_buf = vec![0u8; 1024 * 1024];
    let mut live_branches = Vec::new();
    let mut dead_branches = Vec::new();
    for b in 0..8u64 {
        g_disk.checkout_snapshot(0).unwrap();
        fill_pseudo(&mut blk_buf, 0x9c00_0000 + b);
        for m in 0..branch_mib {
            g_disk
                .write_at((b * branch_mib + m) * 1024 * 1024, &blk_buf)
                .unwrap();
        }
        let sid = g_disk.commit_snapshot().unwrap();
        if b % 2 == 0 {
            live_branches.push(sid);
        } else {
            dead_branches.push(sid);
        }
    }
    let gc_before = g_disk.arena().total_segment_bytes().unwrap_or(0);
    g_disk.checkout_snapshot(live_branches[0]).unwrap();
    for sid in dead_branches {
        g_disk.delete_snapshot(sid).unwrap();
    }
    let (fg_pre_p50, fg_pre_p99, _) = measure_rand_reads_4k(
        g_disk.arena_mut(),
        live_branches[0],
        (branch_mib * 1024 * 1024) / 4096,
        rd_cnt / 2,
        0x4444,
        false,
    );
    let t_gc = Instant::now();
    let gc = g_disk.run_gc().unwrap();
    let gc_ms = t_gc.elapsed().as_secs_f64() * 1000.0;
    let gc_after = g_disk.arena().total_segment_bytes().unwrap_or(0);
    let reclaimed_pct = if gc_before > 0 {
        (gc_before.saturating_sub(gc_after) as f64 / gc_before as f64) * 100.0
    } else {
        0.0
    };
    let (fg_post_p50, fg_post_p99, _) = measure_rand_reads_4k(
        g_disk.arena_mut(),
        live_branches[0],
        (branch_mib * 1024 * 1024) / 4096,
        rd_cnt / 2,
        0x4445,
        false,
    );
    drop(g_disk);
    let _ = fs::remove_dir_all(&gc_dir);
    gc_dir.clear();

    // 1,000-branch fanout off S1000 (each mutating 1 block).
    let mut one_dirty = BTreeMap::new();
    one_dirty.insert(100u64, DirtyBlock::Data(Box::new([0x55u8; 4096])));
    let t_fan = Instant::now();
    for _ in 0..1000 {
        let _ = disk
            .arena_mut()
            .commit_dirty_blocks(snap_ids[999], &one_dirty)
            .unwrap();
    }
    let fan_ms = t_fan.elapsed().as_secs_f64() * 1000.0;
    let fan_fds = disk.arena().open_ro_fd_count();
    let fan_radix_kib = disk.arena().radix_cache_ram_bytes() as f64 / 1024.0;

    drop(disk);
    let _ = fs::remove_dir_all(&arena_dir);
    format!(
        "{{{depth_entries},\"d1000_vs_d1_delta_pct\":{delta_pct:.1},\"del500_p50_us\":{del_p50_us:.1},\"del500_p99_us\":{del_p99_us:.1},\"del500_max_us\":{del_max_us:.1},\"post_del_p50_us\":{post_del_p50:.2},\"post_del_p99_us\":{post_del_p99:.2},\"gc_ms\":{gc_ms:.2},\"gc_visited_nodes\":{},\"gc_compacted\":{},\"gc_unlinked\":{},\"gc_before_mib\":{:.2},\"gc_after_mib\":{:.2},\"gc_reclaimed_pct\":{reclaimed_pct:.1},\"gc_fg_pre_p50_us\":{fg_pre_p50:.2},\"gc_fg_pre_p99_us\":{fg_pre_p99:.2},\"gc_fg_post_p50_us\":{fg_post_p50:.2},\"gc_fg_post_p99_us\":{fg_post_p99:.2},\"fanout1000_ms\":{fan_ms:.2},\"fanout1000_fds\":{fan_fds},\"fanout1000_radix_kib\":{fan_radix_kib:.1}}}",
        gc.visited_radix_nodes,
        gc.segments_compacted,
        gc.segments_unlinked,
        gc_before as f64 / (1024.0 * 1024.0),
        gc_after as f64 / (1024.0 * 1024.0),
        depth_entries = depth_json.join(",")
    )
}

fn bench_strict_isolation(root: &Path, base: &Path, is_sd: bool) -> String {
    let size_mib = if is_sd { 32u64 } else { 64u64 };
    let total_bytes = size_mib * 1024 * 1024;
    let mut io_buf = vec![0u8; 1024 * 1024];
    fill_pseudo(&mut io_buf, 0x5ec0_1234);

    let mut run_one = |label: &str, base_cfg: Cow3Config, iso: IsolationProfile| -> (f64, f64, f64, f64) {
        let arena_dir = root.join(format!("iso-{label}"));
        let _ = fs::remove_dir_all(&arena_dir);
        let mut cfg = base_cfg;
        cfg.isolation = iso;
        cfg.dedup_offline = false;
        cfg.sync_on_commit = true;
        let key = if iso == IsolationProfile::Strict {
            Some(read_urandom_seed().unwrap())
        } else {
            None
        };
        let arena = Cow3Arena::create(&arena_dir, base, cfg, key).expect("create iso arena");
        let mut disk = Cow3Disk::from_arena(arena, None, false).expect("open iso disk");

        let t_w = Instant::now();
        for m in 0..size_mib {
            disk.write_at(m * 1024 * 1024, &io_buf).unwrap();
        }
        let sid = disk.commit_snapshot().unwrap();
        let w_mibs = (size_mib as f64) / t_w.elapsed().as_secs_f64().max(1e-9);

        let t_r = Instant::now();
        for m in 0..size_mib {
            disk.arena_mut()
                .read_snapshot_range(sid, m * 1024 * 1024, &mut io_buf)
                .unwrap();
        }
        let r_mibs = (size_mib as f64) / t_r.elapsed().as_secs_f64().max(1e-9);

        let rd_cnt = if is_sd { 500 } else { 2000 };
        let (p50, p99, _) = measure_rand_reads_4k(
            disk.arena_mut(),
            sid,
            total_bytes / 4096,
            rd_cnt,
            0x7007,
            false,
        );
        drop(disk);
        let _ = fs::remove_dir_all(&arena_dir);
        (w_mibs, r_mibs, p50, p99)
    };

    let (sw, sr, sp50, sp99) = run_one("std-4k", Cow3Config::layout_4k(), IsolationProfile::Standard);
    let (tw, tr, tp50, tp99) = run_one("strict-4k", Cow3Config::layout_4k(), IsolationProfile::Strict);
    let (tw256, tr256, tp50_256, tp99_256) =
        run_one("strict-256k", Cow3Config::layout_256k_naive(), IsolationProfile::Strict);

    // Cross-tenant zero-oracle check: two independent strict tenant arenas writing identical data
    // produce distinct ciphertexts on disk and zero shared cache/dedup timing advantage.
    let t_dir_a = root.join("iso-tenant-a");
    let t_dir_b = root.join("iso-tenant-b");
    let _ = fs::remove_dir_all(&t_dir_a);
    let _ = fs::remove_dir_all(&t_dir_b);
    let mut tcfg = Cow3Config::layout_4k();
    tcfg.isolation = IsolationProfile::Strict;
    tcfg.dedup_offline = false;
    tcfg.sync_on_commit = true;
    let key_a = read_urandom_seed().unwrap();
    let key_b = read_urandom_seed().unwrap();
    let mut disk_a =
        Cow3Disk::from_arena(Cow3Arena::create(&t_dir_a, base, tcfg.clone(), Some(key_a)).unwrap(), None, false).unwrap();
    let mut disk_b =
        Cow3Disk::from_arena(Cow3Arena::create(&t_dir_b, base, tcfg, Some(key_b)).unwrap(), None, false).unwrap();
    let t_a = Instant::now();
    disk_a.write_at(0, &io_buf).unwrap();
    disk_a.commit_snapshot().unwrap();
    let a_ms = t_a.elapsed().as_secs_f64() * 1000.0;
    let t_b = Instant::now();
    disk_b.write_at(0, &io_buf).unwrap();
    disk_b.commit_snapshot().unwrap();
    let b_ms = t_b.elapsed().as_secs_f64() * 1000.0;
    drop(disk_a);
    drop(disk_b);
    let seg_a = fs::read(t_dir_a.join("segs/seg-00000001.kc3")).unwrap();
    let seg_b = fs::read(t_dir_b.join("segs/seg-00000001.kc3")).unwrap();
    let ciphertexts_distinct = seg_a[4096..] != seg_b[4096..];
    let _ = fs::remove_dir_all(&t_dir_a);
    let _ = fs::remove_dir_all(&t_dir_b);

    format!(
        "{{\"mib\":{size_mib},\"standard_4k\":{{\"seq_w_mibs\":{sw:.1},\"seq_r_mibs\":{sr:.1},\"rand_r_p50_us\":{sp50:.2},\"rand_r_p99_us\":{sp99:.2}}},\"strict_4k_aes256_xts\":{{\"seq_w_mibs\":{tw:.1},\"seq_r_mibs\":{tr:.1},\"rand_r_p50_us\":{tp50:.2},\"rand_r_p99_us\":{tp99:.2}}},\"strict_256k_aes256_xts\":{{\"seq_w_mibs\":{tw256:.1},\"seq_r_mibs\":{tr256:.1},\"rand_r_p50_us\":{tp50_256:.2},\"rand_r_p99_us\":{tp99_256:.2}}},\"two_tenant_distinct_ct\":{ciphertexts_distinct},\"tenant_a_1m_ms\":{a_ms:.2},\"tenant_b_1m_ms\":{b_ms:.2}}}"
    )
}

fn main() {
    let mut dir = std::env::temp_dir().join("kido-cow3-bench");
    let mut is_sd = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dir" => dir = PathBuf::from(args.next().expect("missing --dir value")),
            "--mode" => {
                let m = args.next().expect("missing --mode value");
                is_sd = m == "sd";
            }
            other => {
                eprintln!("unknown arg '{other}' (use --dir PATH --mode nvme|sd)");
                std::process::exit(2);
            }
        }
    }

    fs::create_dir_all(&dir).expect("create bench dir");
    let blob_mib: u64 = if is_sd { 256 } else { 1024 };
    let base_bytes: u64 = (blob_mib + 128) * 1024 * 1024;
    let base_path = dir.join("base.img");
    create_base_disk(&base_path, base_bytes).expect("create base disk");

    let layouts: [(&str, Cow3Config); 4] = [
        ("4k", Cow3Config::layout_4k()),
        ("64k-sub4k", Cow3Config::layout_64k_sub4k()),
        ("64k-naive", Cow3Config::layout_64k_naive()),
        ("256k-naive", Cow3Config::layout_256k_naive()),
    ];

    let mut layout_entries = Vec::new();
    for (name, cfg) in &layouts {
        let sf = bench_small_file_hell(&dir, &base_path, name, cfg, is_sd);
        let lb = bench_large_blob(&dir, &base_path, name, cfg, blob_mib, is_sd);
        let mx = bench_mixed(&dir, &base_path, name, cfg, is_sd);
        let dp = bench_depth_and_gc(&dir, &base_path, name, cfg, is_sd);
        layout_entries.push(format!(
            "\"{name}\":{{\"small_file\":{sf},\"large_blob\":{lb},\"mixed\":{mx},\"depth_gc\":{dp}}}"
        ));
    }
    let iso = bench_strict_isolation(&dir, &base_path, is_sd);
    let _ = fs::remove_file(&base_path);

    let mode_str = if is_sd { "sd" } else { "nvme" };
    println!(
        "{{\"mode\":\"{mode_str}\",\"os\":\"{}\",\"arch\":\"{}\",\"layouts\":{{{}}},\"isolation\":{iso}}}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        layout_entries.join(",")
    );
}
