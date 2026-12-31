#![allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]

//! Empirical profiling benchmark for `kido_vmm::snapshot_codec`.
//!
//! Measures on real hardware:
//! 1. Zero-page scan throughput (legacy 8B `chunks_exact(8)` vs 64B scalar vs ARM64 NEON 64B/256B)
//!    across small buffers (16B..1KiB), 4 KiB / 16 KiB pages, and 4 GiB realistic RAM.
//! 2. 4 GiB realistic guest RAM (1.34 GiB active + 2.66 GiB zero pages):
//!    - Chunk-size sweep (`1 MiB`, `2 MiB`, `4 MiB`)
//!    - Thread-scaling sweep (`1`, `2`, `4`, `6`, `8`, `12` threads)
//!    - Head-to-head comparison against raw uncompressed sparse `ram.bin` save & restore.

use std::fs::{self, DirBuilder, OpenOptions};
use std::hint::black_box;
use std::os::unix::fs::{DirBuilderExt, FileExt};
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use kido_vmm::snapshot_codec::parallel::{
    archive_ram_file, decode_file_to_ram_slice, encode_ram_slice_to_file, extract_ram_file,
};
use kido_vmm::snapshot_codec::policy::{
    HardwareProfile, SnapshotCodecMode, SnapshotCodecPolicy, TransferTarget,
};
use kido_vmm::snapshot_codec::zero_scan::{active_scanner, is_all_zero, is_all_zero_scalar};

#[inline(never)]
fn legacy_page_is_all_zero(slice: &[u8]) -> bool {
    let mut chunks = slice.chunks_exact(8);
    if chunks.any(|c| u64::from_ne_bytes(c.try_into().unwrap()) != 0) {
        return false;
    }
    chunks.remainder().iter().all(|&b| b == 0)
}

struct XorShift64(u64);

impl XorShift64 {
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
}

/// Builds a realistic 4 GiB guest RAM working set (~1.34 GiB active + ~2.66 GiB zero),
/// mirroring real macOS/Linux VM physical memory layout (contiguous kernel/text/pagecache
/// spans, sparse heap/slab pages, incompressible random/encrypted spans, and large untouched
/// zero memory regions):
/// - 960 MiB compressible kernel/struct/pagecache spans (in 4 MiB-16 MiB regions)
/// - 256 MiB sparse slab/heap pages (1-2 cache lines active per page, mixed with zero pages)
/// - 156 MiB incompressible random/encrypted spans
/// - 2,724 MiB all-zero untouched pages
fn build_realistic_4gib_ram(ram_bytes: usize, page_size: usize) -> Vec<u8> {
    let mut ram = vec![0u8; ram_bytes];
    let mut rng = XorShift64::new(0x2026_1231_9876_5432);

    let comp_bytes = (960 * 1024 * 1024usize).min(ram_bytes / 4);
    let sparse_bytes = (256 * 1024 * 1024usize).min(ram_bytes / 12);
    let rand_bytes = (156 * 1024 * 1024usize).min(ram_bytes / 20);

    // 1. Kernel + page cache compressible region starting at offset 0 (contiguous 960 MiB).
    for (p, page) in ram[0..comp_bytes].chunks_exact_mut(page_size).enumerate() {
        for (i, w) in page.chunks_exact_mut(8).enumerate() {
            let v = match i & 7 {
                0 => 0xffff_8000_0000_0000u64 | ((p as u64) << 12),
                1 => 0x0000_0000_0000_0400u64 | ((i as u64) & 0xff),
                2 | 3 => 0x2020_6b69_646f_766du64,
                _ => 0,
            };
            w.copy_from_slice(&v.to_le_bytes());
        }
    }

    // 2. Sparse heap/slab region (512 MiB span where every alternate page is active -> 256 MiB active).
    let sparse_start = comp_bytes + (256 * 1024 * 1024).min(ram_bytes.saturating_sub(comp_bytes));
    let sparse_span = (sparse_bytes * 2).min(ram_bytes.saturating_sub(sparse_start));
    for (p, page) in ram[sparse_start..sparse_start + sparse_span]
        .chunks_exact_mut(page_size)
        .enumerate()
    {
        if p % 2 == 0 {
            page[64..192].fill(0x5A);
            page[page_size - 64..page_size - 32].fill(0xC3);
        }
    }

    // 3. Incompressible encrypted/compressed cache region (156 MiB contiguous).
    let rand_start = (sparse_start + sparse_span + (128 * 1024 * 1024))
        .min(ram_bytes.saturating_sub(rand_bytes));
    for w in ram[rand_start..rand_start + rand_bytes].chunks_exact_mut(8) {
        w.copy_from_slice(&rng.next_u64().to_le_bytes());
    }

    // 4. Sentinel byte on the very last page of guest RAM.
    ram[ram_bytes - 1] = 0x7E;
    ram
}

fn save_raw_sparse_file(
    ram: &[u8],
    page_size: usize,
    path: &PathBuf,
    use_neon: bool,
    sync: bool,
) -> (f64, u64) {
    let t0 = Instant::now();
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .unwrap();
    f.set_len(ram.len() as u64).unwrap();

    const MAX_RUN: usize = 2 * 1024 * 1024;
    let total_pages = ram.len() / page_size;
    let mut nonzero = 0u64;
    let mut run_start: Option<usize> = None;

    for p in 0..total_pages {
        let off = p * page_size;
        let slice = &ram[off..off + page_size];
        let is_zero = if use_neon {
            is_all_zero(slice)
        } else {
            legacy_page_is_all_zero(slice)
        };
        if !is_zero {
            nonzero += 1;
            if run_start.is_none() {
                run_start = Some(p);
            } else if let Some(s) = run_start {
                if (p - s) * page_size >= MAX_RUN {
                    let byte_off = (s * page_size) as u64;
                    f.write_all_at(&ram[s * page_size..p * page_size], byte_off)
                        .unwrap();
                    run_start = Some(p);
                }
            }
        } else if let Some(s) = run_start.take() {
            let byte_off = (s * page_size) as u64;
            f.write_all_at(&ram[s * page_size..p * page_size], byte_off)
                .unwrap();
        }
    }
    if let Some(s) = run_start {
        let byte_off = (s * page_size) as u64;
        f.write_all_at(&ram[s * page_size..], byte_off).unwrap();
    }
    if sync {
        f.sync_data().unwrap();
    }
    (t0.elapsed().as_secs_f64() * 1000.0, nonzero)
}

fn read_raw_file_into(path: &PathBuf, dst: &mut [u8]) -> f64 {
    let t0 = Instant::now();
    let f = OpenOptions::new().read(true).open(path).unwrap();
    let mut off = 0usize;
    while off < dst.len() {
        let take = (dst.len() - off).min(4 * 1024 * 1024);
        f.read_exact_at(&mut dst[off..off + take], off as u64).unwrap();
        off += take;
    }
    t0.elapsed().as_secs_f64() * 1000.0
}

fn main() {
    let ram_mib: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(4096);
    let ram_bytes = ram_mib * 1024 * 1024;
    let page_size = 4096usize;
    let hw = HardwareProfile::probe();

    println!("=== Hardware Profile ===");
    println!(
        "cpus={} perf={} eff={} hetero={} scanner={} hw_crc32c={} host_page={}",
        hw.total_cpus,
        hw.perf_cpus,
        hw.eff_cpus,
        hw.is_heterogeneous,
        active_scanner().as_str(),
        hw.hw_crc32c,
        hw.page_size,
    );
    let def_local = SnapshotCodecPolicy::resolve(&hw, TransferTarget::LocalFork, ram_bytes as u64);
    let def_arch =
        SnapshotCodecPolicy::resolve(&hw, TransferTarget::ArchiveStorage, ram_bytes as u64);
    println!("policy(local-fork): {}", def_local.to_json());
    println!("policy(archive):    {}", def_arch.to_json());

    // ------------------------------------------------------------------------
    // 1. Small-buffer & page zero-scan crossover profiling
    // ------------------------------------------------------------------------
    println!("\n=== 1. Zero-Page Scan Throughput (Small Buffers & 4K/16K Pages) ===");
    for &buf_len in &[32usize, 64, 128, 256, 512, 1024, 4096, 16384] {
        let zero_buf = vec![0u8; buf_len];
        let iters = (64 * 1024 * 1024usize) / buf_len.max(1);

        let t0 = Instant::now();
        let mut c0 = 0usize;
        for _ in 0..iters {
            c0 += usize::from(legacy_page_is_all_zero(black_box(&zero_buf)));
        }
        let legacy_gbs = ((iters * buf_len) as f64) / t0.elapsed().as_secs_f64() / 1e9;

        let t1 = Instant::now();
        let mut c1 = 0usize;
        for _ in 0..iters {
            c1 += usize::from(is_all_zero_scalar(black_box(&zero_buf)));
        }
        let scalar64_gbs = ((iters * buf_len) as f64) / t1.elapsed().as_secs_f64() / 1e9;

        let t2 = Instant::now();
        let mut c2 = 0usize;
        for _ in 0..iters {
            c2 += usize::from(is_all_zero(black_box(&zero_buf)));
        }
        let simd_gbs = ((iters * buf_len) as f64) / t2.elapsed().as_secs_f64() / 1e9;

        #[cfg(target_arch = "aarch64")]
        let neon256_gbs = {
            let t3 = Instant::now();
            let mut c3 = 0usize;
            for _ in 0..iters {
                c3 += usize::from(kido_vmm::snapshot_codec::zero_scan::is_all_zero_neon_256(
                    black_box(&zero_buf),
                ));
            }
            assert_eq!(c3, iters);
            ((iters * buf_len) as f64) / t3.elapsed().as_secs_f64() / 1e9
        };
        #[cfg(not(target_arch = "aarch64"))]
        let neon256_gbs = 0.0;

        assert_eq!(c0, iters);
        assert_eq!(c1, iters);
        assert_eq!(c2, iters);
        println!(
            "len={buf_len:5}B | legacy_8b={legacy_gbs:6.2} GB/s | scalar_64b={scalar64_gbs:6.2} GB/s | simd_64b={simd_gbs:6.2} GB/s ({:.2}x) | neon_256b={neon256_gbs:6.2} GB/s",
            simd_gbs / legacy_gbs.max(1e-9)
        );
    }

    // ------------------------------------------------------------------------
    // 2. Full 4 GiB realistic RAM zero-scan benchmark (DRAM bandwidth)
    // ------------------------------------------------------------------------
    println!("\n=== 2. Building {ram_mib} MiB Realistic Guest RAM (1.34 GiB Active + 2.66 GiB Zero) ===");
    let t_build = Instant::now();
    let ram = build_realistic_4gib_ram(ram_bytes, page_size);
    println!("Built in {:.1} ms", t_build.elapsed().as_secs_f64() * 1000.0);

    let t0 = Instant::now();
    let mut nz_legacy = 0u64;
    for p in ram.chunks_exact(page_size) {
        if !legacy_page_is_all_zero(p) {
            nz_legacy += 1;
        }
    }
    let ms_legacy = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let mut nz_scalar64 = 0u64;
    for p in ram.chunks_exact(page_size) {
        if !is_all_zero_scalar(p) {
            nz_scalar64 += 1;
        }
    }
    let ms_scalar64 = t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = Instant::now();
    let mut nz_simd = 0u64;
    for p in ram.chunks_exact(page_size) {
        if !is_all_zero(p) {
            nz_simd += 1;
        }
    }
    let ms_simd = t2.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(nz_legacy, nz_scalar64);
    assert_eq!(nz_legacy, nz_simd);
    let ram_gib = (ram_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    println!(
        "4 GiB mixed scan ({nz_simd} active pages = {:.2} GiB): legacy_8b={ms_legacy:.2}ms ({:.2} GB/s) | scalar_64b={ms_scalar64:.2}ms ({:.2} GB/s) | simd_64b={ms_simd:.2}ms ({:.2} GB/s, {:.2}x)",
        (nz_simd as f64 * page_size as f64) / (1024.0 * 1024.0 * 1024.0),
        ram_gib / (ms_legacy / 1000.0),
        ram_gib / (ms_scalar64 / 1000.0),
        ram_gib / (ms_simd / 1000.0),
        ms_legacy / ms_simd.max(1e-6),
    );

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!(
        "kido-codec-bench-{}-{nanos}",
        std::process::id()
    ));
    DirBuilder::new()
        .mode(0o700)
        .create(&tmp_dir)
        .expect("create exclusive benchmark temp directory");

    // ------------------------------------------------------------------------
    // 3. Raw uncompressed sparse `ram.bin` baseline (legacy 8B vs NEON 64B)
    // ------------------------------------------------------------------------
    println!("\n=== 3. Raw Sparse ram.bin Baseline (Local Fork Format) ===");
    let raw_legacy_path = tmp_dir.join("ram-raw-legacy.bin");
    let raw_neon_path = tmp_dir.join("ram-raw-neon.bin");
    let (raw_leg_ms, nz_raw_leg) = save_raw_sparse_file(&ram, page_size, &raw_legacy_path, false, false);
    let (raw_neon_ms, nz_raw_neon) = save_raw_sparse_file(&ram, page_size, &raw_neon_path, true, false);
    assert_eq!(nz_raw_leg, nz_raw_neon);
    let mut restore_buf = vec![0u8; ram_bytes];
    let raw_read_ms = read_raw_file_into(&raw_neon_path, &mut restore_buf);
    println!(
        "raw sparse save (no fsync): legacy_8b={raw_leg_ms:.2}ms ({:.0} MiB/s) | neon_64b={raw_neon_ms:.2}ms ({:.0} MiB/s) | logical_size={ram_mib} MiB | active_written={:.1} MiB",
        ram_mib as f64 / (raw_leg_ms / 1000.0),
        ram_mib as f64 / (raw_neon_ms / 1000.0),
        (nz_raw_neon as f64 * page_size as f64) / (1024.0 * 1024.0),
    );
    println!(
        "raw full-file read into RAM: {raw_read_ms:.2}ms ({:.0} MiB/s) [note: local CoW fork uses MAP_PRIVATE mmap ~0 ms]",
        ram_mib as f64 / (raw_read_ms / 1000.0),
    );
    let _ = fs::remove_file(&raw_legacy_path);
    // Keep `raw_neon_path` briefly to benchmark `archive_ram_file` (sparse file -> KLSN).
    let file_arc_path = tmp_dir.join("from-sparse-file.klsn");
    let pol_auto =
        SnapshotCodecPolicy::resolve(&hw, TransferTarget::ArchiveStorage, ram_bytes as u64);
    let t_farc = Instant::now();
    let farc_stats =
        archive_ram_file(&raw_neon_path, &file_arc_path, None, page_size, &pol_auto, false)
            .unwrap();
    let farc_ms = t_farc.elapsed().as_secs_f64() * 1000.0;
    println!(
        "archive_ram_file (sparse ram.bin -> KLSN @ {}t): {farc_ms:.2}ms ({:.0} MiB/s) | archive={:.2} MiB ({:.2}x ratio)",
        pol_auto.worker_threads,
        ram_mib as f64 / (farc_ms / 1000.0),
        (farc_stats.archive_bytes as f64) / (1024.0 * 1024.0),
        (ram_bytes as f64) / (farc_stats.archive_bytes as f64),
    );
    let _ = fs::remove_file(&file_arc_path);
    let _ = fs::remove_file(&raw_neon_path);

    // ------------------------------------------------------------------------
    // 4. Chunk-size sweep (1 MiB vs 2 MiB vs 4 MiB @ 8 threads)
    // ------------------------------------------------------------------------
    println!("\n=== 4. KLSN0001 Chunk-Size Sweep ({ram_mib} MiB @ 8 Threads) ===");
    for &chunk_mib in &[1usize, 2, 4] {
        let pol = SnapshotCodecPolicy {
            mode: SnapshotCodecMode::Lz4Chunked,
            target: TransferTarget::ArchiveStorage,
            chip_class: hw.chip_class(),
            zero_scan: active_scanner(),
            hw_crc32c: hw.hw_crc32c,
            chunk_bytes: chunk_mib * 1024 * 1024,
            worker_threads: 8,
            incompressible_bailout: true,
        };
        let arc_path = tmp_dir.join(format!("sweep-chunk-{chunk_mib}m.klsn"));
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&arc_path)
            .unwrap();
        let t_enc = Instant::now();
        let stats = encode_ram_slice_to_file(&ram, None, page_size, &pol, &f, false).unwrap();
        let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

        let flen = f.metadata().unwrap().len();
        restore_buf.fill(0);
        let t_dec = Instant::now();
        let (hdr, _) = decode_file_to_ram_slice(&f, flen, &mut restore_buf, true, &pol).unwrap();
        let dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(hdr.payload_crc32c, stats.payload_crc32c);
        assert_eq!(restore_buf[ram_bytes - 1], 0x7E);

        let arc_mib = (stats.archive_bytes as f64) / (1024.0 * 1024.0);
        println!(
            "chunk={chunk_mib} MiB | save={enc_ms:6.2}ms ({:6.0} MiB/s) | restore={dec_ms:6.2}ms ({:6.0} MiB/s) | archive={arc_mib:6.2} MiB ({:.2}x ratio)",
            ram_mib as f64 / (enc_ms / 1000.0),
            ram_mib as f64 / (dec_ms / 1000.0),
            (ram_bytes as f64) / (stats.archive_bytes as f64),
        );
        drop(f);
        let _ = fs::remove_file(&arc_path);
    }

    // ------------------------------------------------------------------------
    // 5. Thread-scaling sweep (1, 2, 4, 6, 8, 12 threads @ 2 MiB chunks)
    // ------------------------------------------------------------------------
    println!("\n=== 5. KLSN0001 Thread-Scaling Sweep ({ram_mib} MiB @ 2 MiB Chunks) ===");
    let mut t1_save_ms = 0.0f64;
    let mut t1_restore_ms = 0.0f64;
    let mut last_arc_path = PathBuf::new();
    for &threads in &[1usize, 2, 4, 6, 8, 12] {
        let pol = SnapshotCodecPolicy {
            mode: SnapshotCodecMode::Lz4Chunked,
            target: TransferTarget::ArchiveStorage,
            chip_class: hw.chip_class(),
            zero_scan: active_scanner(),
            hw_crc32c: hw.hw_crc32c,
            chunk_bytes: 2 * 1024 * 1024,
            worker_threads: threads,
            incompressible_bailout: true,
        };
        let arc_path = tmp_dir.join(format!("sweep-t{threads}.klsn"));
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&arc_path)
            .unwrap();
        let t_enc = Instant::now();
        let stats = encode_ram_slice_to_file(&ram, None, page_size, &pol, &f, false).unwrap();
        let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

        let flen = f.metadata().unwrap().len();
        restore_buf.fill(0);
        let t_dec_fresh = Instant::now();
        let (hdr, _) = decode_file_to_ram_slice(&f, flen, &mut restore_buf, true, &pol).unwrap();
        let dec_ms = t_dec_fresh.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(hdr.raw_data_crc32c, stats.raw_data_crc32c);

        if threads == 1 {
            t1_save_ms = enc_ms;
            t1_restore_ms = dec_ms;
        }
        let arc_mib = (stats.archive_bytes as f64) / (1024.0 * 1024.0);
        println!(
            "threads={threads:2} | save={enc_ms:6.2}ms ({:6.0} MiB/s, {:.2}x) | restore={dec_ms:6.2}ms ({:6.0} MiB/s, {:.2}x) | archive={arc_mib:6.2} MiB ({:.2}x ratio)",
            ram_mib as f64 / (enc_ms / 1000.0),
            t1_save_ms / enc_ms.max(1e-6),
            ram_mib as f64 / (dec_ms / 1000.0),
            t1_restore_ms / dec_ms.max(1e-6),
            (ram_bytes as f64) / (stats.archive_bytes as f64),
        );
        drop(f);
        if threads == 8 {
            last_arc_path = arc_path;
        } else {
            let _ = fs::remove_file(&arc_path);
        }
    }

    // Also measure sparse `extract_ram_file` (KLSN -> sparse ram.bin ready for MAP_PRIVATE fork).
    let ext_path = tmp_dir.join("extracted-ram.bin");
    let pol8 = SnapshotCodecPolicy::resolve(&hw, TransferTarget::ArchiveStorage, ram_bytes as u64)
        .with_overrides(Some(8), Some(2 * 1024 * 1024), None)
        .unwrap();
    let t_ext = Instant::now();
    let _ = extract_ram_file(&last_arc_path, &ext_path, None, &pol8, false).unwrap();
    let ext_ms = t_ext.elapsed().as_secs_f64() * 1000.0;
    println!(
        "\nextract_ram_file (KLSN -> sparse ram.bin @ 8t): {ext_ms:.2}ms ({:.0} MiB/s)",
        ram_mib as f64 / (ext_ms / 1000.0)
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}
