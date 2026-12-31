use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cow_io::write_all_at_retry;
use crate::cpu_topology::{HostCpuInfo, HostCpuTopology};
use crate::snapshot_codec::atomic_io::{with_atomic_output_file, AtomicTarget};
use crate::snapshot_codec::chunked::{
    decode_state_blob, encode_chunk_into, finalize_header_and_directory,
    parse_and_validate_directory, EncodedStateRef, KlsnDirEntry, KlsnHeader, CHUNK_CODEC_LZ4,
    CHUNK_CODEC_RAW, CHUNK_CODEC_ZERO, KLSN_DIR_ENTRY_BYTES, KLSN_FLAG_HAS_STATE,
    KLSN_HEADER_BYTES, MAX_CHUNKS, STATE_CODEC_LZ4,
};
use crate::snapshot_codec::crc32c_combine::{
    crc32c, crc32c_combine, crc32c_combine_zeros, crc32c_update, crc32c_zeros,
};
use crate::snapshot_codec::lz4_block::{
    compress_alloc, compress_if_smaller_with_scratch, compress_into, decompress_into,
    max_compressed_len, Lz4Error, Lz4Scratch,
};
use crate::snapshot_codec::parallel::{
    archive_ram_file, decode_file_to_ram_slice, decode_slice_to_ram_slice,
    encode_ram_slice_to_file, encode_ram_slice_to_vec, extract_ram_file,
    extract_ram_file_with_stats, run_parallel_chunk_stream, ParallelStreamConfig,
};
use crate::snapshot_codec::policy::{
    ChipClass, HardwareProfile, SnapshotCodecMode, SnapshotCodecPolicy, TransferTarget,
    MAX_CODEC_WORKERS, SMALL_SBC_MAX_WORKERS,
};
use crate::snapshot_codec::zero_scan::{
    active_scanner, is_all_zero, is_all_zero_scalar, scan_nonzero_pages_bitmap, SimdScannerKind,
};

fn unique_tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "kido-snapcodec-{tag}-{}-{nanos}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn test_policy(workers: usize, chunk_bytes: usize) -> SnapshotCodecPolicy {
    SnapshotCodecPolicy {
        mode: SnapshotCodecMode::Lz4Chunked,
        target: TransferTarget::ArchiveStorage,
        chip_class: ChipClass::HighCoreDesktopOrServer,
        zero_scan: active_scanner(),
        hw_crc32c: true,
        chunk_bytes,
        worker_threads: workers,
        incompressible_bailout: true,
    }
}

fn fill_realistic_ram(ram: &mut [u8], page_size: usize) {
    let total_pages = ram.len() / page_size;
    let mut rng = XorShift64::new(0x5a5a_cafe_1234_5678);
    for p in 0..total_pages {
        let slice = &mut ram[p * page_size..(p + 1) * page_size];
        match p % 11 {
            // ~55% zero pages
            0 | 2 | 4 | 6 | 8 | 10 => {}
            // Compressible kernel-like structured pages
            1 | 3 | 5 => {
                for (i, w) in slice.chunks_exact_mut(8).enumerate() {
                    let val = if i % 4 == 0 {
                        0x0000_ffff_0000_0000u64 | ((p as u64) << 12)
                    } else if i % 4 == 1 {
                        0x0000_0000_0000_0001u64
                    } else {
                        0
                    };
                    w.copy_from_slice(&val.to_le_bytes());
                }
            }
            // Sparse single-cache-line active page
            7 => {
                slice[128..192].fill(0xA5);
                slice[page_size - 8..].copy_from_slice(&(p as u64).to_le_bytes());
            }
            // Incompressible pseudo-random page
            _ => {
                rng.fill_bytes(slice);
            }
        }
    }
}

fn patch_header_crc(buf: &mut [u8]) {
    let crc = crc32c(&buf[0..68]);
    buf[68..72].copy_from_slice(&crc.to_le_bytes());
}

fn assert_no_temp_files(dir: &PathBuf) {
    for ent in fs::read_dir(dir).unwrap() {
        let name = ent.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.starts_with(".kido-klsn.tmp.") && !name.starts_with(".kido-mig.tmp."),
            "leaked temporary file {name}"
        );
    }
}

#[test]
fn zero_scan_detects_every_byte_position_4k_and_16k_and_misaligned() {
    for page_size in [4096usize, 16384usize] {
        let mut page = vec![0u8; page_size];
        assert!(is_all_zero(&page));
        assert!(is_all_zero_scalar(&page));
        #[cfg(target_arch = "aarch64")]
        {
            assert!(crate::snapshot_codec::zero_scan::is_all_zero_neon(&page));
            assert!(crate::snapshot_codec::zero_scan::is_all_zero_neon_256(&page));
        }
        for pos in 0..page_size {
            page[pos] = if pos % 2 == 0 { 0x01 } else { 0x80 };
            assert!(
                !is_all_zero(&page),
                "missed non-zero at pos {pos} in {page_size}B page"
            );
            assert!(
                !is_all_zero_scalar(&page),
                "scalar missed non-zero at pos {pos} in {page_size}B page"
            );
            #[cfg(target_arch = "aarch64")]
            {
                assert!(!crate::snapshot_codec::zero_scan::is_all_zero_neon(&page));
                assert!(!crate::snapshot_codec::zero_scan::is_all_zero_neon_256(&page));
            }
            page[pos] = 0;
        }
    }

    // Misaligned slices and arbitrary tail lengths (0..=260).
    let mut buf = vec![0u8; 512];
    for offset in 0..64usize {
        for len in [
            0, 1, 2, 7, 8, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 257,
        ] {
            let sub = &buf[offset..offset + len];
            assert!(is_all_zero(sub));
            assert!(is_all_zero_scalar(sub));
            if len > 0 {
                for rel in [0, len / 2, len - 1] {
                    buf[offset + rel] = 0x40;
                    assert!(!is_all_zero(&buf[offset..offset + len]));
                    assert!(!is_all_zero_scalar(&buf[offset..offset + len]));
                    buf[offset + rel] = 0;
                }
            }
        }
    }

    // Page bitmap scanner with non-byte-aligned page count (13 pages -> 2 bytes, top 3 bits 0).
    let page_size = 4096usize;
    let mut pages = vec![0u8; 13 * page_size];
    pages[0] = 1;
    pages[5 * page_size + 4095] = 0xfe;
    pages[12 * page_size + 123] = 0x77;
    let mut bmp = [0xffu8; 2];
    let present = scan_nonzero_pages_bitmap(&pages, page_size, &mut bmp).unwrap();
    assert_eq!(present, 3);
    assert_eq!(bmp[0], (1 << 0) | (1 << 5));
    assert_eq!(bmp[1], 1 << (12 - 8));
    assert_eq!(bmp[1] & 0b1110_0000, 0);

    assert!(scan_nonzero_pages_bitmap(&pages[..100], page_size, &mut bmp).is_err());
    assert!(scan_nonzero_pages_bitmap(&pages, 3000, &mut bmp).is_err());
    assert!(scan_nonzero_pages_bitmap(&pages, page_size, &mut bmp[..1]).is_err());
}

#[test]
fn crc32c_combine_matches_linear_across_edge_prime_and_multi_gib_lengths() {
    let mut rng = XorShift64::new(0x1357_9bdf_2468_ace0);
    let mut buf = vec![0u8; 3 * 1024 * 1024 + 137];
    rng.fill_bytes(&mut buf);

    let splits = [
        0usize,
        1,
        2,
        7,
        13,
        63,
        64,
        65,
        255,
        257,
        1009,
        4096,
        16384,
        65521,
        131071,
        2 * 1024 * 1024,
        buf.len() - 1,
        buf.len(),
    ];
    let full_crc = crc32c(&buf);
    for &split in &splits {
        let c1 = crc32c(&buf[..split]);
        let c2 = crc32c(&buf[split..]);
        let combined = crc32c_combine(c1, c2, (buf.len() - split) as u64);
        assert_eq!(combined, full_crc, "crc32c_combine mismatch at split={split}");
    }

    // Multi-piece combine across uneven prime chunk sizes.
    let primes = [1usize, 3, 7, 17, 257, 1009, 4099, 65521, 131071, 524287];
    let mut pos = 0usize;
    let mut acc_crc = 0u32;
    let mut idx = 0usize;
    while pos < buf.len() {
        let take = primes[idx % primes.len()].min(buf.len() - pos);
        let piece_crc = crc32c(&buf[pos..pos + take]);
        acc_crc = crc32c_combine(acc_crc, piece_crc, take as u64);
        pos += take;
        idx += 1;
    }
    assert_eq!(acc_crc, full_crc);

    // Zero-length and zero-buffer exact parity against linear crc32c.
    for zlen in [0usize, 1, 7, 64, 4096, 16384, 2 * 1024 * 1024] {
        let zeros = vec![0u8; zlen];
        assert_eq!(crc32c_zeros(zlen as u64), crc32c(&zeros));
        let prefix = &buf[..1009];
        let mut concat = prefix.to_vec();
        concat.extend_from_slice(&zeros);
        assert_eq!(
            crc32c_combine_zeros(crc32c(prefix), zlen as u64),
            crc32c(&concat)
        );
    }

    // Verify > 4 GiB length directly against incremental crc32c_update.
    let four_gib_plus: u64 = (1u64 << 32) + 12_345;
    let zero_slab = vec![0u8; 4 * 1024 * 1024];
    let prefix = b"kido-crc32c-multi-gib-prefix-check";
    let mut linear = crc32c(prefix);
    let mut rem = four_gib_plus;
    while rem > 0 {
        let take = rem.min(zero_slab.len() as u64) as usize;
        linear = crc32c_update(linear, &zero_slab[..take]);
        rem -= take as u64;
    }
    let suffix = b"kido-crc32c-multi-gib-suffix-tail";
    let linear_total = crc32c_update(linear, suffix);

    let fast_mid = crc32c_combine_zeros(crc32c(prefix), four_gib_plus);
    assert_eq!(fast_mid, linear, "4 GiB+ zero combine mismatch");
    let fast_mid_via_zeros =
        crc32c_combine(crc32c(prefix), crc32c_zeros(four_gib_plus), four_gib_plus);
    assert_eq!(fast_mid_via_zeros, linear);
    let fast_total = crc32c_combine(fast_mid, crc32c(suffix), suffix.len() as u64);
    assert_eq!(fast_total, linear_total);

    // Associativity at 5 GiB + 7 GiB = 12 GiB.
    let len_a: u64 = 5 * (1u64 << 30) + 777;
    let len_b: u64 = 7 * (1u64 << 30) + 999;
    let z_a = crc32c_zeros(len_a);
    let z_b = crc32c_zeros(len_b);
    assert_eq!(crc32c_combine(z_a, z_b, len_b), crc32c_zeros(len_a + len_b));
}

#[test]
fn lz4_block_roundtrip_all_patterns_and_rle_overlaps() {
    let mut rng = XorShift64::new(0xdead_beef_cafe_babe);

    let mut cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x42],
        vec![1, 2, 3, 4, 5],
        vec![7; 12],
        vec![7; 13],
        vec![0; 65_536],
        vec![0xAB; 131_072],
    ];

    for period in [1usize, 2, 3, 4, 5, 7, 13, 19] {
        let mut pat = Vec::with_capacity(40_000);
        for i in 0..40_000 {
            pat.push(((i % period) as u8).wrapping_mul(37).wrapping_add(11));
        }
        cases.push(pat);
    }

    let mut mixed = vec![0u8; 4096];
    rng.fill_bytes(&mut mixed[..600]);
    mixed[600..1600].fill(0x5A);
    rng.fill_bytes(&mut mixed[1600..2200]);
    for i in 2200..4096 {
        mixed[i] = mixed[i - 17];
    }
    cases.push(mixed);

    let mut dist_case = vec![0u8; 70_000];
    rng.fill_bytes(&mut dist_case);
    let needle = *b"KIDO_MAX_DISTANCE_MATCH_MARKER_0123456789ABCDEF!";
    dist_case[100..100 + needle.len()].copy_from_slice(&needle);
    dist_case[100 + 65_535..100 + 65_535 + needle.len()].copy_from_slice(&needle);
    cases.push(dist_case);

    let mut random = vec![0u8; 128 * 1024];
    rng.fill_bytes(&mut random);
    let mut scratch = Lz4Scratch::new();
    let mut bail_buf = vec![0u8; random.len()];
    assert!(
        compress_if_smaller_with_scratch(&random, &mut bail_buf, &mut scratch).is_none(),
        "incompressible random block should bail out early"
    );
    cases.push(random);

    for (idx, input) in cases.iter().enumerate() {
        let compressed = compress_alloc(input).unwrap();
        let mut decoded = vec![0xCCu8; input.len()];
        let n = decompress_into(&compressed, &mut decoded).unwrap();
        assert_eq!(n, input.len(), "length mismatch on case {idx}");
        assert_eq!(
            decoded.as_slice(),
            input.as_slice(),
            "data mismatch on case {idx}"
        );
    }

    // Standard LZ4 block with overlapping RLE match (offset = 3, match_len = 19)
    // followed by a final literal-only sequence ("!").
    let rle3_block = [0x3fu8, b'A', b'B', b'C', 3, 0, 0, 0x10, b'!'];
    let mut out = vec![0u8; 23];
    let n = decompress_into(&rle3_block, &mut out).unwrap();
    assert_eq!(n, 23);
    assert_eq!(&out, b"ABCABCABCABCABCABCABCA!");

    // Standard LZ4 block format forbids terminating immediately after a match without
    // a trailing literal-only sequence.
    let match_at_eof = [0x3fu8, b'A', b'B', b'C', 3, 0, 0];
    assert_eq!(
        decompress_into(&match_at_eof, &mut out),
        Err(Lz4Error::TrailingMatchAtEof)
    );
}

#[test]
fn lz4_block_adversarial_inputs_fail_closed_with_zero_panics() {
    let mut dst = vec![0u8; 4096];

    assert_eq!(
        decompress_into(&[0x10, b'A', 0, 0], &mut dst),
        Err(Lz4Error::InvalidOffset)
    );
    assert_eq!(
        decompress_into(&[0x10, b'A', 2, 0], &mut dst),
        Err(Lz4Error::InvalidOffset)
    );
    assert_eq!(
        decompress_into(&[0x05], &mut dst),
        Err(Lz4Error::TrailingMatchAtEof)
    );
    assert_eq!(
        decompress_into(&[0x11, b'A'], &mut dst),
        Err(Lz4Error::TrailingMatchAtEof)
    );
    assert_eq!(
        decompress_into(&[0xf0, 0xff, 0xff], &mut dst),
        Err(Lz4Error::TruncatedInput)
    );
    assert_eq!(
        decompress_into(&[0x50, 1, 2], &mut dst),
        Err(Lz4Error::TruncatedInput)
    );
    assert_eq!(
        decompress_into(&[0x10, b'A', 0x01], &mut dst),
        Err(Lz4Error::TruncatedInput)
    );
    assert_eq!(
        decompress_into(&[0x1f, b'A', 1, 0, 0xff], &mut dst),
        Err(Lz4Error::TruncatedInput)
    );
    let mut tiny = [0u8; 4];
    assert_eq!(
        decompress_into(&[0x50, 1, 2, 3, 4, 5], &mut tiny),
        Err(Lz4Error::OutputTooSmall)
    );
    assert_eq!(
        decompress_into(&[0x10, b'A', 1, 0], &mut tiny),
        Err(Lz4Error::OutputTooSmall)
    );

    let mut tiny_comp = [0u8; 2];
    assert_eq!(
        compress_into(b"hello world!", &mut tiny_comp),
        Err(Lz4Error::OutputTooSmall)
    );
    assert!(max_compressed_len(usize::MAX).is_none());

    let mut rng = XorShift64::new(0x0bad_c0de_f00d_face);
    let mut fuzz = vec![0u8; 256];
    for _ in 0..1000 {
        let len = (rng.next_u64() as usize) % fuzz.len();
        rng.fill_bytes(&mut fuzz[..len]);
        let _ = decompress_into(&fuzz[..len], &mut dst);
    }
}

#[test]
fn chunked_klsn_roundtrip_4k_16k_partial_chunks_state_and_thread_parity() {
    for &page_size in &[4096usize, 16384usize] {
        let chunk_bytes = 256 * 1024;
        let ram_len = 5 * chunk_bytes + 13 * page_size;
        let mut ram = vec![0u8; ram_len];
        fill_realistic_ram(&mut ram, page_size);

        let mut state_blob = b"KIDOSNP1".to_vec();
        state_blob.extend_from_slice(&vec![0x3Cu8; 4096]);
        state_blob.extend_from_slice(b"device-state-tail-marker");

        let pol_1t = test_policy(1, chunk_bytes);
        let pol_4t = test_policy(4, chunk_bytes);
        let pol_8t = test_policy(8, chunk_bytes);

        let (arc_1t, st_1t) =
            encode_ram_slice_to_vec(&ram, Some(&state_blob), page_size, &pol_1t).unwrap();
        let (arc_4t, st_4t) =
            encode_ram_slice_to_vec(&ram, Some(&state_blob), page_size, &pol_4t).unwrap();
        let (arc_8t, st_8t) =
            encode_ram_slice_to_vec(&ram, Some(&state_blob), page_size, &pol_8t).unwrap();

        // Single-thread and multi-thread encoders must produce bit-identical archives.
        assert_eq!(arc_1t, arc_4t);
        assert_eq!(arc_1t, arc_8t);
        assert_eq!(st_1t, st_4t);
        assert_eq!(st_1t, st_8t);

        // Linear payload CRC32C of bytes[72..] must match GF(2)-combined payload_crc32c.
        assert_eq!(st_1t.payload_crc32c, crc32c(&arc_1t[KLSN_HEADER_BYTES..]));

        // Linear raw_data_crc32c over (raw_state || packed non-zero pages) must match header.
        let mut linear_raw_crc = crc32c(&state_blob);
        for page in ram.chunks_exact(page_size) {
            if !is_all_zero(page) {
                linear_raw_crc = crc32c_update(linear_raw_crc, page);
            }
        }
        assert_eq!(st_1t.raw_data_crc32c, linear_raw_crc);

        let mut dst_fresh = vec![0u8; ram_len];
        let (hdr_fresh, dec_state) =
            decode_slice_to_ram_slice(&arc_4t, &mut dst_fresh, true, &pol_4t).unwrap();
        assert_eq!(hdr_fresh.ram_size, ram_len as u64);
        assert_eq!(hdr_fresh.page_size, page_size as u32);
        assert_eq!(dec_state.as_deref(), Some(state_blob.as_slice()));
        assert_eq!(dst_fresh, ram);

        let mut dst_dirty = vec![0xEEu8; ram_len];
        let (_hdr_dirty, dec_state2) =
            decode_slice_to_ram_slice(&arc_8t, &mut dst_dirty, false, &pol_8t).unwrap();
        assert_eq!(dec_state2.as_deref(), Some(state_blob.as_slice()));
        assert_eq!(dst_dirty, ram);
    }

    // All-zero RAM archive (no state blob) collapses to zero chunk bytes.
    let zero_ram = vec![0u8; 4 * 1024 * 1024];
    let pol = test_policy(4, 1024 * 1024);
    let (zero_arc, zst) = encode_ram_slice_to_vec(&zero_ram, None, 4096, &pol).unwrap();
    assert_eq!(zst.zero_chunks, 4);
    assert_eq!(zst.nonzero_pages, 0);
    assert_eq!(zst.raw_data_crc32c, 0);
    assert_eq!(
        zero_arc.len(),
        KLSN_HEADER_BYTES + 4 * KLSN_DIR_ENTRY_BYTES
    );
    let mut dirty_out = vec![0xAAu8; zero_ram.len()];
    let (zhdr, zstate) = decode_slice_to_ram_slice(&zero_arc, &mut dirty_out, false, &pol).unwrap();
    assert!(!zhdr.has_state());
    assert!(zstate.is_none());
    assert!(is_all_zero(&dirty_out));
}

#[test]
fn chunked_klsn_file_archive_and_extract_roundtrip_and_sparse_holes() {
    let dir = unique_tmp_dir("file-roundtrip");
    let page_size = 4096usize;
    let chunk_bytes = 256 * 1024;
    let ram_len = 8 * chunk_bytes;

    let src_ram_path = dir.join("ram.bin");
    let src_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&src_ram_path)
        .unwrap();
    src_file.set_len(ram_len as u64).unwrap();

    let mut chunk_data = vec![0u8; chunk_bytes];
    fill_realistic_ram(&mut chunk_data, page_size);
    write_all_at_retry(&src_file, &chunk_data, chunk_bytes as u64).unwrap();
    write_all_at_retry(&src_file, &chunk_data, (4 * chunk_bytes) as u64).unwrap();
    let mut tail_page = vec![0x99u8; page_size];
    tail_page[0..16].copy_from_slice(b"KIDO_LAST_PAGE!!");
    write_all_at_retry(&src_file, &tail_page, (ram_len - page_size) as u64).unwrap();
    src_file.sync_all().unwrap();
    drop(src_file);

    let state_path = dir.join("state.bin");
    let state_bytes = b"KIDOSNP1-test-state-payload-0123456789".to_vec();
    fs::write(&state_path, &state_bytes).unwrap();

    let archive_path = dir.join("ram.klsn");
    let pol = test_policy(4, chunk_bytes);
    let stats = archive_ram_file(
        &src_ram_path,
        &archive_path,
        Some(&state_path),
        page_size,
        &pol,
        true,
    )
    .unwrap();
    assert_eq!(stats.num_chunks, 8);
    assert_eq!(stats.zero_chunks, 5);

    let out_ram_path = dir.join("extracted-ram.bin");
    let out_state_path = dir.join("extracted-state.bin");
    let hdr = extract_ram_file(
        &archive_path,
        &out_ram_path,
        Some(&out_state_path),
        &pol,
        true,
    )
    .unwrap();
    assert_eq!(hdr.ram_size, ram_len as u64);
    assert_eq!(
        fs::read(&out_ram_path).unwrap(),
        fs::read(&src_ram_path).unwrap()
    );
    assert_eq!(fs::read(&out_state_path).unwrap(), state_bytes);

    // Direct slice-to-file encode/decode path.
    let raw_ram = fs::read(&src_ram_path).unwrap();
    let direct_arc = dir.join("direct.klsn");
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&direct_arc)
        .unwrap();
    let dst_stats =
        encode_ram_slice_to_file(&raw_ram, Some(&state_bytes), page_size, &pol, &f, false).unwrap();
    assert_eq!(dst_stats.payload_crc32c, stats.payload_crc32c);
    let mut mem_out = vec![0u8; ram_len];
    let flen = f.metadata().unwrap().len();
    let (dhdr, dstate) = decode_file_to_ram_slice(&f, flen, &mut mem_out, true, &pol).unwrap();
    assert_eq!(dhdr.payload_crc32c, stats.payload_crc32c);
    assert_eq!(dstate.as_deref(), Some(state_bytes.as_slice()));
    assert_eq!(mem_out, raw_ram);

    // Intra-chunk gap coalescing (< 64 KiB gap coalesced + >= 64 KiB hole skipped).
    let gap_ram_path = dir.join("gap-src.bin");
    let mut gap_ram = vec![0u8; 2 * 1024 * 1024];
    gap_ram[0..page_size].fill(0x11);
    gap_ram[3 * page_size..4 * page_size].fill(0x22);
    gap_ram[36 * page_size..37 * page_size].fill(0x33);
    gap_ram[400 * page_size..404 * page_size].fill(0x44);
    fs::write(&gap_ram_path, &gap_ram).unwrap();
    let gap_arc = dir.join("gap.klsn");
    let gap_out = dir.join("gap-out.bin");
    let gap_pol = test_policy(4, 2 * 1024 * 1024);
    archive_ram_file(&gap_ram_path, &gap_arc, None, page_size, &gap_pol, false).unwrap();

    // Requesting state extraction on a stateless archive fails closed before creating dst_ram.
    let no_state_ram = dir.join("must-not-exist-ram.bin");
    let no_state_out = dir.join("must-not-exist-state.bin");
    assert!(
        extract_ram_file(&gap_arc, &no_state_ram, Some(&no_state_out), &gap_pol, false).is_err()
    );
    assert!(!no_state_ram.exists());
    assert!(!no_state_out.exists());

    extract_ram_file(&gap_arc, &gap_out, None, &gap_pol, false).unwrap();
    assert_eq!(fs::read(&gap_out).unwrap(), gap_ram);

    // All-zero archive extraction uses 1 worker fast path with zero temp leaks.
    let zero_src = dir.join("zero-src.bin");
    let zf = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&zero_src)
        .unwrap();
    zf.set_len(4 * 1024 * 1024).unwrap();
    drop(zf);
    let zero_arc = dir.join("zero.klsn");
    let zero_out = dir.join("zero-out.bin");
    archive_ram_file(&zero_src, &zero_arc, None, page_size, &gap_pol, false).unwrap();
    let ext_res = extract_ram_file_with_stats(&zero_arc, &zero_out, None, &gap_pol, false).unwrap();
    assert_eq!(ext_res.workers_used, 1);
    assert_eq!(ext_res.header.ram_size, 4 * 1024 * 1024);
    assert!(is_all_zero(&fs::read(&zero_out).unwrap()));

    assert_no_temp_files(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn chunked_klsn_header_and_directory_corruption_fails_closed() {
    let page_size = 4096usize;
    let chunk_bytes = 64 * 1024;
    let ram_len = 2 * chunk_bytes + 3 * page_size;
    let mut ram = vec![0u8; ram_len];
    fill_realistic_ram(&mut ram, page_size);
    ram[2 * chunk_bytes..2 * chunk_bytes + 64].fill(0x5A);
    let state = b"KIDOSNP1-state-header-test-blob-repeating-repeating-repeating".to_vec();

    let pol = test_policy(4, chunk_bytes);
    let (good, _stats) = encode_ram_slice_to_vec(&ram, Some(&state), page_size, &pol).unwrap();
    let mut dst = vec![0u8; ram_len];

    // Truncated header, bad magic, bad version, unknown flags, reserved bytes, MAX_CHUNKS overflow.
    assert!(decode_slice_to_ram_slice(&good[..12], &mut dst, true, &pol).is_err());

    let mut bad = good.clone();
    bad[0] ^= 0xff;
    assert!(decode_slice_to_ram_slice(&bad, &mut dst, true, &pol).is_err());

    let mut bad = good.clone();
    bad[8..12].copy_from_slice(&2u32.to_le_bytes());
    patch_header_crc(&mut bad);
    assert!(decode_slice_to_ram_slice(&bad, &mut dst, true, &pol).is_err());

    let mut bad = good.clone();
    bad[12..16].copy_from_slice(&(KLSN_FLAG_HAS_STATE | (1 << 7)).to_le_bytes());
    patch_header_crc(&mut bad);
    assert!(decode_slice_to_ram_slice(&bad, &mut dst, true, &pol).is_err());

    let mut bad = good.clone();
    bad[60] = 1;
    patch_header_crc(&mut bad);
    assert!(decode_slice_to_ram_slice(&bad, &mut dst, true, &pol).is_err());

    let mut bad = good.clone();
    bad[24..28].copy_from_slice(&(MAX_CHUNKS + 1).to_le_bytes());
    patch_header_crc(&mut bad);
    assert!(decode_slice_to_ram_slice(&bad, &mut dst, true, &pol).is_err());

    // Trailing garbage, truncated payload, wrong dst_ram size, chunk payload CRC corruption.
    let mut bad = good.clone();
    bad.push(0x00);
    assert!(decode_slice_to_ram_slice(&bad, &mut dst, true, &pol).is_err());
    assert!(decode_slice_to_ram_slice(&good[..good.len() - 4], &mut dst, true, &pol).is_err());

    let mut short_dst = vec![0u8; ram_len - page_size];
    assert!(decode_slice_to_ram_slice(&good, &mut short_dst, true, &pol).is_err());

    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    let err = decode_slice_to_ram_slice(&bad, &mut dst, true, &pol).unwrap_err();
    assert!(err.contains("CRC32C mismatch"), "unexpected err: {err}");

    // Non-zero directory reserved_flags rejected even when outer CRCs are recomputed.
    let mut bad_dir = good.clone();
    bad_dir[KLSN_HEADER_BYTES + 1] = 1;
    let new_pay_crc = crc32c(&bad_dir[KLSN_HEADER_BYTES..]);
    bad_dir[56..60].copy_from_slice(&new_pay_crc.to_le_bytes());
    patch_header_crc(&mut bad_dir);
    assert!(decode_slice_to_ram_slice(&bad_dir, &mut dst, true, &pol).is_err());

    // Invalid CHUNK_CODEC_ZERO directory entry with non-zero stored_len fails in parse_and_validate_directory.
    let bad_zero = KlsnDirEntry {
        codec: CHUNK_CODEC_ZERO,
        present_pages: 0,
        bitmap_len: 0,
        stored_len: 16,
        raw_crc32c: 0,
        stored_crc32c: 0,
    };
    let dir_raw = bad_zero.encode();
    let hdr = KlsnHeader {
        flags: 0,
        page_size: 4096,
        chunk_pages: 16,
        num_chunks: 1,
        state_codec: 0,
        ram_size: 65536,
        state_uncompressed_len: 0,
        state_stored_len: 0,
        state_uncompressed_crc32c: 0,
        raw_data_crc32c: 0,
        payload_crc32c: crc32c(&dir_raw),
    };
    let zerr = parse_and_validate_directory(
        &hdr,
        &dir_raw,
        &[],
        (KLSN_HEADER_BYTES + KLSN_DIR_ENTRY_BYTES + 16) as u64,
    )
    .unwrap_err();
    assert!(zerr.contains("invalid zero metadata"), "unexpected err: {zerr}");

    // Direct call to decode_state_blob with an unvalidated oversized header must fail before allocation.
    let mut bogus_state_hdr = hdr;
    bogus_state_hdr.flags = KLSN_FLAG_HAS_STATE;
    bogus_state_hdr.state_codec = STATE_CODEC_LZ4;
    bogus_state_hdr.state_uncompressed_len = u32::MAX;
    bogus_state_hdr.state_stored_len = 4;
    assert!(decode_state_blob(&[0u8; 4], &bogus_state_hdr).is_err());
}

#[test]
fn chunked_klsn_bitmap_padding_popcount_and_lz4_corruption_fails_closed() {
    let page_size = 4096usize;
    let chunk_bytes = 64 * 1024;
    let ram_len = 2 * chunk_bytes + 3 * page_size;
    let mut ram = vec![0u8; ram_len];
    fill_realistic_ram(&mut ram, page_size);
    ram[2 * chunk_bytes..2 * chunk_bytes + 64].fill(0x5A);

    let pol = test_policy(4, chunk_bytes);
    let mut dst = vec![0u8; ram_len];
    let mut pack = vec![0u8; chunk_bytes];
    let mut out0 = vec![0u8; chunk_bytes + 4096];
    let mut out1 = vec![0u8; chunk_bytes + 4096];
    let mut out2 = vec![0u8; chunk_bytes + 4096];
    let mut lz4 = Lz4Scratch::new();

    let e0 = encode_chunk_into(&ram[0..chunk_bytes], page_size, true, &mut pack, &mut out0, &mut lz4).unwrap();
    let e1 = encode_chunk_into(
        &ram[chunk_bytes..2 * chunk_bytes],
        page_size,
        true,
        &mut pack,
        &mut out1,
        &mut lz4,
    )
    .unwrap();
    let mut e2 = encode_chunk_into(&ram[2 * chunk_bytes..], page_size, true, &mut pack, &mut out2, &mut lz4).unwrap();

    // 1. Illegal high bitmap padding bit with recomputed CRCs -> caught by padding validator.
    out2[0] |= 0x80;
    e2.stored_crc32c = crc32c(&out2[..e2.stored_len as usize]);
    let (_, raw_hdr, dir_bytes, _) = finalize_header_and_directory(
        ram_len as u64,
        page_size as u32,
        (chunk_bytes / page_size) as u32,
        EncodedStateRef::empty(),
        &[e0, e1, e2],
    )
    .unwrap();
    let mut crafted = Vec::new();
    crafted.extend_from_slice(&raw_hdr);
    crafted.extend_from_slice(&dir_bytes);
    crafted.extend_from_slice(&out0[..e0.stored_len as usize]);
    crafted.extend_from_slice(&out1[..e1.stored_len as usize]);
    crafted.extend_from_slice(&out2[..e2.stored_len as usize]);
    let pad_err = decode_slice_to_ram_slice(&crafted, &mut dst, true, &pol).unwrap_err();
    assert!(pad_err.contains("padding bits"), "unexpected err: {pad_err}");

    // 2. Popcount mismatch with valid padding bits and recomputed CRCs.
    out2[0] &= !0x80;
    out2[0] |= 0b0000_0111;
    e2.stored_crc32c = crc32c(&out2[..e2.stored_len as usize]);
    let (_, raw_hdr2, dir_bytes2, _) = finalize_header_and_directory(
        ram_len as u64,
        page_size as u32,
        (chunk_bytes / page_size) as u32,
        EncodedStateRef::empty(),
        &[e0, e1, e2],
    )
    .unwrap();
    let mut crafted2 = Vec::new();
    crafted2.extend_from_slice(&raw_hdr2);
    crafted2.extend_from_slice(&dir_bytes2);
    crafted2.extend_from_slice(&out0[..e0.stored_len as usize]);
    crafted2.extend_from_slice(&out1[..e1.stored_len as usize]);
    crafted2.extend_from_slice(&out2[..e2.stored_len as usize]);
    let pop_err = decode_slice_to_ram_slice(&crafted2, &mut dst, true, &pol).unwrap_err();
    assert!(pop_err.contains("popcount"), "unexpected err: {pop_err}");

    // 3. Corrupted LZ4 block inside chunk with recomputed stored_crc32c -> LZ4 decoder fails closed.
    let mut raw_c = vec![0x41u8; chunk_bytes];
    raw_c[0..32].copy_from_slice(&[0x12u8; 32]);
    let mut lz4_out = vec![0u8; chunk_bytes + 4096];
    let mut lz4_entry = encode_chunk_into(&raw_c, page_size, true, &mut pack, &mut lz4_out, &mut lz4).unwrap();
    assert_eq!(lz4_entry.codec, CHUNK_CODEC_LZ4);
    let b_len = lz4_entry.bitmap_len as usize;
    lz4_out[b_len] = 0x10;
    lz4_out[b_len + 1] = b'X';
    lz4_out[b_len + 2] = 0;
    lz4_out[b_len + 3] = 0;
    lz4_entry.stored_crc32c = crc32c(&lz4_out[..lz4_entry.stored_len as usize]);
    let (_, raw_hdr3, dir_bytes3, _) = finalize_header_and_directory(
        chunk_bytes as u64,
        page_size as u32,
        (chunk_bytes / page_size) as u32,
        EncodedStateRef::empty(),
        &[lz4_entry],
    )
    .unwrap();
    let mut bad_lz4_arc = Vec::new();
    bad_lz4_arc.extend_from_slice(&raw_hdr3);
    bad_lz4_arc.extend_from_slice(&dir_bytes3);
    bad_lz4_arc.extend_from_slice(&lz4_out[..lz4_entry.stored_len as usize]);
    let mut one_chunk_dst = vec![0u8; chunk_bytes];
    assert!(decode_slice_to_ram_slice(&bad_lz4_arc, &mut one_chunk_dst, true, &pol).is_err());

    // 4. Random incompressible chunk falls back cleanly to CHUNK_CODEC_RAW.
    let mut rng = XorShift64::new(0xfeed_face_1234_5678);
    let mut rand_chunk = vec![0u8; chunk_bytes];
    rng.fill_bytes(&mut rand_chunk);
    let raw_entry =
        encode_chunk_into(&rand_chunk, page_size, true, &mut pack, &mut lz4_out, &mut lz4).unwrap();
    assert_eq!(raw_entry.codec, CHUNK_CODEC_RAW);
}

#[test]
fn atomic_temp_file_preserves_committed_file_on_dir_sync_error_and_cleans_up_on_unwind() {
    let dir = unique_tmp_dir("atomic-raii");
    let dst_path = dir.join("committed.bin");
    let payload = b"committed-snapshot-bytes-must-survive-dir-fsync-error";

    // Post-rename directory fsync failure must NEVER truncate or unlink the committed file.
    let target = AtomicTarget::open(&dst_path, "test artifact").unwrap();
    let tmp = target.create_temp("klsn").unwrap();
    write_all_at_retry(tmp.file(), payload, 0).unwrap();
    let err = tmp
        .commit_with_dir_sync(|_fd| Err(io::Error::from_raw_os_error(libc::EIO).to_string()))
        .unwrap_err();
    assert!(err.contains("sync test artifact dir"), "unexpected err: {err}");
    assert_eq!(fs::read(&dst_path).unwrap(), payload);
    assert_no_temp_files(&dir);

    // Unwind/panic inside closure before commit must clean up the sibling temp file.
    let unwind_dst = dir.join("never-committed.bin");
    let panicked = std::panic::catch_unwind(|| {
        let _: Result<(), String> = with_atomic_output_file(&unwind_dst, "unwind test", "klsn", |f| {
            write_all_at_retry(f, b"secret-guest-ram", 0).unwrap();
            panic!("simulated writer unwind");
        });
    });
    assert!(panicked.is_err());
    assert!(!unwind_dst.exists());
    assert_no_temp_files(&dir);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn archive_and_extract_reject_path_aliasing_and_stage_state_before_commit() {
    let dir = unique_tmp_dir("aliasing-and-staging");
    let page_size = 4096usize;
    let chunk_bytes = 64 * 1024;
    let ram = vec![0x42u8; 2 * chunk_bytes];
    let state = b"KIDOSNP1-state-bytes-for-aliasing-tests".to_vec();

    let src_ram = dir.join("ram.bin");
    let src_state = dir.join("state.bin");
    let arc_path = dir.join("ram.klsn");
    fs::write(&src_ram, &ram).unwrap();
    fs::write(&src_state, &state).unwrap();

    let pol = test_policy(4, chunk_bytes);

    // archive_ram_file must reject output aliasing source RAM, source state, or a hardlink to source.
    assert!(archive_ram_file(&src_ram, &src_ram, None, page_size, &pol, false).is_err());
    assert!(archive_ram_file(&src_ram, &src_state, Some(&src_state), page_size, &pol, false).is_err());
    let hardlink_alias = dir.join("ram-hardlink.bin");
    fs::hard_link(&src_ram, &hardlink_alias).unwrap();
    assert!(archive_ram_file(&src_ram, &hardlink_alias, None, page_size, &pol, false).is_err());
    assert_eq!(fs::read(&src_ram).unwrap(), ram);
    assert_eq!(fs::read(&src_state).unwrap(), state);

    // Produce a valid archive with embedded state.
    archive_ram_file(&src_ram, &arc_path, Some(&src_state), page_size, &pol, false).unwrap();

    // extract_ram_file must reject --out == --archive, --state-out == --archive, and --state-out == --out.
    assert!(extract_ram_file(&arc_path, &arc_path, None, &pol, false).is_err());
    let out_ram = dir.join("out-ram.bin");
    assert!(extract_ram_file(&arc_path, &out_ram, Some(&arc_path), &pol, false).is_err());
    assert!(extract_ram_file(&arc_path, &out_ram, Some(&out_ram), &pol, false).is_err());
    assert!(!out_ram.exists());

    // Missing parent dir for --state-out must fail BEFORE committing out_ram.
    let missing_state = dir.join("does-not-exist").join("state.bin");
    assert!(extract_ram_file(&arc_path, &out_ram, Some(&missing_state), &pol, false).is_err());
    assert!(!out_ram.exists());

    // Existing archive bytes remain intact and zero temp files leaked.
    let out_state = dir.join("out-state.bin");
    extract_ram_file(&arc_path, &out_ram, Some(&out_state), &pol, false).unwrap();
    assert_eq!(fs::read(&out_ram).unwrap(), ram);
    assert_eq!(fs::read(&out_state).unwrap(), state);
    assert_no_temp_files(&dir);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parallel_decode_error_worker_unwind_and_o_append_fail_closed() {
    let dir = unique_tmp_dir("parallel-cancel");
    let page_size = 4096usize;
    let chunk_bytes = 64 * 1024;
    let num_chunks = 64usize;
    let ram_len = num_chunks * chunk_bytes;
    let mut ram = vec![0u8; ram_len];
    fill_realistic_ram(&mut ram, page_size);

    let pol = test_policy(8, chunk_bytes);
    let (mut archive, _stats) = encode_ram_slice_to_vec(&ram, None, page_size, &pol).unwrap();

    // 1. Corrupt chunk byte -> parallel workers cancel cleanly and leave no temp files.
    let first_chunk_off = KLSN_HEADER_BYTES + num_chunks * KLSN_DIR_ENTRY_BYTES;
    archive[first_chunk_off + 20] ^= 0xff;

    let bad_arc_path = dir.join("corrupt.klsn");
    fs::write(&bad_arc_path, &archive).unwrap();

    let mut dst_ram = vec![0u8; ram_len];
    assert!(decode_slice_to_ram_slice(&archive, &mut dst_ram, true, &pol).is_err());

    let out_ram_path = dir.join("never-committed-ram.bin");
    let err = extract_ram_file(&bad_arc_path, &out_ram_path, None, &pol, false).unwrap_err();
    assert!(err.contains("CRC32C mismatch"), "unexpected err: {err}");
    assert!(!out_ram_path.exists());
    assert_no_temp_files(&dir);

    // 2. O_APPEND destination FD must be rejected before writing.
    let append_path = dir.join("append.klsn");
    let append_file = OpenOptions::new()
        .create(true)
        .write(true)
        .custom_flags(libc::O_APPEND)
        .open(&append_path)
        .unwrap();
    let app_err =
        encode_ram_slice_to_file(&ram[..chunk_bytes], None, page_size, &pol, &append_file, false)
            .unwrap_err();
    assert!(app_err.contains("O_APPEND"), "unexpected err: {app_err}");

    // 3. Worker unwind inside run_parallel_chunk_stream must wake writer & exit cleanly without deadlock.
    let cancelled = AtomicBool::new(false);
    let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_parallel_chunk_stream(
            ParallelStreamConfig {
                num_chunks: 32,
                read_buf_len: 0,
                pack_buf_len: 64,
                max_chunk_out: 128,
                workers: 4,
            },
            &cancelled,
            |idx, _, _, _, _| {
                if idx == 3 {
                    panic!("simulated worker unwind");
                }
                Ok(KlsnDirEntry::zero_chunk())
            },
            |_, _, _| Ok(()),
        )
    }));
    // Either `run_parallel_chunk_stream` catches the cancel error via `StreamCancelGuard` or
    // `std::thread::scope` propagates the panic after joining all threads without deadlocking.
    assert!(unwind_res.is_err() || matches!(unwind_res, Ok(Err(_))));
    assert!(cancelled.load(Ordering::Acquire));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn snapshot_codec_policy_respects_local_fork_and_chip_classes() {
    // 1. Quad-core SBC (e.g., 4x Cortex-A76).
    let sbc_hw = HardwareProfile {
        total_cpus: 4,
        perf_cpus: 4,
        eff_cpus: 0,
        is_heterogeneous: false,
        cpu0_is_perf: true,
        simd_scanner: SimdScannerKind::Neon64,
        hw_crc32c: true,
        page_size: 4096,
    };
    let sbc_local = SnapshotCodecPolicy::resolve(&sbc_hw, TransferTarget::LocalFork, 4 << 30);
    assert_eq!(sbc_local.mode, SnapshotCodecMode::RawSparse);
    assert_eq!(sbc_local.chip_class, ChipClass::SmallSbc);
    // LocalFork + Lz4Chunked override must fail closed.
    assert!(sbc_local
        .clone()
        .with_overrides(None, None, Some(SnapshotCodecMode::Lz4Chunked))
        .is_err());

    let sbc_arch = SnapshotCodecPolicy::resolve(&sbc_hw, TransferTarget::ArchiveStorage, 4 << 30);
    assert_eq!(sbc_arch.mode, SnapshotCodecMode::Lz4Chunked);
    assert_eq!(sbc_arch.worker_threads, SMALL_SBC_MAX_WORKERS);

    // 2. Heterogeneous 8P+4E SoC where CPU 0 is a P-core: reserves CPU 0 + 4 E-cores -> 7 workers.
    let mut cpus = Vec::new();
    for id in 0..8 {
        cpus.push(HostCpuInfo::online_cpu(
            id,
            Some(0x410f_d820),
            Some(1024),
            Some(2_600_000),
        ));
    }
    for id in 8..12 {
        cpus.push(HostCpuInfo::online_cpu(
            id,
            Some(0x410f_d050),
            Some(420),
            Some(1_800_000),
        ));
    }
    let hetero_topo = HostCpuTopology::from_cpus(cpus);
    let hetero_hw =
        HardwareProfile::from_topology(&hetero_topo, SimdScannerKind::Neon64, true, 4096);
    assert_eq!(hetero_hw.chip_class(), ChipClass::Heterogeneous);
    assert_eq!(hetero_hw.perf_cpus, 8);
    assert_eq!(hetero_hw.eff_cpus, 4);
    assert!(hetero_hw.cpu0_is_perf);
    let hetero_pol =
        SnapshotCodecPolicy::resolve(&hetero_hw, TransferTarget::NetworkMigration, 4 << 30);
    assert_eq!(hetero_pol.mode, SnapshotCodecMode::Lz4Chunked);
    assert_eq!(hetero_pol.worker_threads, 7);

    // 3. Multi-tier Apple-style 6+12 host (`eff_cpus > perf_cpus`, `cpu0_is_perf = false`) -> 8 workers.
    let multi_tier_hw = HardwareProfile {
        total_cpus: 18,
        perf_cpus: 6,
        eff_cpus: 12,
        is_heterogeneous: true,
        cpu0_is_perf: false,
        simd_scanner: SimdScannerKind::Neon64,
        hw_crc32c: true,
        page_size: 16384,
    };
    let mt_pol =
        SnapshotCodecPolicy::resolve(&multi_tier_hw, TransferTarget::ArchiveStorage, 4 << 30);
    assert_eq!(mt_pol.chip_class, ChipClass::Heterogeneous);
    assert_eq!(mt_pol.worker_threads, MAX_CODEC_WORKERS);

    // 4. Homogeneous high-core host caps at MAX_CODEC_WORKERS, clamps to 1 for tiny RAM.
    let big_hw = HardwareProfile {
        total_cpus: 32,
        perf_cpus: 32,
        eff_cpus: 0,
        is_heterogeneous: false,
        cpu0_is_perf: true,
        simd_scanner: SimdScannerKind::Avx2,
        hw_crc32c: true,
        page_size: 4096,
    };
    let big_pol = SnapshotCodecPolicy::resolve(&big_hw, TransferTarget::ArchiveStorage, 4 << 30);
    assert_eq!(big_pol.chip_class, ChipClass::HighCoreDesktopOrServer);
    assert_eq!(big_pol.worker_threads, MAX_CODEC_WORKERS);

    let tiny_pol = SnapshotCodecPolicy::resolve(&big_hw, TransferTarget::ArchiveStorage, 64 * 1024);
    assert_eq!(tiny_pol.mode, SnapshotCodecMode::RawSparse);
    assert_eq!(tiny_pol.worker_threads, 1);

    // 5. Overrides validation + JSON formatting.
    let custom = big_pol
        .clone()
        .with_overrides(
            Some(4),
            Some(4 * 1024 * 1024),
            Some(SnapshotCodecMode::Lz4Chunked),
        )
        .unwrap();
    assert_eq!(custom.worker_threads, 4);
    assert_eq!(custom.chunk_bytes, 4 * 1024 * 1024);
    let json = custom.to_json();
    assert!(json.contains("\"mode\":\"lz4-chunked\""));
    assert!(json.contains("\"worker_threads\":4"));

    assert!(big_pol.clone().with_overrides(Some(0), None, None).is_err());
    assert!(big_pol.clone().with_overrides(Some(65), None, None).is_err());
    assert!(big_pol.clone().with_overrides(None, Some(300_000), None).is_err());
    assert_eq!(TransferTarget::parse("local-fork").unwrap(), TransferTarget::LocalFork);
    assert_eq!(TransferTarget::parse("archive").unwrap(), TransferTarget::ArchiveStorage);
    assert_eq!(TransferTarget::parse("network").unwrap(), TransferTarget::NetworkMigration);
    assert!(TransferTarget::parse("bogus").is_err());
    assert_eq!(SnapshotCodecMode::parse("raw").unwrap(), SnapshotCodecMode::RawSparse);
    assert_eq!(SnapshotCodecMode::parse("lz4").unwrap(), SnapshotCodecMode::Lz4Chunked);
    assert!(SnapshotCodecMode::parse("bogus").is_err());
}
