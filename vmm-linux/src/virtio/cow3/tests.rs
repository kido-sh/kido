use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cow_io::{CowError, IsolationProfile, COW_BLOCK_SIZE_USIZE};
use crate::cow3::cli::{resolve_cow3_cli_patch, run_cow3_cli};
use crate::cow3::config::{Cow3Config, Cow3ConfigPatch, Cow3Profile};
use crate::cow3::disk::{
    generate_strict_key_file, read_strict_key_file, write_tip_file_atomic, Cow3Arena, Cow3Disk,
    DirtyBlock, EpochLease, HEADER_FILE_NAME, MANIFEST_FILE_NAME,
};
use crate::cow3::format::Cow3Descriptor;
use crate::crypto::{read_urandom_seed, ZeroizingKey};

fn unique_tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "kido-cow3-test-{tag}-{}-{nanos}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_pattern_base(path: &std::path::Path, size: usize) -> Vec<u8> {
    let mut data = vec![0u8; size];
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i / 4096) as u8).wrapping_mul(31).wrapping_add((i % 251) as u8);
    }
    std::fs::write(path, &data).unwrap();
    data
}

#[test]
fn config_conf_parser_presets_and_strict_dedup_rejection() {
    let balanced = Cow3Config::for_profile(Cow3Profile::Balanced);
    assert!(balanced.validate().is_ok());
    let large = Cow3Config::for_profile(Cow3Profile::LargeBlob);
    assert!(large.validate().is_ok());
    let ephem = Cow3Config::for_profile(Cow3Profile::Ephemeral);
    assert!(ephem.validate().is_ok());

    let conf = r#"
        # Sample kido-disk.conf
        profile = balanced
        block_size = 64KiB # inline comment
        subcluster_count = 16
        segment_max_bytes = '16M'
        fd_lru_cap = 24
        radix_cache_entries = 2048
        read_coalesce_bytes = "2M"
        gc_live_ratio_pct = 45
        gc_geometric_ratio = 3
        gc_grace_epochs = 4
        dedup_offline = on
        isolation = standard
        ram_budget = 64MiB
        disk_quota = 2G
        sync_mode = full
    "#;
    let parsed = Cow3Config::parse_conf_str(conf).unwrap();
    assert_eq!(parsed.profile, Cow3Profile::Balanced);
    assert_eq!(parsed.block_bytes, 65_536);
    assert_eq!(parsed.subcluster_bits, 16);
    assert_eq!(parsed.segment_max_bytes, 16 * 1024 * 1024);
    assert_eq!(parsed.fd_lru_cap, 24);
    assert_eq!(parsed.radix_cache_entries, 2048);
    assert_eq!(parsed.read_coalesce_bytes, 2 * 1024 * 1024);
    assert_eq!(parsed.gc_live_ratio_pct, 45);
    assert_eq!(parsed.gc_geometric_ratio, 3);
    assert_eq!(parsed.gc_grace_epochs, 4);
    assert!(parsed.dedup_offline);
    assert_eq!(parsed.ram_budget, 64 * 1024 * 1024);
    assert_eq!(parsed.disk_quota, 2 * 1024 * 1024 * 1024);
    assert!(parsed.sync_on_commit);

    let mut overridden = parsed.clone();
    overridden
        .apply_disk_opt("fd_lru_cap=16,sync_mode=none")
        .unwrap();
    assert_eq!(overridden.fd_lru_cap, 16);
    assert!(!overridden.sync_on_commit);

    // Strict mode forbids offline dedup.
    let bad_strict = "isolation = strict\ndedup_offline = on\n";
    assert!(Cow3Config::parse_conf_str(bad_strict).is_err());

    // Unknown key fails closed.
    assert!(Cow3Config::parse_conf_str("mystery_knob = 42\n").is_err());

    // Mismatched subcluster_bits for 4K block fails closed.
    assert!(Cow3Config::parse_conf_str("block_size = 4K\nsubcluster_count = 16\n").is_err());
}

#[test]
fn all_four_layouts_rw_tombstone_and_subcluster_zero_rmw() {
    let dir = unique_tmp_dir("layouts");
    let base_path = dir.join("base.img");
    let disk_size = 2 * 1024 * 1024usize;
    let base_data = write_pattern_base(&base_path, disk_size);

    let layouts = [
        ("4k", Cow3Config::layout_4k()),
        ("64k-sub4k", Cow3Config::layout_64k_sub4k()),
        ("64k-naive", Cow3Config::layout_64k_naive()),
        ("256k-naive", Cow3Config::layout_256k_naive()),
    ];

    let mut written_4k_single_sub = 0u64;
    let mut written_64k_naive_single = 0u64;

    for (name, mut cfg) in layouts {
        cfg.sync_on_commit = false;
        let arena_dir = dir.join(format!("arena-{name}"));
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg.clone(), None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

        // Snapshot 1: write a single 4 KiB block at subcluster 3 of cluster 2.
        let off1 = (2 * 65_536 + 3 * 4096) as u64;
        let pat1 = vec![0xA1u8; 4096];
        disk.arena().reset_io_counters();
        disk.write_at(off1, &pat1).unwrap();
        let s1 = disk.commit_snapshot().unwrap();
        let bytes_s1 = disk.arena().phys_bytes_written();
        if name == "64k-sub4k" {
            written_4k_single_sub = bytes_s1;
        } else if name == "64k-naive" {
            written_64k_naive_single = bytes_s1;
        }

        // Snapshot 2: write subcluster 11 of the same cluster + unaligned 512B write + discard subcluster 3.
        let off2 = (2 * 65_536 + 11 * 4096) as u64;
        let pat2 = vec![0xB2u8; 4096];
        disk.write_at(off2, &pat2).unwrap();
        let unaligned_off = 512u64;
        let pat_unaligned = vec![0xCCu8; 1024];
        disk.write_at(unaligned_off, &pat_unaligned).unwrap();
        disk.discard_range(off1, 4096).unwrap();
        let s2 = disk.commit_snapshot().unwrap();

        // Verify full disk image at s2.
        let mut expected_s2 = base_data.clone();
        expected_s2[off2 as usize..off2 as usize + 4096].fill(0xB2);
        expected_s2[unaligned_off as usize..unaligned_off as usize + 1024].fill(0xCC);
        expected_s2[off1 as usize..off1 as usize + 4096].fill(0x00);
        let mut got_s2 = vec![0u8; disk_size];
        disk.read_at(0, &mut got_s2).unwrap();
        assert_eq!(got_s2, expected_s2, "layout {name} s2 mismatch");

        // Verify s1 is untouched and still returns pat1 at off1.
        let mut expected_s1 = base_data.clone();
        expected_s1[off1 as usize..off1 as usize + 4096].fill(0xA1);
        let mut got_s1 = vec![0u8; disk_size];
        disk.arena_mut().read_snapshot_range(s1, 0, &mut got_s1).unwrap();
        assert_eq!(got_s1, expected_s1, "layout {name} s1 mismatch");

        // Reopen from disk and re-verify both snapshots.
        drop(disk);
        let reopened = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        let mut rdisk = Cow3Disk::from_arena(reopened, Some(s2), true).unwrap();
        let mut got_reopen = vec![0u8; disk_size];
        rdisk.read_at(0, &mut got_reopen).unwrap();
        assert_eq!(got_reopen, expected_s2, "layout {name} reopen mismatch");
    }

    // Subcluster 64K writes only 4K data (+ seg hdr + 2 radix nodes), whereas naive 64K writes 64K data.
    assert!(
        written_4k_single_sub + 48 * 1024 <= written_64k_naive_single,
        "expected subcluster mode ({written_4k_single_sub} B) to avoid 64K RMW ({written_64k_naive_single} B)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn depth_1000_bounded_fds_and_intermediate_snapshot_delete() {
    let dir = unique_tmp_dir("depth1000");
    let base_path = dir.join("base.img");
    let disk_size = 8 * 1024 * 1024usize;
    let base_data = write_pattern_base(&base_path, disk_size);

    let mut cfg = Cow3Config::layout_64k_sub4k();
    cfg.segment_max_bytes = 1024 * 1024; // 1 MiB segments to exercise rotation & FD LRU
    cfg.fd_lru_cap = 8;
    cfg.radix_cache_entries = 256;
    cfg.sync_on_commit = false;

    let arena_dir = dir.join("arena");
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

    // Build a 1,000-deep snapshot chain, mutating 1 distinct 4 KiB block per depth.
    let mut snap_ids = Vec::with_capacity(1000);
    for depth in 1..=1000u64 {
        let blk = (depth - 1) % 2048;
        let mut page = [0u8; COW_BLOCK_SIZE_USIZE];
        page[0..8].copy_from_slice(&depth.to_le_bytes());
        page[8..].fill((depth & 0xff) as u8);
        disk.write_at(blk * 4096, &page).unwrap();
        let sid = disk.commit_snapshot().unwrap();
        snap_ids.push(sid);
    }

    assert_eq!(disk.arena().snapshot_count(), 1000);
    assert!(
        disk.arena().open_ro_fd_count() <= 8,
        "RO open FDs {} exceeded LRU cap 8",
        disk.arena().open_ro_fd_count()
    );

    // Delete all 500 odd-depth intermediate snapshots (S1, S3, ..., S999).
    for &sid in snap_ids.iter().step_by(2) {
        disk.arena_mut().delete_snapshot(sid).unwrap();
    }
    assert_eq!(disk.arena().snapshot_count(), 500);

    // Verify surviving even snapshots across the full depth range (2, 10, 100, 500, 1000).
    let mut buf = [0u8; COW_BLOCK_SIZE_USIZE];
    for check_depth in [2u64, 10, 100, 500, 1000] {
        let sid = snap_ids[(check_depth - 1) as usize];
        // Check a block written at an odd ancestor depth (check_depth - 1) that was deleted!
        let odd_ancestor = check_depth - 1;
        let blk = odd_ancestor - 1;
        disk.arena_mut()
            .read_snapshot_range(sid, blk * 4096, &mut buf)
            .unwrap();
        assert_eq!(
            u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            odd_ancestor,
            "even child snap {sid} lost data inherited from deleted odd parent {odd_ancestor}"
        );
        // Check own block written at check_depth.
        let own_blk = check_depth - 1;
        disk.arena_mut()
            .read_snapshot_range(sid, own_blk * 4096, &mut buf)
            .unwrap();
        assert_eq!(
            u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            check_depth
        );
        // Check an untouched base block at the tail of the disk.
        let tail_off = (disk_size - 4096) as u64;
        disk.arena_mut()
            .read_snapshot_range(sid, tail_off, &mut buf)
            .unwrap();
        assert_eq!(&buf[..], &base_data[disk_size - 4096..]);
    }
    assert!(
        disk.arena().open_ro_fd_count() <= 8,
        "RO open FDs {} exceeded LRU cap 8 after depth reads",
        disk.arena().open_ro_fd_count()
    );

    // Reopen and verify persistence.
    drop(disk);
    let mut reopened = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
    assert_eq!(reopened.snapshot_count(), 500);
    reopened
        .read_snapshot_range(snap_ids[999], 998 * 4096, &mut buf)
        .unwrap();
    assert_eq!(u64::from_le_bytes(buf[0..8].try_into().unwrap()), 999);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gc_compaction_offline_dedup_and_epoch_lease_protection() {
    let dir = unique_tmp_dir("gc");
    let base_path = dir.join("base.img");
    let disk_size = 4 * 1024 * 1024usize;
    let _base_data = write_pattern_base(&base_path, disk_size);

    let mut cfg = Cow3Config::layout_4k();
    cfg.segment_max_bytes = 1024 * 1024;
    cfg.gc_live_ratio_pct = 60;
    cfg.gc_grace_epochs = 1;
    cfg.dedup_offline = true;
    cfg.sync_on_commit = false;

    let arena_dir = dir.join("arena");
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

    // Write 3 x 512 KiB snapshots to rotate across multiple 1 MiB segments,
    // creating dead overwritten blocks and duplicate identical blocks across sibling regions.
    let shared_blk = vec![0x5Au8; 4096];
    let mut dead_snaps = Vec::new();
    for round in 0..4u64 {
        let mut chunk = vec![0x10 + round as u8; 512 * 1024];
        // Plant identical 4 KiB blocks in two offsets for offline dedup during compaction.
        chunk[0..4096].copy_from_slice(&shared_blk);
        chunk[4096..8192].copy_from_slice(&shared_blk);
        disk.write_at(0, &chunk).unwrap();
        let sid = disk.commit_snapshot().unwrap();
        if round < 3 {
            dead_snaps.push(sid);
        }
    }
    let keep_snap = disk.active_snap_id();
    let bytes_before_gc = disk.arena().total_segment_bytes().unwrap();

    // Delete the 3 superseded snapshots so old segments become dead/sparse.
    for sid in dead_snaps {
        disk.arena_mut().delete_snapshot(sid).unwrap();
    }

    // Acquire an external reader lease pinned at epoch 0 so GC cannot unlink quarantined segments yet.
    let old_lease = EpochLease::acquire(&disk.arena().leases_dir(), 0).unwrap();
    let gc1 = disk.arena_mut().run_gc().unwrap();
    assert!(
        gc1.dead_segments_quarantined > 0 || gc1.segments_compacted > 0,
        "expected GC to quarantine or compact dead segments: {gc1:?}"
    );
    assert_eq!(
        gc1.segments_unlinked, 0,
        "GC must not unlink quarantined segments while an older epoch lease is active"
    );

    // Release old lease, drop disk's lease by moving arena out, advance epoch past grace window, and reclaim.
    drop(old_lease);
    drop(disk);

    let mut arena = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
    // Create + delete one tiny snapshot to advance epoch past gc_grace_epochs=1.
    let mut dummy = std::collections::BTreeMap::new();
    dummy.insert(1000u64, crate::cow3::DirtyBlock::Data(Box::new([0x77u8; 4096])));
    let tmp_s = arena.commit_dirty_blocks(keep_snap, &dummy).unwrap();
    arena.delete_snapshot(tmp_s).unwrap();
    // Create one more epoch advance so dead_epoch + 1 <= current_epoch.
    let tmp_s2 = arena.commit_dirty_blocks(keep_snap, &dummy).unwrap();
    arena.delete_snapshot(tmp_s2).unwrap();

    let gc2 = arena.run_gc().unwrap();
    assert!(
        gc2.segments_unlinked > 0 && gc2.bytes_reclaimed > 0,
        "expected GC to unlink quarantined segments after lease release: {gc2:?}"
    );
    let bytes_after_gc = arena.total_segment_bytes().unwrap();
    assert!(
        bytes_after_gc < bytes_before_gc,
        "expected arena size to shrink after GC ({bytes_after_gc} < {bytes_before_gc})"
    );

    // Verify surviving snapshot data is 100% intact after compaction and unlink.
    let mut verify = vec![0u8; 512 * 1024];
    arena.read_snapshot_range(keep_snap, 0, &mut verify).unwrap();
    assert_eq!(&verify[0..4096], &shared_blk[..]);
    assert_eq!(&verify[4096..8192], &shared_blk[..]);
    assert!(verify[8192..].iter().all(|&b| b == 0x13));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn crash_recovery_torn_manifest_tail_and_midlog_corruption_rejection() {
    let dir = unique_tmp_dir("crash-manifest");
    let base_path = dir.join("base.img");
    let disk_size = 512 * 1024usize;
    let _base_data = write_pattern_base(&base_path, disk_size);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = true;
    let arena_dir = dir.join("arena");
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

    let mut snaps = Vec::new();
    for i in 1..=5u8 {
        disk.write_at((i as u64) * 4096, &vec![i.wrapping_mul(17); 4096])
            .unwrap();
        snaps.push(disk.commit_snapshot().unwrap());
    }
    drop(disk);

    let man_path = arena_dir.join(MANIFEST_FILE_NAME);
    let orig_man = std::fs::read(&man_path).unwrap();

    // Case 1: Truncate the final snapshot record mid-payload (simulating power loss mid-append).
    std::fs::write(&man_path, &orig_man[..orig_man.len() - 19]).unwrap();
    {
        let mut recovered = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        assert!(recovered.recovered_torn_tail());
        assert_eq!(recovered.snapshot_count(), 4);
        assert_eq!(recovered.latest_snap_id(), snaps[3]);
        let mut blk = [0u8; 4096];
        recovered.read_snapshot_range(snaps[3], 4 * 4096, &mut blk).unwrap();
        assert!(blk.iter().all(|&b| b == 4 * 17));
    }

    // Case 2: Corrupt a byte inside the very last record (CRC mismatch on tail).
    let mut bad_tail = orig_man.clone();
    let tail_idx = bad_tail.len() - 10;
    bad_tail[tail_idx] ^= 0xff;
    std::fs::write(&man_path, &bad_tail).unwrap();
    {
        let recovered = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        assert!(recovered.recovered_torn_tail());
        assert_eq!(recovered.snapshot_count(), 4);
    }

    // Case 3: Corrupt a byte in the MIDDLE of the manifest (first record) while later records follow -> MUST fail closed!
    let mut bad_mid = orig_man.clone();
    bad_mid[24] ^= 0x55;
    std::fs::write(&man_path, &bad_mid).unwrap();
    assert!(
        Cow3Arena::open(&arena_dir, &base_path, None, false, None).is_err(),
        "mid-log manifest corruption must fail closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_aes256_xts_encryption_wrong_key_and_crash_tweak_rotation() {
    let dir = unique_tmp_dir("strict-xts");
    let base_path = dir.join("base.img");
    let disk_size = 512 * 1024usize;
    let _base_data = write_pattern_base(&base_path, disk_size);

    let mut cfg = Cow3Config::layout_64k_sub4k();
    cfg.isolation = IsolationProfile::Strict;
    cfg.dedup_offline = false;
    cfg.ram_budget = 4096; // force spill on >1 dirty block
    cfg.disk_quota = 16 * 1024; // 4-block quota
    cfg.sync_on_commit = true;

    let key = read_urandom_seed().unwrap();
    let arena_dir = dir.join("arena");
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg.clone(), Some(key)).unwrap();
    let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

    let secret_marker = b"SUPER_SECRET_TENANT_KEY_MATERIAL_99887766";
    let mut secret_blk = [0u8; 4096];
    for chunk in secret_blk.chunks_mut(secret_marker.len()) {
        let n = chunk.len().min(secret_marker.len());
        chunk[..n].copy_from_slice(&secret_marker[..n]);
    }
    disk.write_at(0, &secret_blk).unwrap();
    disk.write_at(4096, &secret_blk).unwrap(); // triggers encrypted spill (ram_budget = 4K)
    disk.write_at(8192, &secret_blk).unwrap();
    disk.write_at(12288, &secret_blk).unwrap();
    // 5th block exceeds 16 KiB disk_quota -> ENOSPC!
    assert_eq!(disk.write_at(16384, &secret_blk), Err(CowError::NoSpace));

    let s1 = disk.commit_snapshot().unwrap();
    let seg_id_1 = disk.arena().header().arena_uuid;
    assert_ne!(seg_id_1, [0u8; 16]);
    drop(disk);

    // Scan every segment file on disk: plaintext marker MUST NOT appear anywhere.
    let segs_dir = arena_dir.join("segs");
    let mut seg_files = Vec::new();
    for entry in std::fs::read_dir(&segs_dir).unwrap() {
        let path = entry.unwrap().path();
        let raw = std::fs::read(&path).unwrap();
        assert!(
            !raw.windows(secret_marker.len()).any(|w| w == secret_marker),
            "plaintext secret leaked into strict segment '{}'",
            path.display()
        );
        seg_files.push(path);
    }
    assert!(!seg_files.is_empty());

    // Wrong key or missing key fails closed.
    let mut wrong_key = key;
    wrong_key[0] ^= 0x01;
    assert!(Cow3Arena::open(&arena_dir, &base_path, None, false, None).is_err());
    assert!(Cow3Arena::open(&arena_dir, &base_path, None, false, Some(wrong_key)).is_err());

    // Simulate an uncommitted crash tail on segment 1 so reopen MUST rotate to fresh seg_id (zero XTS tweak reuse).
    {
        let seg1 = segs_dir.join("seg-00000001.kc3");
        let f = OpenOptions::new().read(true).write(true).open(&seg1).unwrap();
        let len = f.metadata().unwrap().len();
        f.write_all_at(&[0xEEu8; 4096], len).unwrap();
    }

    let reopened = Cow3Arena::open(&arena_dir, &base_path, None, false, Some(key)).unwrap();
    let mut rdisk = Cow3Disk::from_arena(reopened, Some(s1), false).unwrap();
    let mut got = [0u8; 4096];
    rdisk.read_at(0, &mut got).unwrap();
    assert_eq!(got, secret_blk);
    rdisk.read_at(4096, &mut got).unwrap();
    assert_eq!(got, secret_blk);

    // Next commit must write into a new segment file (> seg 1), never reusing seg 1's uncommitted tail offset.
    rdisk.write_at(32768, &[0x42u8; 4096]).unwrap();
    let s2 = rdisk.commit_snapshot().unwrap();
    assert!(segs_dir.join("seg-00000002.kc3").exists());
    rdisk.arena_mut().read_snapshot_range(s2, 32768, &mut got).unwrap();
    assert!(got.iter().all(|&b| b == 0x42));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn descriptor_handle_validation_and_open_by_handle() {
    let dir = unique_tmp_dir("desc");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    // Reject traversal, absolute path, and NUL in descriptor.
    assert!(Cow3Descriptor {
        snap_id: 1,
        arena_rel: "../escape".to_string()
    }
    .encode()
    .is_err());
    assert!(Cow3Descriptor {
        snap_id: 1,
        arena_rel: "/etc/passwd".to_string()
    }
    .encode()
    .is_err());
    assert!(Cow3Descriptor {
        snap_id: 1,
        arena_rel: "a\0b".to_string()
    }
    .encode()
    .is_err());

    let arena_dir = dir.join("my.arena");
    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = false;
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
    disk.write_at(4096, &[0x99u8; 4096]).unwrap();
    let s1 = disk.commit_snapshot().unwrap();
    disk.write_at(4096, &[0x88u8; 4096]).unwrap();
    let _s2 = disk.commit_snapshot().unwrap();

    let desc_path = dir.join("snap1.kc3");
    disk.arena().write_descriptor(&desc_path, s1, "my.arena").unwrap();
    drop(disk);

    // Opening via descriptor pins to s1 (0x99), while opening via header.kc3 opens latest s2 (0x88).
    let mut d1 = Cow3Disk::open_from_path(&desc_path, &base_path, None, true, None).unwrap();
    let mut buf = [0u8; 4096];
    d1.read_at(4096, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x99));

    let hdr_path = arena_dir.join(HEADER_FILE_NAME);
    let mut d2 = Cow3Disk::open_from_path(&hdr_path, &base_path, None, true, None).unwrap();
    d2.read_at(4096, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x88));

    // Corrupt descriptor CRC fails closed.
    let mut raw = std::fs::read(&desc_path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    let bad_path = dir.join("bad.kc3");
    let _ = File::create(&bad_path);
    std::fs::write(&bad_path, &raw).unwrap();
    assert!(Cow3Disk::open_from_path(&bad_path, &base_path, None, true, None).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fanout_1000_branches_visits_shared_subtrees_once_and_dedups_siblings() {
    let dir = unique_tmp_dir("fanout1000");
    let base_path = dir.join("base.img");
    let disk_size = 10 * 1024 * 1024usize;
    let _base = write_pattern_base(&base_path, disk_size);

    let mut cfg = Cow3Config::layout_4k();
    cfg.segment_max_bytes = 1024 * 1024;
    cfg.gc_live_ratio_pct = 75;
    cfg.gc_grace_epochs = 0;
    cfg.dedup_offline = true;
    cfg.sync_on_commit = false;

    let arena_dir = dir.join("arena");
    let mut arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();

    // Seed root snapshot across 4 distinct leaves (leaf 0, 1, 2, 3 -> 5 nodes total: 1 L1 + 4 leaves).
    let mut root_dirty = std::collections::BTreeMap::new();
    for leaf_idx in 0..4u64 {
        let blk = leaf_idx * 510 + 1;
        root_dirty.insert(blk, crate::cow3::DirtyBlock::Data(Box::new([0x22u8; 4096])));
    }
    let root_snap = arena.commit_dirty_blocks(0, &root_dirty).unwrap();

    // Create 1,000 sibling branches off `root_snap`, each mutating only leaf 0 (block 10)
    // with identical payload, leaving leaves 1..3 shared across all 1,001 snapshots.
    let mut one_dirty = std::collections::BTreeMap::new();
    one_dirty.insert(10u64, crate::cow3::DirtyBlock::Data(Box::new([0xABu8; 4096])));
    let mut siblings = Vec::with_capacity(1000);
    for _ in 0..1000 {
        siblings.push(arena.commit_dirty_blocks(root_snap, &one_dirty).unwrap());
    }
    assert_eq!(arena.snapshot_count(), 1001);

    // Mark pass visits the 3 shared leaves ONCE across all 1,001 snapshots
    // (1001 * 2 unique L1+leaf0 + 3 shared leaves = 2005, vs 5005 without visited-node dedup).
    let gc_mark = arena.run_gc().unwrap();
    assert_eq!(gc_mark.live_snaps, 1001);
    assert_eq!(gc_mark.visited_radix_nodes, 2005);

    // Delete 500 sibling snapshots so sealed segments drop to ~50% live ratio (< 75%),
    // triggering sparse compaction + offline sibling block deduplication.
    for &sid in siblings.iter().step_by(2) {
        arena.delete_snapshot(sid).unwrap();
    }
    let gc_compact = arena.run_gc().unwrap();
    assert!(
        gc_compact.segments_compacted > 0,
        "expected sparse segments to compact: {gc_compact:?}"
    );
    assert!(
        gc_compact.dedup_extents_saved >= 400,
        "expected offline dedup across identical surviving sibling branches: {gc_compact:?}"
    );

    // Verify a surviving sibling still reads both its own block and shared leaves bit-exact.
    let survivor = siblings[1];
    let mut buf = [0u8; 4096];
    arena.read_snapshot_range(survivor, 10 * 4096, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0xAB));
    arena.read_snapshot_range(survivor, (3 * 510 + 1) * 4096, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x22));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn manifest_corruption_fail_closed_checkpoint_and_midlog_rec_len() {
    let dir = unique_tmp_dir("manifest-corrupt");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let arena_dir = dir.join("arena");
    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = false;
    {
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg.clone(), None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
        for i in 0..3u64 {
            disk.write_at(i * 4096, &[(0x40 + i) as u8; 4096]).unwrap();
            disk.commit_snapshot().unwrap();
        }
        disk.arena_mut().checkpoint_manifest().unwrap();
    }

    let manifest_path = arena_dir.join("manifest.log");
    let clean_checkpoint = std::fs::read(&manifest_path).unwrap();
    assert!(clean_checkpoint.len() > 16);

    // 1. Corrupted REC_CHECKPOINT MUST fail closed and NEVER truncate manifest.log to 0.
    let mut bad_ckpt = clean_checkpoint.clone();
    let mid = bad_ckpt.len() / 2;
    bad_ckpt[mid] ^= 0xff;
    std::fs::write(&manifest_path, &bad_ckpt).unwrap();
    let err = Cow3Arena::open(&arena_dir, &base_path, None, false, None);
    assert!(err.is_err(), "corrupted REC_CHECKPOINT must fail closed");
    assert_eq!(
        std::fs::metadata(&manifest_path).unwrap().len(),
        bad_ckpt.len() as u64,
        "corrupted REC_CHECKPOINT must not truncate manifest.log"
    );

    // 2. Restore clean checkpoint, append 2 snapshots, then corrupt an earlier frame's rec_len
    //    past EOF while valid frames exist after it -> MUST fail closed without truncating!
    std::fs::write(&manifest_path, &clean_checkpoint).unwrap();
    let after_ckpt_len = clean_checkpoint.len();
    {
        let arena = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
        disk.write_at(4 * 4096, &[0xA1u8; 4096]).unwrap();
        disk.commit_snapshot().unwrap();
        disk.write_at(5 * 4096, &[0xA2u8; 4096]).unwrap();
        disk.commit_snapshot().unwrap();
    }
    let with_appends = std::fs::read(&manifest_path).unwrap();
    assert!(with_appends.len() > after_ckpt_len + 64);
    // 2a. Corrupt rec_len (bytes 4..8 of the first appended frame) past EOF while a valid
    //     subsequent frame exists -> MUST fail closed without truncating!
    let mut with_big_len = with_appends.clone();
    with_big_len[after_ckpt_len + 4..after_ckpt_len + 8]
        .copy_from_slice(&(1024u32 * 1024).to_le_bytes());
    std::fs::write(&manifest_path, &with_big_len).unwrap();
    let err2 = Cow3Arena::open(&arena_dir, &base_path, None, false, None);
    assert!(
        err2.is_err(),
        "mid-log oversized rec_len with later valid frames must fail closed"
    );
    assert_eq!(
        std::fs::metadata(&manifest_path).unwrap().len(),
        with_big_len.len() as u64,
        "mid-log oversized rec_len must not truncate later frames"
    );

    // 2b. Corrupt rec_len (bytes 4..8) to a short valid-range length (16 B) while a valid
    //     subsequent frame exists -> MUST fail closed without truncating!
    let mut with_short_len = with_appends.clone();
    with_short_len[after_ckpt_len + 4..after_ckpt_len + 8].copy_from_slice(&16u32.to_le_bytes());
    std::fs::write(&manifest_path, &with_short_len).unwrap();
    assert!(
        Cow3Arena::open(&arena_dir, &base_path, None, false, None).is_err(),
        "mid-log short rec_len with later valid frames must fail closed"
    );
    assert_eq!(
        std::fs::metadata(&manifest_path).unwrap().len(),
        with_short_len.len() as u64,
        "mid-log short rec_len must not truncate later frames"
    );

    // 3. Non-zero < 16B garbage at offset 0 MUST fail closed.
    std::fs::write(&manifest_path, [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]).unwrap();
    assert!(
        Cow3Arena::open(&arena_dir, &base_path, None, false, None).is_err(),
        "non-zero short garbage at manifest offset 0 must fail closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn symlink_containment_blocks_intermediate_dirs_segs_leases_and_bad_seg_ids() {
    use std::os::unix::fs::symlink;

    let dir = unique_tmp_dir("symlink-contain");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let outside_dir = dir.join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let real_arena = outside_dir.join("arena");
    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = false;
    {
        let arena = Cow3Arena::create(&real_arena, &base_path, cfg.clone(), None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
        disk.write_at(0, &[0x55u8; 4096]).unwrap();
        disk.commit_snapshot().unwrap();
    }

    // 1. Intermediate symlink in Cow3Descriptor arena_rel ("sub/arena") MUST be rejected.
    let sub_link = dir.join("sub");
    symlink(&outside_dir, &sub_link).unwrap();
    let desc_path = dir.join("escape.kc3");
    let raw_desc = Cow3Descriptor {
        snap_id: 1,
        arena_rel: "sub/arena".to_string(),
    }
    .encode()
    .unwrap();
    std::fs::write(&desc_path, &raw_desc).unwrap();
    assert!(
        Cow3Disk::open_from_path(&desc_path, &base_path, None, true, None).is_err(),
        "descriptor traversing an intermediate symlink must be rejected"
    );

    // 2. Symlinked segs/ subdirectory inside arena MUST be rejected.
    let arena_bad_segs = dir.join("arena-bad-segs");
    {
        let _arena = Cow3Arena::create(&arena_bad_segs, &base_path, cfg.clone(), None).unwrap();
    }
    let decoy_segs = dir.join("decoy-segs");
    std::fs::create_dir_all(&decoy_segs).unwrap();
    std::fs::remove_dir_all(arena_bad_segs.join("segs")).unwrap();
    symlink(&decoy_segs, arena_bad_segs.join("segs")).unwrap();
    assert!(
        Cow3Arena::open(&arena_bad_segs, &base_path, None, false, None).is_err(),
        "symlinked segs/ directory must be rejected"
    );

    // 3. Symlinked leases/ subdirectory inside arena MUST be rejected.
    let arena_bad_leases = dir.join("arena-bad-leases");
    {
        let _arena = Cow3Arena::create(&arena_bad_leases, &base_path, cfg.clone(), None).unwrap();
    }
    let decoy_leases = dir.join("decoy-leases");
    std::fs::create_dir_all(&decoy_leases).unwrap();
    std::fs::remove_dir_all(arena_bad_leases.join("leases")).unwrap();
    symlink(&decoy_leases, arena_bad_leases.join("leases")).unwrap();
    assert!(
        Cow3Arena::open(&arena_bad_leases, &base_path, None, false, None).is_err(),
        "symlinked leases/ directory must be rejected"
    );

    // 4. Out-of-range segment IDs (0, 0x08000000, 0xffffffff) MUST fail closed.
    for bad_name in ["seg-00000000.kc3", "seg-08000000.kc3", "seg-ffffffff.kc3"] {
        let arena_bad_id = dir.join(format!("arena-{bad_name}"));
        {
            let _arena = Cow3Arena::create(&arena_bad_id, &base_path, cfg.clone(), None).unwrap();
        }
        std::fs::write(arena_bad_id.join("segs").join(bad_name), [0u8; 64]).unwrap();
        assert!(
            Cow3Arena::open(&arena_bad_id, &base_path, None, false, None).is_err(),
            "out-of-range segment filename {bad_name} must be rejected"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn writer_lock_survives_checkpoint_and_ro_arena_lease_blocks_gc() {
    let dir = unique_tmp_dir("lock-and-ro-lease");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 2 * 1024 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.segment_max_bytes = 1024 * 1024;
    cfg.gc_live_ratio_pct = 80;
    cfg.gc_grace_epochs = 0;
    cfg.sync_on_commit = false;

    let arena_dir = dir.join("arena");
    let mut rw_arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();

    // Write enough snapshots to seal multiple 1 MiB segments.
    let mut snaps = Vec::new();
    for s in 0..8u64 {
        let mut dirty = std::collections::BTreeMap::new();
        for b in 0..128u64 {
            dirty.insert(
                b,
                crate::cow3::DirtyBlock::Data(Box::new([((s * 17 + b) & 0xff) as u8; 4096])),
            );
        }
        snaps.push(rw_arena.commit_dirty_blocks(snaps.last().copied().unwrap_or(0), &dirty).unwrap());
    }

    // Checkpoint renames manifest.log, yet writer lock on immutable header.kc3 MUST remain held.
    rw_arena.checkpoint_manifest().unwrap();
    assert!(
        Cow3Arena::open(&arena_dir, &base_path, None, false, None).is_err(),
        "second RW opener must fail lock acquisition even after manifest checkpoint rename"
    );

    // Open a concurrent RO handle: it automatically acquires an EpochLease BEFORE manifest replay.
    let mut ro_arena = Cow3Arena::open(&arena_dir, &base_path, None, true, None).unwrap();
    let old_snap = snaps[0];

    // Delete all older snapshots on RW arena and run GC multiple times with grace=0.
    for &sid in &snaps[..7] {
        rw_arena.delete_snapshot(sid).unwrap();
    }
    let gc_blocked1 = rw_arena.run_gc().unwrap();
    let gc_blocked2 = rw_arena.run_gc().unwrap();
    assert_eq!(
        gc_blocked1.segments_unlinked + gc_blocked2.segments_unlinked,
        0,
        "live RO arena EpochLease must prevent GC from unlinking quarantined segments"
    );
    // RO reader can still read its snapshot bit-exact without ENOENT.
    let mut page = [0u8; 4096];
    ro_arena.read_snapshot_range(old_snap, 0, &mut page).unwrap();
    assert!(page.iter().all(|&b| b == 0));

    // Also place a stale un-flocked lease file in leases/ and drop the live RO reader.
    let stale_lease = arena_dir.join("leases").join("lease-999999-stale.lock");
    std::fs::write(&stale_lease, b"00000000000000000000\n").unwrap();
    drop(ro_arena);

    // Next GC sweeps the stale un-flocked lease AND reclaims the quarantined segments.
    let gc_reclaim = rw_arena.run_gc().unwrap();
    assert!(
        !stale_lease.exists(),
        "stale un-flocked lease file should be unlinked by GC"
    );
    assert!(
        gc_reclaim.segments_unlinked > 0,
        "GC should unlink quarantined segments once RO lease is dropped: {gc_reclaim:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn streaming_commit_tiny_ram_budget_flush_recycling_and_pinned_rw_rejection() {
    let dir = unique_tmp_dir("stream-flush");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 512 * 1024);

    let arena_dir = dir.join("arena");
    let mut cfg = Cow3Config::layout_4k();
    cfg.ram_budget = 8 * 1024; // Only 2 blocks fit in RAM -> forces heavy spill.
    cfg.disk_quota = 4 * 1024 * 1024;
    cfg.sync_on_commit = false;

    {
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg.clone(), None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

        // Repeatedly overwrite block 0 past the 256-entry compaction watermark, then dirty 32 blocks (128 KiB >> 8 KiB).
        for round in 0..300u32 {
            disk.write_at(0, &[(round & 0xff) as u8; 4096]).unwrap();
        }
        assert!(
            disk.lru_len() <= 64,
            "LRU queue should compact duplicate overwrites (got {})",
            disk.lru_len()
        );
        for blk in 0..32u64 {
            disk.write_at(blk * 4096, &[0xC0u8.wrapping_add(blk as u8); 4096])
                .unwrap();
        }

        // Verify reads from mixed RAM + spill before commit.
        let mut buf = [0u8; 4096];
        for blk in 0..32u64 {
            disk.read_at(blk * 4096, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == (0xC0 + (blk as u8))));
        }

        // Streaming commit persists all 32 blocks despite tiny ram_budget.
        let explicit_snap = disk.commit_snapshot().unwrap();
        assert_eq!(explicit_snap, 1);

        // 15 guest VIRTIO_BLK_T_FLUSH calls recycle ephemeral_flush_tip instead of leaking snapshots.
        for f in 0..15u8 {
            disk.write_at(40 * 4096, &[f + 1; 4096]).unwrap();
            disk.flush(true).unwrap();
        }
        assert!(
            disk.arena().snapshot_count() <= 2,
            "repeated flush() must recycle ephemeral flush tip (got {} snapshots)",
            disk.arena().snapshot_count()
        );
        assert!(
            disk.arena().snapshot_record(explicit_snap).is_some(),
            "explicit commit_snapshot() must never be recycled by flush()"
        );

        let desc_path = dir.join("pinned.kc3");
        disk.arena()
            .write_descriptor(&desc_path, explicit_snap, "arena")
            .unwrap();
    }

    // Reopen latest tip and verify both explicit snapshot blocks and final flushed block.
    let mut reopened = Cow3Disk::open_from_path(
        &arena_dir.join(HEADER_FILE_NAME),
        &base_path,
        None,
        true,
        None,
    )
    .unwrap();
    let mut buf = [0u8; 4096];
    for blk in 0..32u64 {
        reopened.read_at(blk * 4096, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == (0xC0 + (blk as u8))));
    }
    reopened.read_at(40 * 4096, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 15));

    // Pinned descriptor (snap_id > 0) MUST reject RW open, and succeed RO.
    let desc_path = dir.join("pinned.kc3");
    assert!(
        Cow3Disk::open_from_path(&desc_path, &base_path, None, false, None).is_err(),
        "pinned Cow3Descriptor must reject read-write open"
    );
    let mut pinned_ro =
        Cow3Disk::open_from_path(&desc_path, &base_path, None, true, None).unwrap();
    pinned_ro.read_at(0, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0xC0));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn manifest_auto_checkpoints_across_flushes_and_ro_lease_rejects_eacces() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_tmp_dir("auto-ckpt-eacces");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let arena_dir = dir.join("arena");
    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = false;

    {
        let mut arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
        // Low compaction watermark so 200 flushes repeatedly trigger automatic checkpointing.
        arena.set_manifest_auto_ckpt_bytes(8192);
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

        for round in 0..200u32 {
            disk.write_at(0, &[(round & 0xff) as u8; 4096]).unwrap();
            disk.flush(true).unwrap();
            assert!(
                disk.arena().manifest_file_len() <= 16384,
                "manifest.log exceeded auto-checkpoint bound on round {round}: {} B",
                disk.arena().manifest_file_len()
            );
        }
        assert!(disk.arena().snapshot_count() <= 2);
    }

    // Verify reopened volume reads final flushed byte (199) bit-exact.
    let manifest_on_disk = std::fs::metadata(arena_dir.join("manifest.log"))
        .unwrap()
        .len();
    assert!(manifest_on_disk <= 16384);
    {
        let mut reopened = Cow3Disk::open_from_path(
            &arena_dir.join(HEADER_FILE_NAME),
            &base_path,
            None,
            true,
            None,
        )
        .unwrap();
        let mut buf = [0u8; 4096];
        reopened.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 199));
    }

    // Non-EROFS lease acquisition failure (EACCES on chmod 0500 leases/) MUST fail closed on RO open.
    if unsafe { libc::geteuid() } != 0 {
        let leases_dir = arena_dir.join("leases");
        std::fs::set_permissions(&leases_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let ro_res = Cow3Arena::open(&arena_dir, &base_path, None, true, None);
        std::fs::set_permissions(&leases_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            ro_res.is_err(),
            "RO open must fail closed when lease creation fails with EACCES (non-EROFS)"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shared_arena_concurrent_readers_depth_16_delete_gc_and_compact() {
    let dir = unique_tmp_dir("shared-arena-depth16");
    let base_path = dir.join("base.img");
    let base_bytes = write_pattern_base(&base_path, 512 * 1024);
    let arena_dir = dir.join("arena");

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = false;
    cfg.gc_grace_epochs = 0;
    {
        let _arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    }

    // Build a 16-deep snapshot chain via persistent shared-arena writers, holding concurrent
    // read-only / ephemeral siblings open simultaneously to prove non-blocking lock sharing.
    let mut tip_snap = 0u64;
    let mut snaps = Vec::new();
    let mut expected = base_bytes.clone();

    let spill_root = dir.join("spill");
    std::fs::create_dir_all(&spill_root).unwrap();

    for depth in 0..16u64 {
        let ctr_dir = dir.join(format!("ctr-{depth}"));
        std::fs::create_dir_all(&ctr_dir).unwrap();
        let tip_file = ctr_dir.join("cow3.tip");

        let child_tip = {
            let mut meta = Cow3Arena::open_meta_rw_blocking(&arena_dir, None, None).unwrap();
            let id = meta.commit_dirty_blocks(tip_snap, &BTreeMap::new()).unwrap();
            write_tip_file_atomic(&tip_file, id).unwrap();
            id
        };

        let mut vm = Cow3Disk::open_shared_arena(
            &arena_dir,
            &base_path,
            child_tip,
            None,
            false,
            false,
            None,
            ctr_dir.clone(),
            Some(tip_file.clone()),
        )
        .unwrap();

        // Keep an ephemeral reader open concurrently while the persistent VM flushes and commits.
        let mut sibling_eph = Cow3Disk::open_shared_arena(
            &arena_dir,
            &base_path,
            tip_snap,
            None,
            false,
            true,
            None,
            spill_root.join(format!("eph-{depth}")),
            None,
        )
        .unwrap();

        let off = (depth as usize) * 4096;
        let payload = vec![0x30 + depth as u8; 4096];
        vm.write_at(off as u64, &payload).unwrap();
        expected[off..off + 4096].copy_from_slice(&payload);
        vm.flush(true).unwrap();

        // Sibling ephemeral VM still sees pre-commit snapshot state cleanly.
        let mut sib_buf = [0u8; 4096];
        sibling_eph.read_at(off as u64, &mut sib_buf).unwrap();
        assert_eq!(&sib_buf[..], &base_bytes[off..off + 4096]);

        let named_snap = vm.commit_snapshot().unwrap();
        snaps.push(named_snap);
        tip_snap = named_snap;

        // Clean up container tip (as `kido rm` does) while leaving `named_snap` alive.
        let cur_tip = std::fs::read_to_string(&tip_file).unwrap();
        let cur_tip_id: u64 = cur_tip.trim().parse().unwrap();
        assert_ne!(cur_tip_id, named_snap);
        drop(vm);
        drop(sibling_eph);
        let mut meta = Cow3Arena::open_meta_rw_blocking(&arena_dir, None, None).unwrap();
        meta.delete_snapshot(cur_tip_id).unwrap();
    }

    // Delete intermediate snapshots (indices 2..10) in O(1) while keeping leaf snap 15 intact.
    {
        let mut meta = Cow3Arena::open_meta_rw_blocking(&arena_dir, None, None).unwrap();
        for &dead in &snaps[2..10] {
            meta.delete_snapshot(dead).unwrap();
        }
        let _gc1 = meta.run_gc().unwrap();
        let _gc2 = meta.run_gc().unwrap();
        let _cmp = meta.compact(Some(95), false, Some(0)).unwrap();
    }

    // Flatten leaf snapshot 15 and verify bit-exact match across all 16 depth writes.
    let flat_path = dir.join("flat.img");
    {
        let mut arena =
            Cow3Arena::open_ro_shared(&arena_dir, &base_path, None, false, None).unwrap();
        arena.flatten_snapshot(snaps[15], &flat_path).unwrap();
    }
    let flat_bytes = std::fs::read(&flat_path).unwrap();
    assert_eq!(flat_bytes, expected);

    // Verify ephemeral strict-over-standard RO open works cleanly.
    let strict_patch = Cow3ConfigPatch {
        isolation: Some(IsolationProfile::Strict),
        ..Default::default()
    };
    let mut strict_eph = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        snaps[1],
        Some(&strict_patch),
        false,
        true,
        None,
        spill_root.join("strict-eph"),
        None,
    )
    .unwrap();
    let mut b0 = [0u8; 4096];
    strict_eph.read_at(0, &mut b0).unwrap();
    assert!(b0.iter().all(|&b| b == 0x30));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_key_file_permissions_generation_and_encrypted_ciphertext() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_tmp_dir("strict-key-enc");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 256 * 1024);
    let arena_dir = dir.join("strict-arena");
    let key_path = dir.join("master.key");

    let key = generate_strict_key_file(&key_path).unwrap();
    let loaded = read_strict_key_file(&key_path).unwrap();
    assert_eq!(key.0, loaded.0);
    assert!(key.0.iter().any(|&b| b != 0));

    // Reject group/world readable key file and symlinks.
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_strict_key_file(&key_path).is_err());
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let key_link = dir.join("master.key.link");
    std::os::unix::fs::symlink(&key_path, &key_link).unwrap();
    assert!(read_strict_key_file(&key_link).is_err());

    let mut cfg = Cow3Config::layout_4k();
    cfg.isolation = IsolationProfile::Strict;
    cfg.dedup_offline = false;
    cfg.sync_on_commit = false;
    {
        let _arena = Cow3Arena::create(&arena_dir, &base_path, cfg, Some(loaded.0)).unwrap();
    }

    let tip_file = dir.join("cow3.tip");
    let child_tip = {
        let mut meta = Cow3Arena::open_meta_rw_blocking(&arena_dir, None, Some(&loaded)).unwrap();
        let id = meta.commit_dirty_blocks(0, &BTreeMap::new()).unwrap();
        write_tip_file_atomic(&tip_file, id).unwrap();
        id
    };

    let sentinel = b"KIDO_STRICT_AES256_XTS_UNIT_SENTINEL_94F1A2C8";
    let mut block = vec![0u8; 4096];
    block[..sentinel.len()].copy_from_slice(sentinel);

    let snap_id = {
        let mut disk = Cow3Disk::open_shared_arena(
            &arena_dir,
            &base_path,
            child_tip,
            None,
            false,
            false,
            Some(ZeroizingKey(loaded.0)),
            dir.join("spill"),
            Some(tip_file),
        )
        .unwrap();
        disk.write_at(4096, &block).unwrap();
        disk.flush(true).unwrap();
        disk.commit_snapshot().unwrap()
    };

    // Every segment file on disk MUST contain ciphertext only (zero plaintext sentinel matches).
    let segs_dir = arena_dir.join("segs");
    let mut seg_count = 0usize;
    for entry in std::fs::read_dir(&segs_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            seg_count += 1;
            let raw = std::fs::read(&p).unwrap();
            assert!(
                !raw.windows(sentinel.len()).any(|w| w == sentinel),
                "plaintext sentinel leaked into strict segment '{}'",
                p.display()
            );
        }
    }
    assert!(seg_count > 0);

    // Reopening with the valid master key decrypts the exact plaintext sentinel.
    let mut reader = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        snap_id,
        None,
        true,
        true,
        Some(ZeroizingKey(loaded.0)),
        dir.join("spill-ro"),
        None,
    )
    .unwrap();
    let mut out = [0u8; 4096];
    reader.read_at(4096, &mut out).unwrap();
    assert_eq!(&out[..sentinel.len()], sentinel);

    // Wrong key fails closed.
    let mut wrong_key = loaded.0;
    wrong_key[0] ^= 0xff;
    assert!(Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        snap_id,
        None,
        true,
        true,
        Some(ZeroizingKey(wrong_key)),
        dir.join("spill-bad"),
        None,
    )
    .is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_cli_subcommands_end_to_end_json() {
    let dir = unique_tmp_dir("cow3-cli-e2e");
    let base_path = dir.join("base.img");
    let base_bytes = write_pattern_base(&base_path, 256 * 1024);
    let arena_dir = dir.join("arena");
    let key_file = dir.join("master.key");
    let flat_out = dir.join("flat.img");

    let s = |v: &str| v.to_string();
    let p = |path: &std::path::Path| path.display().to_string();

    run_cow3_cli(&[
        s("init"),
        s("--arena"),
        p(&arena_dir),
        s("--base"),
        p(&base_path),
        s("--disk-preset"),
        s("balanced"),
        s("--isolation"),
        s("strict"),
        s("--gen-key-file"),
        p(&key_file),
        s("--json"),
    ])
    .unwrap();

    run_cow3_cli(&[
        s("branch"),
        s("--arena"),
        p(&arena_dir),
        s("--parent"),
        s("0"),
        s("--key-file"),
        p(&key_file),
        s("--json"),
    ])
    .unwrap();

    run_cow3_cli(&[
        s("snapshot"),
        s("--arena"),
        p(&arena_dir),
        s("--parent"),
        s("1"),
        s("--key-file"),
        p(&key_file),
        s("--json"),
    ])
    .unwrap();

    run_cow3_cli(&[
        s("inspect"),
        s("--arena"),
        p(&arena_dir),
        s("--base"),
        p(&base_path),
        s("--key-file"),
        p(&key_file),
        s("--json"),
    ])
    .unwrap();

    run_cow3_cli(&[
        s("delete"),
        s("--arena"),
        p(&arena_dir),
        s("--snap"),
        s("1"),
        s("--key-file"),
        p(&key_file),
        s("--json"),
    ])
    .unwrap();

    run_cow3_cli(&[
        s("gc"),
        s("--arena"),
        p(&arena_dir),
        s("--key-file"),
        p(&key_file),
        s("--grace-epochs"),
        s("0"),
        s("--json"),
    ])
    .unwrap();

    run_cow3_cli(&[
        s("compact"),
        s("--arena"),
        p(&arena_dir),
        s("--key-file"),
        p(&key_file),
        s("--live-ratio"),
        s("90"),
        s("--grace-epochs"),
        s("0"),
        s("--json"),
    ])
    .unwrap();

    run_cow3_cli(&[
        s("flatten"),
        s("--arena"),
        p(&arena_dir),
        s("--base"),
        p(&base_path),
        s("--snap"),
        s("2"),
        s("--out"),
        p(&flat_out),
        s("--key-file"),
        p(&key_file),
        s("--json"),
    ])
    .unwrap();
    assert_eq!(std::fs::read(&flat_out).unwrap(), base_bytes);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ephemeral_shared_disk_commit_is_detached_and_deletable() {
    let dir = unique_tmp_dir("ephemeral-detached-commit");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 256 * 1024);
    let arena_dir = dir.join("arena");

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = false;
    cfg.gc_grace_epochs = 0;
    {
        let mut arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
        let mut dirty = BTreeMap::new();
        dirty.insert(0, DirtyBlock::Data(Box::new([0x11u8; 4096])));
        let s1 = arena.commit_dirty_blocks(0, &dirty).unwrap();
        assert_eq!(s1, 1);
    }

    let mut eph = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        1,
        None,
        false,
        true,
        None,
        dir.join("spill-eph"),
        None,
    )
    .unwrap();
    eph.write_at(4096, &[0x77u8; 4096]).unwrap();

    // Committing a snapshot from an ephemeral disk must NOT mutate active_snap_id or clear dirty.
    let committed = eph.commit_snapshot().unwrap();
    assert_eq!(eph.active_snap_id(), 1);
    assert_ne!(committed, 1);

    let mut buf = [0u8; 4096];
    eph.read_at(4096, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x77));

    // Committed snapshot must contain both parent block 0 and ephemeral dirty block 1.
    {
        let mut ro = Cow3Arena::open_ro_shared(&arena_dir, &base_path, None, false, None).unwrap();
        ro.read_snapshot_range(committed, 0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x11));
        ro.read_snapshot_range(committed, 4096, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x77));
    }

    // Deleting the detached snapshot while the ephemeral disk is still running must succeed
    // and must NOT advance the ephemeral disk's lease past its pinned base snapshot.
    eph.delete_snapshot(committed).unwrap();
    assert_eq!(eph.active_snap_id(), 1);
    eph.read_at(0, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x11));
    eph.read_at(4096, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x77));

    // Subsequent compaction while ephemeral VM runs preserves pinned snap 1's segments.
    {
        let mut meta = Cow3Arena::open_meta_rw_blocking(&arena_dir, None, None).unwrap();
        meta.compact(Some(95), false, Some(0)).unwrap();
    }
    eph.read_at(0, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x11));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shared_disk_lease_protects_pinned_l0_across_delete_and_compact() {
    let dir = unique_tmp_dir("lease-pinned-l0");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 256 * 1024);
    let arena_dir = dir.join("arena");

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = false;
    cfg.gc_grace_epochs = 0;
    cfg.segment_max_bytes = 1024 * 1024;
    let s1 = {
        let mut arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
        let mut d1 = BTreeMap::new();
        d1.insert(0, DirtyBlock::Data(Box::new([0x22u8; 4096])));
        arena.commit_dirty_blocks(0, &d1).unwrap()
    };

    // Open a shared ephemeral VM pinned to s1 at epoch 1.
    let mut pinned = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        s1,
        None,
        false,
        true,
        None,
        dir.join("spill-pin"),
        None,
    )
    .unwrap();

    // Commit a detached snapshot s2, delete s1 from another writer, and compact with grace=0.
    // Because `pinned` never advanced its EpochLease past epoch 1, its pinned segments stay live.
    let s2 = pinned.commit_snapshot().unwrap();
    {
        let mut meta = Cow3Arena::open_meta_rw_blocking(&arena_dir, None, None).unwrap();
        meta.delete_snapshot(s1).unwrap();
        meta.compact(Some(95), false, Some(0)).unwrap();
    }
    // Even after deleting s2 through `pinned` itself, lease epoch must stay <= epoch 1.
    pinned.delete_snapshot(s2).unwrap();
    {
        let mut meta = Cow3Arena::open_meta_rw_blocking(&arena_dir, None, None).unwrap();
        meta.compact(Some(95), false, Some(0)).unwrap();
    }

    let mut buf = [0u8; 4096];
    pinned.read_at(0, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x22));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sparse_patch_preserves_arena_tunables_and_enforces_strict_invariants() {
    let dir = unique_tmp_dir("sparse-patch-invariants");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 512 * 1024);

    // 1. Sparse patch on a large-blob arena preserves header tunables not present in the patch.
    let std_arena = dir.join("std-arena");
    let mut lb = Cow3Config::for_profile(Cow3Profile::LargeBlob);
    lb.gc_live_ratio_pct = 62;
    lb.sync_on_commit = false;
    {
        let _a = Cow3Arena::create(&std_arena, &base_path, lb.clone(), None).unwrap();
    }
    let (patch, iso) = resolve_cow3_cli_patch(
        None,
        None,
        &["ram_budget=32MiB".to_string()],
        None,
    )
    .unwrap();
    assert_eq!(iso, IsolationProfile::Standard);
    let reopened =
        Cow3Arena::open_with_patch(&std_arena, &base_path, Some(&patch), true, None).unwrap();
    assert_eq!(reopened.config().profile, Cow3Profile::LargeBlob);
    assert_eq!(reopened.config().block_bytes, lb.block_bytes);
    assert_eq!(reopened.config().gc_live_ratio_pct, 62);
    assert_eq!(reopened.config().fd_lru_cap, lb.fd_lru_cap);
    assert_eq!(reopened.config().read_coalesce_bytes, lb.read_coalesce_bytes);
    assert_eq!(reopened.config().ram_budget, 32 * 1024 * 1024);

    // 2. Standard arena must reject a strict master key on open and inspect.
    let dummy_key = ZeroizingKey([0x5Au8; 32]);
    assert!(Cow3Arena::open_with_patch(&std_arena, &base_path, None, true, Some(&dummy_key)).is_err());
    assert!(Cow3Arena::open_meta_rw_blocking(&std_arena, None, Some(&dummy_key)).is_err());
    assert!(Cow3Arena::inspect(&std_arena, None, Some(&dummy_key)).is_err());

    // 3. Comma-separated strict downgrade and strict+dedup_offline must fail closed.
    assert!(resolve_cow3_cli_patch(
        None,
        None,
        &["isolation=strict,isolation=standard".to_string()],
        None,
    )
    .is_err());
    let (_, upgraded_iso) = resolve_cow3_cli_patch(
        None,
        None,
        &["sync_mode=full,isolation=strict".to_string()],
        None,
    )
    .unwrap();
    assert_eq!(upgraded_iso, IsolationProfile::Strict);

    // 4. Opening a strict arena with sparse dedup_offline=true fails closed.
    let strict_arena = dir.join("strict-arena");
    let key_path = strict_arena.join("master.key");
    let key = generate_strict_key_file(&key_path).unwrap();
    let mut scfg = Cow3Config::layout_4k();
    scfg.isolation = IsolationProfile::Strict;
    scfg.dedup_offline = false;
    scfg.sync_on_commit = false;
    {
        let _a = Cow3Arena::create_with_key(&strict_arena, &base_path, scfg, Some(&key)).unwrap();
    }
    let (dedup_patch, _) = resolve_cow3_cli_patch(
        None,
        None,
        &["dedup_offline=true".to_string()],
        None,
    )
    .unwrap();
    assert!(Cow3Arena::open_meta_rw_blocking(&strict_arena, Some(&dedup_patch), Some(&key)).is_err());

    // 5. Shared persistent disk without tip_file does not delete its starting snapshot on flush.
    let snap1 = {
        let mut meta = Cow3Arena::open_meta_rw_blocking(&std_arena, None, None).unwrap();
        meta.commit_dirty_blocks(0, &BTreeMap::new()).unwrap()
    };
    {
        let mut disk = Cow3Disk::open_shared_arena(
            &std_arena,
            &base_path,
            snap1,
            None,
            false,
            false,
            None,
            dir.join("spill-notip"),
            None,
        )
        .unwrap();
        disk.write_at(0, &[0xCCu8; 4096]).unwrap();
        disk.flush(true).unwrap();
    }
    {
        let info = Cow3Arena::inspect(&std_arena, None, None).unwrap();
        assert!(
            info.snapshots.iter().any(|s| s.snap_id == snap1),
            "starting snapshot {snap1} must remain live when tip_file is None"
        );
    }

    // 6. prune_if_empty respects active leases and zeroizes/unlinks master.key when unleased.
    let s_strict = {
        let mut meta = Cow3Arena::open_meta_rw_blocking(&strict_arena, None, Some(&key)).unwrap();
        // Deleting a missing snapshot must report "not found" explicitly.
        let missing_err = meta.delete_snapshot(999_999).unwrap_err();
        assert!(
            missing_err.to_ascii_lowercase().contains("not found"),
            "missing snapshot delete error should report not found: {missing_err}"
        );
        meta.commit_dirty_blocks(0, &BTreeMap::new()).unwrap()
    };
    // Concurrent/duplicate create into an existing arena must fail atomically without overwriting header.kc3.
    let orig_hdr = std::fs::read(std_arena.join(HEADER_FILE_NAME)).unwrap();
    let dup_err = Cow3Arena::create(&std_arena, &base_path, lb, None)
        .err()
        .expect("duplicate arena create must fail");
    assert!(
        dup_err.contains("already exists"),
        "duplicate arena create should fail with already exists: {dup_err}"
    );
    assert_eq!(std::fs::read(std_arena.join(HEADER_FILE_NAME)).unwrap(), orig_hdr);
    let active_reader =
        Cow3Arena::open_with_patch(&strict_arena, &base_path, None, true, Some(&key)).unwrap();
    {
        let mut meta = Cow3Arena::open_meta_rw_blocking(&strict_arena, None, Some(&key)).unwrap();
        meta.delete_snapshot(s_strict).unwrap();
        assert!(!meta.prune_if_empty(Some("master.key")).unwrap());
        assert!(key_path.exists());
    }
    drop(active_reader);
    {
        let mut meta = Cow3Arena::open_meta_rw_blocking(&strict_arena, None, Some(&key)).unwrap();
        assert!(meta.prune_if_empty(Some("master.key")).unwrap());
        assert!(!key_path.exists());
        assert!(!strict_arena.join(HEADER_FILE_NAME).exists());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_strict_sparse_base_hash_detects_tamper_and_rejects_flag_downgrade() {
    use crate::cow3::format::{Cow3VolumeHeader, COW3_HDR_BYTES, HDR_FLAG_BASE_SPARSE_HASH};
    use crate::cow_io::BaseDiskReader;
    use crate::crypto::crc32c;

    let dir = unique_tmp_dir("strict-sparse-base");
    let base_path = dir.join("base.img");
    let total_bytes: u64 = 16 * 1024 * 1024; // 16 MiB sparse base image (4 full 4 MiB groups)
    {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&base_path)
            .unwrap();
        f.set_len(total_bytes).unwrap();
        f.write_all_at(&[0x3cu8; 8192], 0).unwrap();
        f.write_all_at(&[0x71u8; 4096], 12 * 1024 * 1024).unwrap();
    }

    let arena_dir = dir.join("strict-arena");
    let key = [0x4du8; 32];
    let mut cfg = Cow3Config::layout_4k();
    cfg.isolation = IsolationProfile::Strict;
    cfg.dedup_offline = false;
    cfg.sync_on_commit = false;

    let expected_sparse_sha = {
        let a = Cow3Arena::create(&arena_dir, &base_path, cfg, Some(key)).unwrap();
        assert!(a.header().has_sparse_base_hash());
        assert_ne!(a.header().flags & HDR_FLAG_BASE_SPARSE_HASH, 0);
        a.header().base_sha256
    };

    // Inspect with --verify succeeds and reports base_sparse_hash = true.
    let key_guard = ZeroizingKey(key);
    let info = Cow3Arena::inspect(&arena_dir, Some(&base_path), Some(&key_guard)).unwrap();
    assert!(info.base_sparse_hash);
    assert_eq!(info.base_sha256, expected_sparse_sha);

    // Reopening strict arena with verified base succeeds.
    {
        let _reopened = Cow3Arena::open(&arena_dir, &base_path, None, true, Some(key)).unwrap();
    }

    // Tamper 1 byte inside a previously-zero sparse hole (group 1, offset 5 MiB + 123).
    let tampered_hole = dir.join("base-tampered-hole.img");
    std::fs::copy(&base_path, &tampered_hole).unwrap();
    {
        let f = OpenOptions::new().write(true).open(&tampered_hole).unwrap();
        f.write_all_at(&[0x01u8], 5 * 1024 * 1024 + 123).unwrap();
    }
    assert!(Cow3Arena::open(&arena_dir, &tampered_hole, None, true, Some(key)).is_err());
    assert!(Cow3Arena::inspect(&arena_dir, Some(&tampered_hole), Some(&key_guard)).is_err());

    // Tamper 1 byte inside allocated data (offset 17).
    let tampered_data = dir.join("base-tampered-data.img");
    std::fs::copy(&base_path, &tampered_data).unwrap();
    {
        let f = OpenOptions::new().write(true).open(&tampered_data).unwrap();
        f.write_all_at(&[0x3du8], 17).unwrap();
    }
    assert!(Cow3Arena::open(&arena_dir, &tampered_data, None, true, Some(key)).is_err());

    // Downgrade attack: clear HDR_FLAG_BASE_SPARSE_HASH and recompute header CRC32C while
    // keeping the sparse-root digest in base_sha256 -> MUST fail closed because sparse root != flat SHA-256.
    let hdr_path = arena_dir.join(HEADER_FILE_NAME);
    let orig_hdr_bytes = std::fs::read(&hdr_path).unwrap();
    assert_eq!(orig_hdr_bytes.len(), COW3_HDR_BYTES);
    let mut forged = [0u8; COW3_HDR_BYTES];
    forged.copy_from_slice(&orig_hdr_bytes);
    let old_flags = u32::from_le_bytes(forged[20..24].try_into().unwrap());
    let cleared_flags = old_flags & !HDR_FLAG_BASE_SPARSE_HASH;
    forged[20..24].copy_from_slice(&cleared_flags.to_le_bytes());
    let new_crc = crc32c(&forged[0..156]);
    forged[156..160].copy_from_slice(&new_crc.to_le_bytes());
    std::fs::write(&hdr_path, forged).unwrap();
    assert!(Cow3Arena::open(&arena_dir, &base_path, None, true, Some(key)).is_err());
    assert!(Cow3Arena::inspect(&arena_dir, Some(&base_path), Some(&key_guard)).is_err());

    // Legacy compatibility: a legacy header with HDR_FLAG_BASE_SPARSE_HASH == 0 and the
    // legacy flat SHA-256 of base.img opens and verifies cleanly, and rejects tampered bases.
    let mut base_reader = BaseDiskReader::open_lazy(&base_path, IsolationProfile::Strict).unwrap();
    let flat_sha = base_reader.sha256().unwrap();
    assert_ne!(flat_sha, expected_sparse_sha);
    forged[64..96].copy_from_slice(&flat_sha);
    let legacy_crc = crc32c(&forged[0..156]);
    forged[156..160].copy_from_slice(&legacy_crc.to_le_bytes());
    std::fs::write(&hdr_path, forged).unwrap();

    let legacy_info = Cow3Arena::inspect(&arena_dir, Some(&base_path), Some(&key_guard)).unwrap();
    assert!(!legacy_info.base_sparse_hash);
    assert_eq!(legacy_info.base_sha256, flat_sha);
    {
        let _legacy_open = Cow3Arena::open(&arena_dir, &base_path, None, true, Some(key)).unwrap();
    }
    assert!(Cow3Arena::open(&arena_dir, &tampered_hole, None, true, Some(key)).is_err());

    // Zero base_sha256 must be rejected on both construct and decode.
    assert!(Cow3VolumeHeader::from_config(
        &Cow3Config::layout_4k(),
        total_bytes,
        [1u8; 16],
        [0u8; 32],
        [0u8; 32],
    )
    .is_err());
    let mut zero_base_raw = [0u8; COW3_HDR_BYTES];
    zero_base_raw.copy_from_slice(&orig_hdr_bytes);
    zero_base_raw[64..96].fill(0);
    let zb_crc = crc32c(&zero_base_raw[0..156]);
    zero_base_raw[156..160].copy_from_slice(&zb_crc.to_le_bytes());
    assert!(Cow3VolumeHeader::decode(&zero_base_raw).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tenant_isolation_encrypts_buffered_segments_and_enforces_monotonic_upgrade() {
    use super::format::Cow3VolumeHeader;
    let dir = unique_tmp_dir("tenant-cow3-encrypted");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 512 * 1024);
    let arena_dir = dir.join("tenant-arena");
    let key_path = arena_dir.join("master.key");
    let key = generate_strict_key_file(&key_path).unwrap();

    let mut cfg = Cow3Config::layout_4k();
    cfg.isolation = IsolationProfile::Tenant;
    cfg.dedup_offline = false;
    cfg.sync_on_commit = false;

    let marker = b"TENANT_SECRET_BLOCK_MARKER_4096!";
    let snap1 = {
        let mut arena =
            Cow3Arena::create_with_key(&arena_dir, &base_path, cfg.clone(), Some(&key)).unwrap();
        let mut blk = [0xA5u8; 4096];
        blk[..marker.len()].copy_from_slice(marker);
        let mut dirty = BTreeMap::new();
        dirty.insert(0, DirtyBlock::Data(Box::new(blk)));
        arena.commit_dirty_blocks(0, &dirty).unwrap()
    };

    // Header byte 15 encodes IsolationProfile::Tenant (2), and segment bytes on disk are ciphertext.
    let hdr_raw = std::fs::read(arena_dir.join(HEADER_FILE_NAME)).unwrap();
    assert_eq!(hdr_raw[15], 2);
    let hdr_arr: [u8; super::format::COW3_HDR_BYTES] = hdr_raw.as_slice().try_into().unwrap();
    let decoded = Cow3VolumeHeader::decode(&hdr_arr).unwrap();
    assert_eq!(decoded.isolation, IsolationProfile::Tenant);

    let segs_dir = arena_dir.join("segs");
    let mut seg_count = 0usize;
    for entry in std::fs::read_dir(&segs_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            seg_count += 1;
            let seg_bytes = std::fs::read(&p).unwrap();
            assert!(
                !seg_bytes.windows(marker.len()).any(|w| w == marker),
                "plaintext marker leaked into tenant encrypted segment '{}'",
                p.display()
            );
        }
    }
    assert!(seg_count > 0, "expected at least one segment file");

    // Reopen and read via buffered (non-O_DIRECT) tenant path: AES-256-XTS decrypts accurately.
    {
        let mut ro =
            Cow3Arena::open_ro_shared(&arena_dir, &base_path, None, false, Some(&key)).unwrap();
        let mut got = [0u8; 4096];
        ro.read_snapshot_range(snap1, 0, &mut got).unwrap();
        assert_eq!(&got[..marker.len()], marker);
        assert!(got[marker.len()..].iter().all(|&b| b == 0xA5));
    }

    // Missing key or wrong key fails closed.
    let wrong_key = ZeroizingKey([0x77u8; 32]);
    assert!(Cow3Arena::open_ro_shared(&arena_dir, &base_path, None, false, None).is_err());
    assert!(
        Cow3Arena::open_ro_shared(&arena_dir, &base_path, None, false, Some(&wrong_key)).is_err()
    );

    // dedup_offline=true is forbidden in tenant mode (same cross-tenant side-channel guard as strict).
    let (dedup_patch, _) = resolve_cow3_cli_patch(
        None,
        None,
        &["dedup_offline=true".to_string()],
        None,
    )
    .unwrap();
    assert!(
        Cow3Arena::open_with_patch(&arena_dir, &base_path, Some(&dedup_patch), true, Some(&key))
            .is_err()
    );

    // Monotonic CLI patch rules: tenant -> strict allowed, tenant -> standard & strict -> tenant rejected.
    let (_, iso_up) = resolve_cow3_cli_patch(
        None,
        None,
        &["isolation=tenant,isolation=strict".to_string()],
        None,
    )
    .unwrap();
    assert_eq!(iso_up, IsolationProfile::Strict);
    assert!(resolve_cow3_cli_patch(
        None,
        None,
        &["isolation=tenant,isolation=standard".to_string()],
        None,
    )
    .is_err());
    assert!(resolve_cow3_cli_patch(
        None,
        None,
        &["isolation=strict,isolation=tenant".to_string()],
        None,
    )
    .is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn snap_record_delta_bytes_written_persists_and_replays_legacy_v1_manifests() {
    let dir = unique_tmp_dir("delta-bytes");
    let base_path = dir.join("base.img");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let arena_dir = dir.join("arena");
    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = false;

    let (s1, s2, s3) = {
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg.clone(), None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
        // s1: 3 dirty 4 KiB blocks written.
        disk.write_at(0, &[0x11u8; 4096]).unwrap();
        disk.write_at(4096, &[0x22u8; 4096]).unwrap();
        disk.write_at(8192, &[0x33u8; 4096]).unwrap();
        let s1 = disk.commit_snapshot().unwrap();
        // s2: empty zero-delta snapshot.
        let s2 = disk.commit_snapshot().unwrap();
        // s3: 1 dirty 4 KiB block written.
        disk.write_at(12 * 4096, &[0x44u8; 4096]).unwrap();
        let s3 = disk.commit_snapshot().unwrap();
        (s1, s2, s3)
    };

    let info1 = Cow3Arena::inspect(&arena_dir, None, None).unwrap();
    let find_delta = |info: &crate::cow3::Cow3InspectInfo, sid: u64| -> u64 {
        info.snapshots
            .iter()
            .find(|s| s.snap_id == sid)
            .expect("snapshot present")
            .delta_bytes_written
    };
    let d1 = find_delta(&info1, s1);
    let d2 = find_delta(&info1, s2);
    let d3 = find_delta(&info1, s3);
    assert!(d1 >= 3 * 4096, "s1 delta_bytes_written={d1} must include 3 data blocks");
    assert_eq!(d2, 0, "empty snapshot must have delta_bytes_written == 0");
    assert!(d3 >= 4096, "s3 delta_bytes_written={d3} must include 1 data block");

    // Verify delta_bytes_written survives checkpoint_manifest() and GC.
    {
        let mut arena = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        arena.checkpoint_manifest().unwrap();
        let _ = arena.run_gc().unwrap();
    }
    let info2 = Cow3Arena::inspect(&arena_dir, None, None).unwrap();
    assert_eq!(find_delta(&info2, s1), d1);
    assert_eq!(find_delta(&info2, s2), 0);
    assert_eq!(find_delta(&info2, s3), d3);

    // Backwards compatibility: encode a legacy v1 REC_CREATE_SNAP (type 1) and REC_CHECKPOINT
    // (type 4) without trailing delta_bytes_written and confirm clean replay with delta == 0.
    let rec1 = {
        let arena = Cow3Arena::open(&arena_dir, &base_path, None, true, None).unwrap();
        arena.snapshot_record(s1).unwrap().clone()
    };
    let encode_legacy_frame = |rec_type: u8, payload: &[u8]| -> Vec<u8> {
        let total = (12 + payload.len() + 4) as u32;
        let mut out = Vec::with_capacity(total as usize);
        out.extend_from_slice(&crate::cow3::format::MAN_MAGIC.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.push(rec_type);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(payload);
        let crc = crate::crypto::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    };

    // Legacy REC_CREATE_SNAP (rec_type = 1, no delta_bytes_written).
    let mut create_v1 = Vec::new();
    create_v1.extend_from_slice(&rec1.snap_id.to_le_bytes());
    create_v1.extend_from_slice(&rec1.parent_id.to_le_bytes());
    create_v1.extend_from_slice(&rec1.epoch.to_le_bytes());
    create_v1.extend_from_slice(&rec1.disk_bytes.to_le_bytes());
    create_v1.extend_from_slice(&2u32.to_le_bytes()); // next_seg_id
    create_v1.extend_from_slice(&1u32.to_le_bytes()); // active_seg_id
    create_v1.extend_from_slice(&4096u64.to_le_bytes()); // active_seg_tail
    create_v1.extend_from_slice(&rec1.merkle_root);
    create_v1.extend_from_slice(&(rec1.l0_ptrs.len() as u32).to_le_bytes());
    for &p in &rec1.l0_ptrs {
        create_v1.extend_from_slice(&p.to_le_bytes());
    }
    let manifest_path = arena_dir.join(MANIFEST_FILE_NAME);
    std::fs::write(&manifest_path, encode_legacy_frame(1, &create_v1)).unwrap();
    let legacy_create_info = Cow3Arena::inspect(&arena_dir, None, None).unwrap();
    assert_eq!(legacy_create_info.snapshot_count, 1);
    assert_eq!(find_delta(&legacy_create_info, s1), 0);

    // Legacy REC_CHECKPOINT (rec_type = 4, no delta_bytes_written).
    let mut ckpt_v1 = Vec::new();
    ckpt_v1.extend_from_slice(&2u64.to_le_bytes()); // next_snap_id
    ckpt_v1.extend_from_slice(&rec1.epoch.to_le_bytes());
    ckpt_v1.extend_from_slice(&2u32.to_le_bytes()); // next_seg_id
    ckpt_v1.extend_from_slice(&1u32.to_le_bytes()); // active_seg_id
    ckpt_v1.extend_from_slice(&4096u64.to_le_bytes()); // active_seg_tail
    ckpt_v1.extend_from_slice(&rec1.snap_id.to_le_bytes()); // latest_snap_id
    ckpt_v1.extend_from_slice(&1u32.to_le_bytes()); // snap_cnt
    ckpt_v1.extend_from_slice(&0u32.to_le_bytes()); // quar_cnt
    ckpt_v1.extend_from_slice(&rec1.snap_id.to_le_bytes());
    ckpt_v1.extend_from_slice(&rec1.parent_id.to_le_bytes());
    ckpt_v1.extend_from_slice(&rec1.epoch.to_le_bytes());
    ckpt_v1.extend_from_slice(&rec1.disk_bytes.to_le_bytes());
    ckpt_v1.extend_from_slice(&rec1.merkle_root);
    ckpt_v1.extend_from_slice(&(rec1.l0_ptrs.len() as u32).to_le_bytes());
    for &p in &rec1.l0_ptrs {
        ckpt_v1.extend_from_slice(&p.to_le_bytes());
    }
    std::fs::write(&manifest_path, encode_legacy_frame(4, &ckpt_v1)).unwrap();
    let legacy_ckpt_info = Cow3Arena::inspect(&arena_dir, None, None).unwrap();
    assert_eq!(legacy_ckpt_info.snapshot_count, 1);
    assert_eq!(find_delta(&legacy_ckpt_info, s1), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tenant_cow3_ro_open_uses_verified_v3_cache_while_strict_bypasses_and_tamper_fails_closed() {
    use std::fs::{File, OpenOptions};
    use std::time::{Duration, SystemTime};
    use crate::cow_io::{sha256_cache_dir, sha256_cache_key, sha256_cache_write_tag, write_all_at_retry};

    let dir = unique_tmp_dir("tenant-cache-ro-open");
    let cache_dir = sha256_cache_dir().expect("sha256_cache_dir");
    let mut cache_cleanup = Vec::new();
    let v3_cache_path = |key: crate::cow_io::Sha256CacheKey| {
        cache_dir.join(format!("v3-{:016x}-{:016x}.sha256", key.dev, key.ino))
    };

    // 1. Tenant arena with multiple segments: RO shared open uses verified v3 cache, skips
    //    segs/ scan safely, reads across all segments, upgrades cleanly to RW on commit, and
    //    fails closed on base disk tamper.
    let base_path = dir.join("tenant-base.img");
    let _base = write_pattern_base(&base_path, 2 * 1024 * 1024);
    let base_key = sha256_cache_key(&File::open(&base_path).unwrap()).unwrap();
    let base_v3 = v3_cache_path(base_key);
    let _ = std::fs::remove_file(&base_v3);
    cache_cleanup.push(base_v3.clone());

    let arena_dir = dir.join("tenant-arena");
    let key = generate_strict_key_file(&arena_dir.join("master.key")).unwrap();
    let mut cfg = Cow3Config::layout_4k();
    cfg.isolation = IsolationProfile::Tenant;
    cfg.dedup_offline = false;
    cfg.sync_on_commit = false;
    cfg.segment_max_bytes = 1024 * 1024; // 1 MiB minimum; 3 x 400 KiB forces multiple segments

    let snap_multi = {
        let mut arena =
            Cow3Arena::create_with_key(&arena_dir, &base_path, cfg.clone(), Some(&key)).unwrap();
        assert!(
            base_v3.exists(),
            "tenant Cow3Arena::create must populate v3 sparse digest cache"
        );
        let mut last = 0u64;
        for step in 0..3u64 {
            let mut dirty = BTreeMap::new();
            for blk in (step * 100)..((step + 1) * 100) {
                dirty.insert(
                    blk,
                    DirtyBlock::Data(Box::new([((blk + 0x10) & 0xff) as u8; 4096])),
                );
            }
            last = arena.commit_dirty_blocks(last, &dirty).unwrap();
        }
        last
    };
    let seg_count = std::fs::read_dir(arena_dir.join("segs"))
        .unwrap()
        .filter_map(Result::ok)
        .count();
    assert!(seg_count >= 2, "expected multiple segments, got {seg_count}");

    // Reopen via shared-arena RO path, read blocks spanning multiple segments, and commit a new
    // snapshot through with_shared_writer_lock (which opens an RW SegmentStore with full scan).
    {
        let mut disk = Cow3Disk::open_shared_arena(
            &arena_dir,
            &base_path,
            snap_multi,
            None,
            false,
            false,
            Some(ZeroizingKey(key.0)),
            dir.clone(),
            None,
        )
        .unwrap();
        for blk in 0..300u64 {
            let mut buf = [0u8; 4096];
            disk.read_at(blk * 4096, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == ((blk + 0x10) & 0xff) as u8));
        }
        disk.write_at(320 * 4096, &[0xCCu8; 4096]).unwrap();
        let committed = disk.commit_snapshot().unwrap();
        assert!(committed > snap_multi);
    }

    // Tamper base.img (content + bumped mtime) -> Tenant RO open MUST miss stale cache and fail closed.
    {
        let f = OpenOptions::new().read(true).write(true).open(&base_path).unwrap();
        write_all_at_retry(&f, &[0x99u8; 4096], 8192).unwrap();
        f.set_modified(SystemTime::now() + Duration::from_secs(5))
            .unwrap();
    }
    let err = Cow3Arena::open_ro_shared(&arena_dir, &base_path, None, false, Some(&key))
        .err()
        .expect("tampered base disk must fail closed under tenant isolation");
    assert!(
        err.contains("base disk SHA-256 does not match"),
        "unexpected tamper error: {err}"
    );

    // 2. Strict arena MUST write 0 v3 cache entries and MUST ignore poisoned v3 cache entries.
    let strict_base = dir.join("strict-base.img");
    let _sbase = write_pattern_base(&strict_base, 256 * 1024);
    let strict_key_meta = sha256_cache_key(&File::open(&strict_base).unwrap()).unwrap();
    let strict_v3 = v3_cache_path(strict_key_meta);
    let _ = std::fs::remove_file(&strict_v3);
    cache_cleanup.push(strict_v3.clone());

    let strict_arena = dir.join("strict-arena");
    let skey = generate_strict_key_file(&strict_arena.join("master.key")).unwrap();
    let mut scfg = Cow3Config::layout_4k();
    scfg.isolation = IsolationProfile::Strict;
    scfg.dedup_offline = false;
    scfg.sync_on_commit = false;
    {
        let _arena =
            Cow3Arena::create_with_key(&strict_arena, &strict_base, scfg, Some(&skey)).unwrap();
        assert!(
            !strict_v3.exists(),
            "strict Cow3Arena::create must write 0 v3 cache entries"
        );
    }
    {
        let _ro =
            Cow3Arena::open_ro_shared(&strict_arena, &strict_base, None, false, Some(&skey))
                .unwrap();
        assert!(
            !strict_v3.exists(),
            "strict Cow3Arena::open_ro_shared must write 0 v3 cache entries"
        );
    }
    // Poison v3 cache for strict_base; Strict open MUST bypass cache and succeed.
    sha256_cache_write_tag(&cache_dir, "v3", strict_key_meta, &[0xFFu8; 32]);
    let _ro2 =
        Cow3Arena::open_ro_shared(&strict_arena, &strict_base, None, false, Some(&skey)).unwrap();

    for cf in cache_cleanup {
        let _ = std::fs::remove_file(&cf);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
