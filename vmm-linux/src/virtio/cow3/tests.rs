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
    assert!(
        !strict_arena.join("base.sha256.cache").exists(),
        "strict Cow3Arena must never create arena-local base.sha256.cache"
    );

    // 3. Standard arena sidecar cache survives missing XDG v3 cache and fails closed on tamper.
    let std_base = dir.join("std-sidecar-base.img");
    let _stdb = write_pattern_base(&std_base, 256 * 1024);
    let std_key = sha256_cache_key(&File::open(&std_base).unwrap()).unwrap();
    let std_v3 = v3_cache_path(std_key);
    cache_cleanup.push(std_v3.clone());
    let std_arena = dir.join("std-sidecar-arena");
    {
        let _a = Cow3Arena::create(&std_arena, &std_base, Cow3Config::layout_4k(), None).unwrap();
        assert!(std_arena.join("base.sha256.cache").exists());
    }
    // Remove global XDG v3 cache entry; reopening arena must hit arena-local sidecar cleanly.
    let _ = std::fs::remove_file(&std_v3);
    {
        let _ro = Cow3Arena::open_ro_shared(&std_arena, &std_base, None, false, None).unwrap();
    }

    for cf in cache_cleanup {
        let _ = std::fs::remove_file(&cf);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_large_sparse_over_3gib_spill_unwritable_cwd_and_reopen_consistency() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_tmp_dir("cow3-3gib-spill");
    let base_path = dir.join("base-3p5gib.img");
    // 3.5 GiB sparse base image spanning 4 distinct L0 radix slots (> 3 GiB logical disk).
    let disk_bytes: u64 = 3_758_096_384; // 3.5 GiB
    let base_sentinels: &[(u64, u8)] = &[
        (0, 0x11),
        (512 * 1024 * 1024, 0x22),
        (1024 * 1024 * 1024 + 4096, 0x33),
        (2 * 1024 * 1024 * 1024 + 12 * 4096, 0x44),
        (3 * 1024 * 1024 * 1024 + 8192, 0x55),
        (disk_bytes - 4096, 0x66),
    ];
    {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&base_path)
            .unwrap();
        f.set_len(disk_bytes).unwrap();
        for &(off, pat) in base_sentinels {
            f.write_all_at(&[pat; 4096], off).unwrap();
        }
    }

    let arena_dir = dir.join("arena");
    let mut cfg = Cow3Config::layout_4k();
    cfg.segment_max_bytes = 64 * 1024 * 1024;
    cfg.sync_on_commit = false;
    {
        let _arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    }

    // Simulate an unwritable/Landlock-denied cwd as spill_dir (chmod 0500 on non-root)
    // alongside a non-existent fallback path; persistent Cow3Disk MUST spill via arena_dir_fd.
    let blocked_spill_dir = dir.join("blocked-spill-cwd");
    std::fs::create_dir_all(&blocked_spill_dir).unwrap();
    if unsafe { libc::geteuid() } != 0 {
        std::fs::set_permissions(&blocked_spill_dir, std::fs::Permissions::from_mode(0o500))
            .unwrap();
    }
    let tip_file = dir.join("cow3.tip");

    // Use the real 128 MiB default ram_budget and write a 160 MiB continuous burst (spilling
    // > 32 MiB to arena_dir_fd SpillStore across multiple 64 MiB segment rotations) PLUS
    // sparse writes spanning > 3 GiB across all 4 L0 radix slots.
    let burst_mib: usize = 160;
    let burst_base_off: u64 = 3 * 1024 * 1024 * 1024; // starts at 3.0 GiB -> ends at 3.156 GiB
    let sparse_writes: &[(u64, u8)] = &[
        (4096, 0xa1),
        (1024 * 1024 * 1024 + 8192, 0xa2),
        (2 * 1024 * 1024 * 1024 + 4096, 0xa3),
        (disk_bytes - 8192, 0xa4),
    ];

    let final_tip = {
        let patch = Cow3ConfigPatch {
            ram_budget: Some(128 * 1024 * 1024),
            sync_on_commit: Some(false),
            ..Default::default()
        };
        let mut disk = Cow3Disk::open_shared_arena(
            &arena_dir,
            &base_path,
            0,
            Some(&patch),
            false,
            false,
            None,
            blocked_spill_dir.clone(),
            Some(tip_file.clone()),
        )
        .unwrap();

        for &(off, pat) in sparse_writes {
            disk.write_at(off, &[pat; 4096]).unwrap();
        }

        // Stream 160 MiB at 3.0 GiB offset in 1 MiB writes without flushing in between so
        // dirty blocks exceed the 128 MiB ram_budget and spill heavily via arena_dir_fd.
        let mut chunk = vec![0u8; 1024 * 1024];
        for m in 0..burst_mib {
            for (p_idx, page) in chunk.chunks_exact_mut(4096).enumerate() {
                let tag = ((m * 257 + p_idx * 13) & 0xff) as u8;
                page.fill(tag);
                page[0..8].copy_from_slice(&((m as u64) * 256 + p_idx as u64).to_le_bytes());
            }
            disk.write_at(burst_base_off + (m as u64) * (1024 * 1024), &chunk)
                .unwrap();
        }
        assert!(
            disk.ram_used_bytes() <= 128 * 1024 * 1024,
            "RAM usage exceeded 128 MiB budget: {}",
            disk.ram_used_bytes()
        );

        // Verify readback of spilled blocks BEFORE flush.
        let mut page_buf = [0u8; 4096];
        for &(off, pat) in sparse_writes {
            disk.read_at(off, &mut page_buf).unwrap();
            assert!(
                page_buf.iter().all(|&b| b == pat),
                "pre-flush readback mismatch for spilled sparse block at {off:#x}"
            );
        }

        disk.flush(true).unwrap();
        disk.active_snap_id()
    };

    let recorded_tip: u64 = std::fs::read_to_string(&tip_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(recorded_tip, final_tip);
    assert!(final_tip >= 1);

    let seg_count = std::fs::read_dir(arena_dir.join("segs"))
        .unwrap()
        .filter_map(Result::ok)
        .count();
    assert!(
        seg_count >= 3,
        "160 MiB flush into 64 MiB segments should rotate >= 3 segments (got {seg_count})"
    );

    // Reopen fresh from disk at final_tip and verify untouched base sentinels, sparse writes
    // across > 3 GiB, and sampled/boundary pages across the entire 160 MiB burst.
    {
        let mut reopened = Cow3Disk::open_shared_arena(
            &arena_dir,
            &base_path,
            recorded_tip,
            None,
            true,
            true,
            None,
            dir.join("ro-spill"),
            None,
        )
        .unwrap();
        let mut page_buf = [0u8; 4096];
        for &(off, pat) in base_sentinels {
            if off >= burst_base_off && off < burst_base_off + (burst_mib as u64) * 1024 * 1024 {
                continue;
            }
            reopened.read_at(off, &mut page_buf).unwrap();
            assert!(
                page_buf.iter().all(|&b| b == pat),
                "base sentinel corrupted at {off:#x}"
            );
        }
        for &(off, pat) in sparse_writes {
            reopened.read_at(off, &mut page_buf).unwrap();
            assert!(
                page_buf.iter().all(|&b| b == pat),
                "reopened sparse write mismatch at {off:#x}"
            );
        }
        for m in [0usize, 1, 31, 63, 64, 127, 128, 129, burst_mib - 1] {
            for p_idx in [0usize, 17, 255] {
                let off = burst_base_off + (m as u64) * (1024 * 1024) + (p_idx as u64) * 4096;
                reopened.read_at(off, &mut page_buf).unwrap();
                let want_seq = (m as u64) * 256 + p_idx as u64;
                let want_tag = ((m * 257 + p_idx * 13) & 0xff) as u8;
                assert_eq!(
                    u64::from_le_bytes(page_buf[0..8].try_into().unwrap()),
                    want_seq,
                    "burst seq mismatch at m={m} p={p_idx}"
                );
                assert!(
                    page_buf[8..].iter().all(|&b| b == want_tag),
                    "burst payload mismatch at m={m} p={p_idx}"
                );
            }
        }
    }

    if unsafe { libc::geteuid() } != 0 {
        let _ = std::fs::set_permissions(&blocked_spill_dir, std::fs::Permissions::from_mode(0o700));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_write_at_atomicity_prevents_torn_flush_on_quota_or_spill_failure() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_tmp_dir("cow3-write-atomic");
    let base_path = dir.join("base.img");
    let base_bytes = write_pattern_base(&base_path, 256 * 1024);

    // 1. Quota exhaustion on block 3 of a 4-block write MUST leave blocks 0..2 completely
    //    untouched so a subsequent flush never commits a torn partial write.
    let arena_quota = dir.join("arena-quota");
    let mut cfg = Cow3Config::layout_4k();
    cfg.disk_quota = 4 * 4096; // room for 4 dirty blocks total
    cfg.ram_budget = 64 * 1024;
    cfg.sync_on_commit = false;
    {
        let arena = Cow3Arena::create(&arena_quota, &base_path, cfg, None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

        // Populate blocks 0 and 1 with valid committed transaction A.
        disk.write_at(0, &[0xAAu8; 8192]).unwrap();
        disk.flush(true).unwrap();

        // Write block 2 (now 3 of 4 quota blocks used, 1 block left).
        disk.write_at(2 * 4096, &[0xBBu8; 4096]).unwrap();

        // Attempt a 4-block multi-block write across blocks 0..4 (needs 2 new blocks: blk 3
        // exceeds quota; blk 0, 1 are already committed so new dirty allocs for 0, 1, 3 = 3 > 1).
        let torn_payload = vec![0xEEu8; 4 * 4096];
        assert_eq!(disk.write_at(0, &torn_payload), Err(CowError::NoSpace));

        // Every block must retain its exact pre-failure bytes (ZERO torn blocks!).
        let mut got = vec![0u8; 4 * 4096];
        disk.read_at(0, &mut got).unwrap();
        assert!(got[0..8192].iter().all(|&b| b == 0xAA));
        assert!(got[8192..12288].iter().all(|&b| b == 0xBB));
        assert_eq!(&got[12288..16384], &base_bytes[12288..16384]);

        disk.flush(true).unwrap();
    }

    // Reopen and verify committed state has ZERO bytes from the failed 0xEE write.
    {
        let mut reopened = Cow3Disk::open_from_path(
            &arena_quota.join(HEADER_FILE_NAME),
            &base_path,
            None,
            true,
            None,
        )
        .unwrap();
        let mut got = vec![0u8; 4 * 4096];
        reopened.read_at(0, &mut got).unwrap();
        assert!(got[0..8192].iter().all(|&b| b == 0xAA));
        assert!(got[8192..12288].iter().all(|&b| b == 0xBB));
        assert_eq!(&got[12288..16384], &base_bytes[12288..16384]);
    }

    // 2. Spill creation failure mid multi-block write MUST also be strictly atomic (no partial
    //    blocks mutated before the block that triggers spill).
    if unsafe { libc::geteuid() } != 0 {
        let arena_spill = dir.join("arena-spill-fail");
        let mut scfg = Cow3Config::layout_4k();
        scfg.ram_budget = 8 * 1024; // 2 blocks fit in RAM
        scfg.sync_on_commit = false;
        {
            let _a = Cow3Arena::create(&arena_spill, &base_path, scfg, None).unwrap();
        }
        let ro_spill_dir = dir.join("ro-spill");
        std::fs::create_dir_all(&ro_spill_dir).unwrap();
        std::fs::set_permissions(&ro_spill_dir, std::fs::Permissions::from_mode(0o500)).unwrap();

        let patch = Cow3ConfigPatch {
            ram_budget: Some(8 * 1024),
            ..Default::default()
        };
        let mut disk = Cow3Disk::open_shared_arena(
            &arena_spill,
            &base_path,
            0,
            Some(&patch),
            false,
            true,
            None,
            ro_spill_dir.clone(),
            None,
        )
        .unwrap();

        // Fill 1 block in RAM (block 0 = 0x41).
        disk.write_at(0, &[0x41u8; 4096]).unwrap();

        // Make arena_spill temporarily read-only too so BOTH spill_dir and arena_dir_fd fail EACCES.
        std::fs::set_permissions(&arena_spill, std::fs::Permissions::from_mode(0o500)).unwrap();

        // Attempt a 4-block write spanning blocks 0..4 (exceeds 2-block ram_budget -> requires spill).
        let write_res = disk.write_at(0, &[0x99u8; 4 * 4096]);
        std::fs::set_permissions(&arena_spill, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ro_spill_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(write_res.is_err(), "expected spill EACCES error");

        // Block 0 MUST still be 0x41 and blocks 1..4 MUST still match base (zero torn mutation!).
        let mut got = vec![0u8; 4 * 4096];
        disk.read_at(0, &mut got).unwrap();
        assert!(got[0..4096].iter().all(|&b| b == 0x41));
        assert_eq!(&got[4096..16384], &base_bytes[4096..16384]);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_shared_writer_300_flushes_spill_discard_and_reboot_reopen_consistency() {
    let dir = unique_tmp_dir("cow3-300-flushes");
    let base_path = dir.join("base.img");
    let disk_size = 2 * 1024 * 1024usize; // 2 MiB (512 blocks)
    let base_bytes = write_pattern_base(&base_path, disk_size);
    let arena_dir = dir.join("arena");
    let tip_file = dir.join("cow3.tip");

    let mut cfg = Cow3Config::layout_4k();
    cfg.segment_max_bytes = 1024 * 1024; // 1 MiB segments -> forces many rotations across 300 flushes
    cfg.ram_budget = 16 * 1024; // 4 blocks in RAM -> forces heavy spilling every flush
    cfg.sync_on_commit = false;
    {
        let _arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    }

    let mut shadow = base_bytes.clone();
    let mut prng: u64 = 0x517c_c1b7_2722_0a95;
    let mut next_u64 = || -> u64 {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        prng
    };

    let patch = Cow3ConfigPatch {
        ram_budget: Some(16 * 1024),
        sync_on_commit: Some(false),
        ..Default::default()
    };

    let final_tip = {
        let mut disk = Cow3Disk::open_shared_arena(
            &arena_dir,
            &base_path,
            0,
            Some(&patch),
            false,
            false,
            None,
            dir.join("unused-spill"),
            Some(tip_file.clone()),
        )
        .unwrap();

        for round in 0..300u32 {
            // Mix multi-block writes (> ram_budget to force direct spill + eviction),
            // unaligned 512-byte partial-block RMW writes, spilled-block overwrites, and discards.
            let num_ops = 4 + (next_u64() % 5) as usize;
            for op in 0..num_ops {
                let kind = (next_u64() % 10) as u8;
                if kind < 6 {
                    // Multi-block write (up to 6 blocks = 24 KiB > 16 KiB ram_budget).
                    let sectors = 1 + (next_u64() % 48) as usize;
                    let len = sectors * 512;
                    let max_sec = (disk_size - len) / 512;
                    let start_off = ((next_u64() as usize) % (max_sec + 1)) * 512;
                    let mut payload = vec![0u8; len];
                    let seed = ((round as usize).wrapping_mul(37) + op * 11) as u8;
                    for (idx, b) in payload.iter_mut().enumerate() {
                        *b = seed.wrapping_add((idx as u8).wrapping_mul(7));
                    }
                    disk.write_at(start_off as u64, &payload).unwrap();
                    shadow[start_off..start_off + len].copy_from_slice(&payload);
                } else if kind < 8 {
                    // Discard (mix of full 4 KiB blocks and unaligned 512 B sectors).
                    let sectors = 1 + (next_u64() % 16) as usize;
                    let len = sectors * 512;
                    let max_sec = (disk_size - len) / 512;
                    let start_off = ((next_u64() as usize) % (max_sec + 1)) * 512;
                    disk.discard_range(start_off as u64, len as u64).unwrap();
                    shadow[start_off..start_off + len].fill(0);
                } else {
                    // Spot readback verification against shadow before flush.
                    let sectors = 1 + (next_u64() % 32) as usize;
                    let len = sectors * 512;
                    let max_sec = (disk_size - len) / 512;
                    let start_off = ((next_u64() as usize) % (max_sec + 1)) * 512;
                    let mut got = vec![0u8; len];
                    disk.read_at(start_off as u64, &mut got).unwrap();
                    assert_eq!(
                        got,
                        shadow[start_off..start_off + len],
                        "pre-flush mismatch on round {round} op {op} at {start_off:#x}"
                    );
                }
            }
            assert!(
                disk.ram_used_bytes() <= 16 * 1024,
                "ram_used_bytes {} exceeded 16 KiB on round {round}",
                disk.ram_used_bytes()
            );
            disk.flush(true).unwrap();
        }
        disk.active_snap_id()
    };

    let recorded_tip: u64 = std::fs::read_to_string(&tip_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(recorded_tip, final_tip);
    assert!(recorded_tip >= 270, "expected >= 270 flushes, got {recorded_tip}");

    // 1. Clean reboot reopen at recorded_tip must match shadow bit-for-bit across entire disk.
    {
        let mut reopened = Cow3Disk::open_shared_arena(
            &arena_dir,
            &base_path,
            recorded_tip,
            None,
            true,
            true,
            None,
            dir.join("ro-spill"),
            None,
        )
        .unwrap();
        let mut full = vec![0u8; disk_size];
        reopened.read_at(0, &mut full).unwrap();
        assert_eq!(full, shadow, "clean reboot reopen mismatch at TIP={recorded_tip}");
    }

    // 2. Simulate abrupt crash: dirty blocks without flush (auto_commit_on_flush=false) +
    //    torn partial manifest frame appended to manifest.log. Reopening must recover cleanly
    //    to recorded_tip with 100% bit-exact shadow equality.
    {
        let mut crash_disk = Cow3Disk::open_shared_arena(
            &arena_dir,
            &base_path,
            recorded_tip,
            Some(&patch),
            false,
            false,
            None,
            dir.join("crash-spill"),
            Some(tip_file.clone()),
        )
        .unwrap();
        crash_disk.set_auto_commit_on_flush(false);
        crash_disk.write_at(0, &[0xFFu8; 32 * 1024]).unwrap();
        drop(crash_disk);
    }
    {
        use std::io::Write;
        let mut mf = OpenOptions::new()
            .append(true)
            .open(arena_dir.join(MANIFEST_FILE_NAME))
            .unwrap();
        let mut torn = Vec::new();
        torn.extend_from_slice(&crate::cow3::format::MAN_MAGIC.to_le_bytes());
        torn.extend_from_slice(&64u32.to_le_bytes());
        torn.push(5); // REC_CREATE_SNAP_V2
        torn.extend_from_slice(&[0u8; 11]); // truncated mid-record
        mf.write_all(&torn).unwrap();
        mf.sync_all().unwrap();
    }

    {
        let mut recovered = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        assert!(recovered.recovered_torn_tail());
        let mut full = vec![0u8; disk_size];
        recovered
            .read_snapshot_range(recorded_tip, 0, &mut full)
            .unwrap();
        assert_eq!(
            full, shadow,
            "post-crash recovered image mismatch at TIP={recorded_tip}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_hardened_spill_unique_xts_tweaks_and_discard_flush_barrier() {
    let dir = unique_tmp_dir("cow3-xts-spill-barrier");
    let base_path = dir.join("base.img");
    let base_bytes = write_pattern_base(&base_path, 512 * 1024);

    // 1. Strict encrypted spill: repeatedly spill, reload, overwrite, and re-spill the same
    //    blocks under tiny ram_budget (both direct-spill=0 and 2-block RAM budget).
    for ram_budget in [0u64, 8 * 1024] {
        let arena_dir = dir.join(format!("strict-{ram_budget}"));
        let key_path = arena_dir.join("master.key");
        let key = generate_strict_key_file(&key_path).unwrap();
        let mut cfg = Cow3Config::layout_4k();
        cfg.isolation = IsolationProfile::Strict;
        cfg.dedup_offline = false;
        cfg.ram_budget = ram_budget;
        cfg.sync_on_commit = false;

        let tip_file = dir.join(format!("tip-{ram_budget}"));
        {
            let _a = Cow3Arena::create_with_key(&arena_dir, &base_path, cfg, Some(&key)).unwrap();
        }
        let patch = Cow3ConfigPatch {
            ram_budget: Some(ram_budget),
            sync_on_commit: Some(false),
            ..Default::default()
        };
        let spill_dir = dir.join(format!("spill-{ram_budget}"));
        std::fs::create_dir_all(&spill_dir).unwrap();

        let snap = {
            let mut disk = Cow3Disk::open_shared_arena(
                &arena_dir,
                &base_path,
                0,
                Some(&patch),
                false,
                false,
                Some(ZeroizingKey(key.0)),
                spill_dir,
                Some(tip_file.clone()),
            )
            .unwrap();
            for iter in 0..8u8 {
                // Write 6 blocks (exceeds both 0 and 8 KiB budgets) overwriting the same logical
                // blocks across iterations so every re-spill uses a distinct XTS tweak.
                let mut payload = vec![0u8; 6 * 4096];
                for b in 0..6usize {
                    payload[b * 4096..(b + 1) * 4096].fill(0x20 + iter * 8 + b as u8);
                }
                disk.write_at(0, &payload).unwrap();
                let mut verify = vec![0u8; 6 * 4096];
                disk.read_at(0, &mut verify).unwrap();
                assert_eq!(verify, payload);
            }
            disk.flush(true).unwrap();
            disk.active_snap_id()
        };

        let mut ro = Cow3Arena::open_ro_shared(&arena_dir, &base_path, None, false, Some(&key))
            .unwrap();
        let mut out = vec![0u8; 6 * 4096];
        ro.read_snapshot_range(snap, 0, &mut out).unwrap();
        for b in 0..6usize {
            assert!(out[b * 4096..(b + 1) * 4096]
                .iter()
                .all(|&v| v == 0x20 + 7 * 8 + b as u8));
        }
    }

    // 2. Large discard while uncommitted dirty data writes are pending MUST NOT commit
    //    unflushed data writes ahead of guest VIRTIO_BLK_T_FLUSH.
    let barrier_arena = dir.join("barrier-arena");
    let big_base = dir.join("big-base.img");
    {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&big_base)
            .unwrap();
        f.set_len(32 * 1024 * 1024).unwrap(); // 8192 blocks
        f.write_all_at(&base_bytes[..4096], 0).unwrap();
    }
    let mut bcfg = Cow3Config::layout_4k();
    bcfg.ram_budget = 64 * 1024; // max_pending_tombstones clamps to MIN_PENDING_TOMBSTONES = 4096
    bcfg.sync_on_commit = false;
    {
        let arena = Cow3Arena::create(&barrier_arena, &big_base, bcfg, None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
        let snap_before = disk.active_snap_id();

        // Dirty block 0 without flushing, then discard 5000 blocks (> max_pending_tombstones).
        disk.write_at(0, &[0xDDu8; 4096]).unwrap();
        disk.discard_range(4096, 5000 * 4096).unwrap();
        assert_eq!(
            disk.active_snap_id(),
            snap_before,
            "discard with pending dirty data must not break flush barrier by committing early"
        );

        disk.flush(true).unwrap();
        assert!(disk.active_snap_id() > snap_before);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_incremental_manifest_shared_flush_direct_seg_read_and_inram_overwrite() {
    use crate::cow3::DirectReadExtent;
    let dir = unique_tmp_dir("cow3-fastpaths");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let tip_path = dir.join("cow3.tip");
    let disk_bytes = 256 * 4096usize;
    let base_data = write_pattern_base(&base_path, disk_bytes);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = true;
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    drop(arena);

    // Open two concurrent shared-arena writers against the same arena.
    let mut disk_a = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        0,
        None,
        false,
        false,
        None,
        dir.join("spill-a"),
        Some(tip_path.clone()),
    )
    .unwrap();
    let mut disk_b = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        0,
        None,
        false,
        false,
        None,
        dir.join("spill-b"),
        None,
    )
    .unwrap();

    // 1. Single-block InRam overwrite fast path + atomicity on read_src error.
    disk_a.write_at(4096, &[0x33u8; 4096]).unwrap();
    disk_a.write_at(4096 + 512, &[0x77u8; 512]).unwrap();
    let err = disk_a.write_at_from_fn(4096, 4096, |_, _| Err(CowError::Io(libc::EIO)));
    assert_eq!(err, Err(CowError::Io(libc::EIO)));
    let mut blk1 = [0u8; 4096];
    disk_a.read_at(4096, &mut blk1).unwrap();
    assert!(blk1[..512].iter().all(|&b| b == 0x33));
    assert!(blk1[512..1024].iter().all(|&b| b == 0x77));
    assert!(blk1[1024..].iter().all(|&b| b == 0x33));

    // 2. Repeated flushes on disk_a exercise 0-byte incremental manifest reload & active seg reuse.
    disk_a.write_at(8192, &[0x44u8; 4096]).unwrap();
    disk_a.flush(true).unwrap();
    let tip1 = std::fs::read_to_string(&tip_path)
        .unwrap()
        .trim()
        .parse::<u64>()
        .unwrap();
    assert_eq!(tip1, disk_a.active_snap_id());

    // 3. Concurrent commit by disk_b appends to manifest.log; disk_a must replay delta cleanly.
    disk_b.write_at(16384, &[0x55u8; 4096]).unwrap();
    let snap_b = disk_b.commit_snapshot().unwrap();
    assert!(snap_b > tip1);

    // 4. External manifest checkpoint replaces manifest.log inode; disk_a must fall back seamlessly.
    {
        let mut meta_arena = Cow3Arena::open_meta_rw_blocking(&arena_dir, None, None).unwrap();
        meta_arena.checkpoint_manifest().unwrap();
    }
    disk_a.write_at(12288, &[0x66u8; 4096]).unwrap();
    disk_a.flush(true).unwrap();
    let tip2 = std::fs::read_to_string(&tip_path)
        .unwrap()
        .trim()
        .parse::<u64>()
        .unwrap();
    assert!(tip2 > snap_b);

    // 5. Lock-free plan_direct_read spans Base (blk 0) + committed Seg (blk 1..=3) + Base (blk 4).
    let plan = disk_a
        .plan_direct_read(0, 5 * 4096)
        .unwrap()
        .expect("mixed Base + unencrypted Seg read must return a lock-free DirectReadPlan");
    assert!(
        plan.extents
            .iter()
            .any(|e| matches!(e, DirectReadExtent::Seg { .. })),
        "expected coalesced DirectReadExtent::Seg in plan"
    );
    let mut assembled = Vec::with_capacity(5 * 4096);
    for ext in plan.extents {
        match ext {
            DirectReadExtent::Base { file_off, len } => {
                let mut tmp = vec![0u8; len];
                plan.base_file.read_exact_at(&mut tmp, file_off).unwrap();
                assembled.extend_from_slice(&tmp);
            }
            DirectReadExtent::Seg {
                file,
                file_off,
                len,
            } => {
                let mut tmp = vec![0u8; len];
                file.read_exact_at(&mut tmp, file_off).unwrap();
                assembled.extend_from_slice(&tmp);
            }
            DirectReadExtent::Zero { len } => {
                assembled.resize(assembled.len() + len, 0);
            }
        }
    }
    assert_eq!(&assembled[0..4096], &base_data[0..4096]);
    assert_eq!(&assembled[4096..8192], &blk1[..]);
    assert!(assembled[8192..12288].iter().all(|&b| b == 0x44));
    assert!(assembled[12288..16384].iter().all(|&b| b == 0x66));
    assert_eq!(&assembled[16384..20480], &base_data[16384..20480]);

    drop(disk_a);
    drop(disk_b);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_prezeroed_manifest_segment_and_atomic_tip_survive_reopen_and_external_replace() {
    let dir = unique_tmp_dir("prezero-tip");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let tip_path = dir.join("cow3.tip");
    let _base = write_pattern_base(&base_path, 512 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.segment_max_bytes = 64 * 1024 * 1024;
    cfg.sync_on_commit = true;
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    drop(arena);

    let mut disk = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        0,
        None,
        false,
        false,
        None,
        dir.clone(),
        Some(tip_path.clone()),
    )
    .unwrap();

    // Drive enough synced flushes to cross the 4 KiB manifest pre-zeroing watermark and
    // trigger 4 MiB active segment pre-zeroing with atomic tip updates.
    for round in 1u8..=40 {
        let off = ((round as u64) % 16) * 4096;
        disk.write_at(off, &[round; 4096]).unwrap();
        disk.flush(true).unwrap();
    }

    let tip_before = std::fs::read_to_string(&tip_path)
        .unwrap()
        .trim()
        .parse::<u64>()
        .unwrap();

    disk.write_at(0, &[0x99u8; 4096]).unwrap();
    disk.flush(true).unwrap();
    let tip_mid = std::fs::read_to_string(&tip_path)
        .unwrap()
        .trim()
        .parse::<u64>()
        .unwrap();
    assert!(tip_mid > tip_before);

    // Externally replacing tip_path still persists the next flush cleanly.
    write_tip_file_atomic(&tip_path, tip_mid).unwrap();
    disk.write_at(4096, &[0x77u8; 4096]).unwrap();
    disk.flush(true).unwrap();
    let tip_final = std::fs::read_to_string(&tip_path)
        .unwrap()
        .trim()
        .parse::<u64>()
        .unwrap();
    assert!(tip_final > tip_mid);

    // While live, manifest.log carries its 256 KiB pre-zeroed chunk and a concurrent RO
    // reopen must read it cleanly without flagging a torn tail.
    let live_man_len = std::fs::metadata(arena_dir.join(MANIFEST_FILE_NAME))
        .unwrap()
        .len();
    assert_eq!(live_man_len, 256 * 1024);
    {
        let mut live_ro = Cow3Arena::open(&arena_dir, &base_path, None, true, None).unwrap();
        assert!(!live_ro.recovered_torn_tail());
        let mut buf = [0u8; 4096];
        live_ro.read_snapshot_range(tip_final, 0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x99));
    }
    drop(disk);

    // Clean shutdown trims manifest.log back to exact valid record length.
    let closed_man_len = std::fs::metadata(arena_dir.join(MANIFEST_FILE_NAME))
        .unwrap()
        .len();
    assert!(closed_man_len < live_man_len && closed_man_len > 4096);

    // Reopen fresh arena from disk: pre-zeroed segment tail and trimmed manifest must NOT
    // flag torn tail and must read back every committed block bit-exact.
    let mut reopened = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
    assert!(!reopened.recovered_torn_tail());
    let mut buf = [0u8; 4096];
    reopened.read_snapshot_range(tip_final, 0, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x99));
    reopened
        .read_snapshot_range(tip_final, 4096, &mut buf)
        .unwrap();
    assert!(buf.iter().all(|&b| b == 0x77));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_prezeroed_manifest_recovers_all_torn_tail_variants_in_rw_and_ro_modes() {
    let dir = unique_tmp_dir("prezero-torn-tail");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let tip_path = dir.join("cow3.tip");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.segment_max_bytes = 64 * 1024 * 1024;
    cfg.sync_on_commit = true;
    drop(Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap());

    let mut disk = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        0,
        None,
        false,
        false,
        None,
        dir.clone(),
        Some(tip_path.clone()),
    )
    .unwrap();
    for round in 1u8..=45 {
        disk.write_at(((round as u64) % 8) * 4096, &[round; 4096])
            .unwrap();
        disk.flush(true).unwrap();
    }
    disk.write_at(0, &[0xCCu8; 4096]).unwrap();
    disk.flush(true).unwrap();
    let committed_tip = std::fs::read_to_string(&tip_path)
        .unwrap()
        .trim()
        .parse::<u64>()
        .unwrap();

    // Capture the live 256 KiB pre-zeroed manifest bytes and exact valid record end.
    let man_path = arena_dir.join(MANIFEST_FILE_NAME);
    let live_man_bytes = std::fs::read(&man_path).unwrap();
    assert_eq!(live_man_bytes.len(), 256 * 1024);
    let valid_end = disk.arena().manifest_file_len() as usize;
    assert!(valid_end > 4096 && valid_end + 128 < live_man_bytes.len());
    drop(disk);

    let magic = crate::cow3::format::MAN_MAGIC.to_le_bytes();
    let variants: [(&str, Vec<u8>); 4] = [
        // (a) 4-byte MAN_MAGIC flushed with zeroed rec_len == 0 in pre-zeroed chunk.
        ("magic_only_zero_len", magic.to_vec()),
        // (b) Valid magic + partial/undersized rec_len (8 bytes) in pre-zeroed chunk.
        ("short_invalid_rec_len", {
            let mut v = magic.to_vec();
            v.extend_from_slice(&8u32.to_le_bytes());
            v.push(5); // REC_CREATE_SNAP_V2
            v
        }),
        // (c) Valid header + valid rec_len + non-zero payload with bad CRC inside 256 KiB chunk.
        ("corrupt_crc_inside_chunk", {
            let mut v = magic.to_vec();
            v.extend_from_slice(&32u32.to_le_bytes());
            v.push(5); // REC_CREATE_SNAP_V2
            v.extend_from_slice(&[0u8; 3]); // reserved
            v.extend_from_slice(&[0x55u8; 16]); // torn payload
            v.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // bad CRC
            v
        }),
        // (d) Out-of-order page flush: magic bytes stay 0x00000000 while later bytes are non-zero.
        ("out_of_order_zero_magic", {
            let mut v = vec![0u8; 64];
            v[32..48].fill(0xAA);
            v
        }),
    ];

    for (name, torn_bytes) in variants {
        let mut damaged = live_man_bytes.clone();
        damaged[valid_end..valid_end + torn_bytes.len()].copy_from_slice(&torn_bytes);
        std::fs::write(&man_path, &damaged).unwrap();

        // RO reopen must recover cleanly without failing closed.
        {
            let mut ro = Cow3Arena::open(&arena_dir, &base_path, None, true, None)
                .unwrap_or_else(|e| panic!("RO reopen failed for torn variant {name}: {e}"));
            assert!(
                ro.recovered_torn_tail(),
                "RO reopen must report recovered_torn_tail for {name}"
            );
            let mut buf = [0u8; 4096];
            ro.read_snapshot_range(committed_tip, 0, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == 0xCC));
        }

        // Shared-writer incremental reopen + new flush must truncate torn tail cleanly.
        {
            let mut rw_disk = Cow3Disk::open_shared_arena(
                &arena_dir,
                &base_path,
                committed_tip,
                None,
                false,
                false,
                None,
                dir.clone(),
                Some(tip_path.clone()),
            )
            .unwrap_or_else(|e| panic!("shared open failed for {name}: {e}"));
            rw_disk.write_at(4096, &[0xDDu8; 4096]).unwrap();
            rw_disk
                .flush(true)
                .unwrap_or_else(|e| panic!("post-recovery flush failed for {name}: {e}"));
            let next_tip = std::fs::read_to_string(&tip_path)
                .unwrap()
                .trim()
                .parse::<u64>()
                .unwrap();
            drop(rw_disk);

            // Reopen fresh RW arena after post-recovery commit -> zero torn tail, bit-exact.
            let mut check = Cow3Arena::open(&arena_dir, &base_path, None, false, None)
                .unwrap_or_else(|e| panic!("final reopen failed for {name}: {e}"));
            assert!(!check.recovered_torn_tail());
            let mut b0 = [0u8; 4096];
            let mut b1 = [0u8; 4096];
            check.read_snapshot_range(next_tip, 0, &mut b0).unwrap();
            check.read_snapshot_range(next_tip, 4096, &mut b1).unwrap();
            assert!(b0.iter().all(|&b| b == 0xCC));
            assert!(b1.iter().all(|&b| b == 0xDD));
        }

        // Restore clean live_man_bytes for the next variant.
        std::fs::write(&man_path, &live_man_bytes).unwrap();
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_batch_eviction_rolls_back_dirty_blocks_and_ram_usage_on_spill_open_error() {
    let dir = unique_tmp_dir("evict-spill-err");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.ram_budget = 16 * 1024; // 4 blocks in RAM
    cfg.sync_on_commit = false;
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

    // Fill all 4 RAM blocks cleanly (no spill yet).
    for i in 0u64..4 {
        disk.write_at(i * 4096, &[(0x30 + i as u8); 4096]).unwrap();
    }
    assert_eq!(disk.dirty_len_for_test(), 4);
    assert_eq!(disk.ram_used_bytes_for_test(), 16 * 1024);

    // Force ensure_spill() to fail when a 5th block triggers eviction.
    disk.set_fail_spill_open_for_test(true);
    let err = disk.write_at(4 * 4096, &[0x99u8; 4096]).unwrap_err();
    assert_eq!(err, CowError::Io(libc::EMFILE));

    // All 4 previously acknowledged dirty blocks and RAM accounting must remain intact.
    assert_eq!(disk.dirty_len_for_test(), 4);
    assert_eq!(disk.ram_used_bytes_for_test(), 16 * 1024);
    for i in 0u64..4 {
        let mut buf = [0u8; 4096];
        disk.read_at(i * 4096, &mut buf).unwrap();
        assert!(
            buf.iter().all(|&b| b == 0x30 + i as u8),
            "previously acknowledged dirty block {i} was lost after spill open failure"
        );
    }

    // Re-enabling spill allows eviction, write, and commit to succeed cleanly.
    disk.set_fail_spill_open_for_test(false);
    disk.write_at(4 * 4096, &[0x99u8; 4096]).unwrap();
    let sid = disk.commit_snapshot().unwrap();
    let mut check = [0u8; 4096];
    disk.arena_mut().read_snapshot_range(sid, 0, &mut check).unwrap();
    assert!(check.iter().all(|&b| b == 0x30));
    disk.arena_mut()
        .read_snapshot_range(sid, 4 * 4096, &mut check)
        .unwrap();
    assert!(check.iter().all(|&b| b == 0x99));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_shared_writer_pins_manifest_fd_preventing_external_replace_stale_cache() {
    let dir = unique_tmp_dir("manifest-fd-pin");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let tip_a = dir.join("tip-a");
    let tip_b = dir.join("tip-b");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = false;
    drop(Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap());

    let mut disk_a = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        0,
        None,
        false,
        false,
        None,
        dir.join("spill-a"),
        Some(tip_a.clone()),
    )
    .unwrap();
    let mut disk_b = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        0,
        None,
        false,
        false,
        None,
        dir.join("spill-b"),
        Some(tip_b.clone()),
    )
    .unwrap();

    // disk_a commits and triggers a manifest checkpoint (new inode); sync_cached_state_from
    // must pin that new inode read-only so external checkpoints cannot reuse its inode number.
    disk_a.write_at(0, &[0x41u8; 4096]).unwrap();
    let snap_a1 = disk_a.commit_snapshot().unwrap();
    {
        let mut admin = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        admin.checkpoint_manifest().unwrap();
    }
    // disk_a syncs to the checkpointed inode and pins it.
    disk_a.write_at(4096, &[0x42u8; 4096]).unwrap();
    let snap_a2 = disk_a.commit_snapshot().unwrap();

    // Meanwhile disk_b commits and an external checkpoint replaces manifest.log repeatedly.
    disk_b.write_at(8192, &[0x43u8; 4096]).unwrap();
    let snap_b1 = disk_b.commit_snapshot().unwrap();
    for _ in 0..3 {
        let mut admin = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        admin.checkpoint_manifest().unwrap();
    }

    // disk_a commits again: it MUST detect the replaced manifest inode (zero stale state)
    // and preserve snap_b1 alongside its own new snapshot.
    disk_a.write_at(12288, &[0x44u8; 4096]).unwrap();
    let snap_a3 = disk_a.commit_snapshot().unwrap();
    drop(disk_a);
    drop(disk_b);

    let mut verify = Cow3Arena::open(&arena_dir, &base_path, None, true, None).unwrap();
    assert!(verify.snapshot_record(snap_a1).is_some());
    assert!(verify.snapshot_record(snap_a2).is_some());
    assert!(verify.snapshot_record(snap_b1).is_some());
    assert!(verify.snapshot_record(snap_a3).is_some());
    let mut buf = [0u8; 4096];
    verify.read_snapshot_range(snap_b1, 8192, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x43));
    verify.read_snapshot_range(snap_a3, 12288, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x44));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_atomic_tip_update_replaces_inode_and_preserves_snapshot_on_post_rename_sync_error() {
    use std::os::unix::fs::MetadataExt;
    let dir = unique_tmp_dir("atomic-tip-sync-err");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let tip_path = dir.join("cow3.tip");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = true;
    drop(Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap());

    let mut disk = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        0,
        None,
        false,
        false,
        None,
        dir.clone(),
        Some(tip_path.clone()),
    )
    .unwrap();

    // Flush 1 creates cow3.tip atomically.
    disk.write_at(0, &[0x11u8; 4096]).unwrap();
    disk.flush(true).unwrap();
    let ino1 = std::fs::metadata(&tip_path).unwrap().ino();
    let tip1 = std::fs::read_to_string(&tip_path)
        .unwrap()
        .trim()
        .parse::<u64>()
        .unwrap();

    // Flush 2 replaces cow3.tip atomically via temp+fsync+renameat (never in-place).
    // Keep old inode pinned so filesystem cannot recycle ino1 immediately.
    let _pin_old = File::open(&tip_path).unwrap();
    disk.write_at(4096, &[0x22u8; 4096]).unwrap();
    disk.flush(true).unwrap();
    let ino2 = std::fs::metadata(&tip_path).unwrap().ino();
    assert_ne!(ino1, ino2, "atomic tip update must publish a fresh inode");
    let tip2 = std::fs::read_to_string(&tip_path)
        .unwrap()
        .trim()
        .parse::<u64>()
        .unwrap();
    assert!(tip2 > tip1);

    // Simulate directory fsync failure AFTER renameat has already published tip3.
    // The flush returns an error, but MUST NOT delete the published snapshot!
    disk.set_fail_tip_post_rename_sync_for_test(true);
    disk.write_at(8192, &[0x33u8; 4096]).unwrap();
    assert!(disk.flush(true).is_err());
    let tip3 = std::fs::read_to_string(&tip_path)
        .unwrap()
        .trim()
        .parse::<u64>()
        .unwrap();
    assert!(tip3 > tip2);

    // Before a newer tip succeeds, tip3 MUST remain intact and bootable in the arena.
    {
        let mut mid = Cow3Arena::open(&arena_dir, &base_path, None, true, None).unwrap();
        assert!(
            mid.snapshot_record(tip3).is_some(),
            "published tip snapshot {tip3} must not be deleted on post-rename sync error"
        );
        let mut buf = [0u8; 4096];
        mid.read_snapshot_range(tip3, 8192, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x33));
    }

    // Once a subsequent flush publishes tip4 durably, the previously orphaned tip3 MUST
    // be retired cleanly instead of leaking as a permanent GC root.
    disk.set_fail_tip_post_rename_sync_for_test(false);
    disk.write_at(8192, &[0x34u8; 4096]).unwrap();
    disk.flush(true).unwrap();
    let tip4 = std::fs::read_to_string(&tip_path)
        .unwrap()
        .trim()
        .parse::<u64>()
        .unwrap();
    assert!(tip4 > tip3);
    disk.set_auto_commit_on_flush(false);
    drop(disk);

    let mut reopened = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
    assert!(
        reopened.snapshot_record(tip4).is_some(),
        "latest durable tip snapshot {tip4} must be present"
    );
    assert!(
        reopened.snapshot_record(tip3).is_none(),
        "orphaned post-rename tip snapshot {tip3} must be retired after tip4 publishes durably"
    );
    let mut buf = [0u8; 4096];
    reopened.read_snapshot_range(tip4, 8192, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x34));

    // Pre-rename tip error (missing parent directory) must still roll back cleanly.
    let bad_tip = dir.join("missing-subdir").join("cow3.tip");
    let snap_count_before = reopened.snapshot_count();
    drop(reopened);
    let mut bad_disk = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        tip4,
        None,
        false,
        false,
        None,
        dir.clone(),
        Some(bad_tip),
    )
    .unwrap();
    bad_disk.write_at(12288, &[0x44u8; 4096]).unwrap();
    assert!(bad_disk.flush(true).is_err());
    bad_disk.set_auto_commit_on_flush(false);
    drop(bad_disk);
    let verify = Cow3Arena::open(&arena_dir, &base_path, None, true, None).unwrap();
    assert_eq!(
        verify.snapshot_count(),
        snap_count_before,
        "pre-rename tip write error must roll back the uncommitted snapshot"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_resumed_standard_active_segment_starts_dirty_for_sync_durable() {
    let dir = unique_tmp_dir("resumed-seg-dirty");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = false;
    {
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
        disk.write_at(0, &[0x7Au8; 4096]).unwrap();
        disk.commit_snapshot().unwrap();
    }

    // Reopening a Standard arena that resumes an existing active segment must mark
    // active_dirty=true so sync_durable() / forced-sync commits never skip fdatasync.
    let reopened = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
    assert!(
        reopened.is_active_segment_dirty_for_test(),
        "resumed Standard active segment must start dirty"
    );
    reopened.sync_durable().unwrap();
    assert!(
        !reopened.is_active_segment_dirty_for_test(),
        "sync_durable() must flush and clear active_dirty on resumed segment"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_prezero_failure_rolls_back_file_length_without_failing_payload_write() {
    let dir = unique_tmp_dir("prezero-rollback");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.segment_max_bytes = 64 * 1024 * 1024;
    cfg.sync_on_commit = true;
    let mut arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    // Inject pre-zero failure partway into trailing zero padding on both manifest and segment.
    arena.set_manifest_prezero_fail_after_for_test(Some(4096));
    arena.set_segment_prezero_fail_after_for_test(Some(4096));
    let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

    // Drive enough synced commits to cross both the segment (> 4 KiB) and manifest (>= 4 KiB)
    // pre-zeroing watermarks. Every commit MUST succeed and roll back partial padding cleanly.
    let mut last_snap = 0u64;
    for round in 1u8..=45 {
        disk.write_at(((round as u64) % 8) * 4096, &[round; 4096])
            .unwrap();
        last_snap = disk.commit_snapshot().unwrap();
    }

    let man_len = std::fs::metadata(arena_dir.join(MANIFEST_FILE_NAME))
        .unwrap()
        .len();
    assert_eq!(
        man_len,
        disk.arena().manifest_file_len(),
        "failed manifest pre-zero must truncate back to exact valid record end"
    );
    let seg_len = std::fs::metadata(
        arena_dir
            .join(crate::cow3::disk::SEGS_DIR_NAME)
            .join("seg-00000001.kc3"),
    )
    .unwrap()
    .len();
    assert!(
        seg_len < 4 * 1024 * 1024,
        "failed segment pre-zero must not leave unaligned/partial 4 MiB padding (len={seg_len})"
    );
    assert!(
        disk.arena().prealloc_bytes_written() > 0,
        "partial pre-zero bytes written before rollback must be accounted separately"
    );
    drop(disk);

    // Fresh reopen must see zero torn tail and bit-exact committed blocks.
    let mut reopened = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
    assert!(!reopened.recovered_torn_tail());
    let mut buf = [0u8; 4096];
    reopened
        .read_snapshot_range(last_snap, (45 % 8) * 4096, &mut buf)
        .unwrap();
    assert!(buf.iter().all(|&b| b == 45));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_plan_direct_read_caps_unique_segment_handles_and_falls_back_cleanly() {
    let dir = unique_tmp_dir("direct-read-fd-cap");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let _base = write_pattern_base(&base_path, 4 * 1024 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    // Minimum 1 MiB segment cap; writing ~960 KiB filler per commit forces 4 distinct
    // segments while fd_lru_cap=4 caps direct-read plans at max_seg_handles = 2.
    cfg.segment_max_bytes = 1024 * 1024;
    cfg.fd_lru_cap = 4;
    cfg.sync_on_commit = false;
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

    // Create 4 distinct segments: each commit writes 4 KiB at block i plus ~960 KiB filler
    // at high offsets so the next commit rotates to a fresh segment file.
    let filler = vec![0xEEu8; 960 * 1024];
    for i in 0u64..4 {
        disk.write_at(i * 4096, &[(0x60 + i as u8); 4096]).unwrap();
        disk.write_at(1024 * 1024, &filler).unwrap();
        disk.commit_snapshot().unwrap();
    }

    // 1-2 segment read succeeds via lock-free DirectReadPlan and defers phys_bytes_read
    // accounting until completed reads are reported.
    let read_before = disk.arena().phys_bytes_read();
    let small_plan = disk.plan_direct_read(0, 8192).unwrap();
    assert!(
        small_plan.is_some(),
        "read within segment handle cap must produce a DirectReadPlan"
    );
    assert_eq!(
        disk.arena().phys_bytes_read(),
        read_before,
        "plan_direct_read must not pre-charge phys_bytes_read before I/O completes"
    );
    let plan = small_plan.unwrap();
    plan.record_seg_bytes_read(8192);
    assert_eq!(disk.arena().phys_bytes_read(), read_before + 8192);

    // 4-segment read exceeds max_seg_handles (=2) and must fall back cleanly to Ok(None)
    // without exceeding fd_lru_cap or returning IOERR.
    let wide_plan = disk.plan_direct_read(0, 4 * 4096).unwrap();
    assert!(
        wide_plan.is_none(),
        "multi-segment read exceeding handle cap must return Ok(None) for locked fallback"
    );

    // Full locked read returns bit-exact data across all 4 segments within fd_lru_cap.
    let mut full = vec![0u8; 4 * 4096];
    disk.read_at(0, &mut full).unwrap();
    for i in 0usize..4 {
        assert!(full[i * 4096..(i + 1) * 4096]
            .iter()
            .all(|&b| b == 0x60 + i as u8));
    }
    assert!(disk.arena().open_ro_fd_count() <= 4);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_manifest_sync_failure_rolls_back_write_pos_and_retries_without_duplicate_snap_id() {
    let dir = unique_tmp_dir("manifest-sync-rollback");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = true;
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

    // Commit snap 1 cleanly.
    disk.write_at(0, &[0x11u8; 4096]).unwrap();
    let snap1 = disk.commit_snapshot().unwrap();
    let pos_after_snap1 = disk.arena().manifest_file_len();

    // Inject transient fdatasync failure on CreateSnap(snap1 + 1).
    disk.write_at(4096, &[0x22u8; 4096]).unwrap();
    disk.arena_mut().set_manifest_fail_sync_once_for_test(true);
    assert!(
        disk.commit_snapshot().is_err(),
        "injected manifest sync failure must fail commit_snapshot()"
    );
    assert_eq!(
        disk.arena().manifest_file_len(),
        pos_after_snap1,
        "write_pos must NOT advance when manifest fdatasync fails"
    );
    assert_eq!(
        std::fs::metadata(arena_dir.join(MANIFEST_FILE_NAME))
            .unwrap()
            .len(),
        pos_after_snap1,
        "failed manifest append must truncate back to previous write_pos"
    );

    // Retry commit_snapshot(): must succeed with the same snap_id without leaving a
    // duplicate CreateSnap record in manifest.log.
    let snap2 = disk.commit_snapshot().unwrap();
    assert_eq!(snap2, snap1 + 1);
    drop(disk);

    // Reopen fresh arena from disk: full replay must succeed with zero duplicate snap_id
    // errors and bit-exact data for both snapshots.
    let mut reopened = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
    assert!(!reopened.recovered_torn_tail());
    assert!(reopened.snapshot_record(snap1).is_some());
    assert!(reopened.snapshot_record(snap2).is_some());
    let mut buf = [0u8; 4096];
    reopened.read_snapshot_range(snap2, 4096, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x22));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_manifest_recovers_non_aligned_partial_prezero_and_torn_frame_zero_tail() {
    let dir = unique_tmp_dir("manifest-partial-prezero");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = true;
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

    // Commit enough records so manifest.log has valid records past 4 KiB and pre-zeroing
    // is accounted in prealloc_bytes_written() and cleared by reset_io_counters().
    let mut last_snap = 0u64;
    for round in 1u8..=45 {
        disk.write_at(((round as u64) % 8) * 4096, &[round; 4096])
            .unwrap();
        last_snap = disk.commit_snapshot().unwrap();
    }
    assert!(
        disk.arena().prealloc_bytes_written() > 0,
        "manifest and segment pre-zeroing must be accounted in prealloc_bytes_written()"
    );
    disk.arena().reset_io_counters();
    assert_eq!(
        disk.arena().prealloc_bytes_written(),
        0,
        "reset_io_counters() must reset prealloc_bytes_written() to 0"
    );
    drop(disk);

    let man_path = arena_dir.join(MANIFEST_FILE_NAME);
    let clean = std::fs::read(&man_path).unwrap();
    let valid_end = clean.len();
    assert!(valid_end > 4096);

    // Case 1: Non-256-KiB-aligned partial pre-zero tail (e.g. +192 KiB > MAX_MAN_REC_BYTES,
    // simulating power loss midway through 256 KiB pre-zeroing after the record synced).
    let mut partial_zeros = clean.clone();
    partial_zeros.extend_from_slice(&vec![0u8; 192 * 1024]);
    assert_ne!(partial_zeros.len() % (256 * 1024), 0);
    std::fs::write(&man_path, &partial_zeros).unwrap();
    {
        let ro = Cow3Arena::open(&arena_dir, &base_path, None, true, None).unwrap();
        assert!(ro.recovered_torn_tail());
        assert_eq!(ro.latest_snap_id(), last_snap);
    }
    {
        let rw = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        assert!(rw.recovered_torn_tail());
        assert_eq!(rw.latest_snap_id(), last_snap);
        assert_eq!(rw.manifest_file_len() as usize, valid_end);
        assert_eq!(std::fs::metadata(&man_path).unwrap().len() as usize, valid_end);
    }

    // Case 2: Torn frame (bad CRC) followed by non-256-KiB-aligned bounded zero padding.
    let mut torn_plus_pad = clean.clone();
    let rec_len: u32 = 64;
    torn_plus_pad.extend_from_slice(&crate::cow3::format::MAN_MAGIC.to_le_bytes());
    torn_plus_pad.extend_from_slice(&rec_len.to_le_bytes());
    torn_plus_pad.push(5); // REC_CREATE_SNAP_V2
    torn_plus_pad.extend_from_slice(&[0u8; 3]);
    torn_plus_pad.extend_from_slice(&[0x5Au8; 52]); // bad CRC
    torn_plus_pad.extend_from_slice(&vec![0u8; 64 * 1024]); // non-256-KiB-aligned zero pad
    assert_ne!(torn_plus_pad.len() % (256 * 1024), 0);
    std::fs::write(&man_path, &torn_plus_pad).unwrap();
    {
        let ro = Cow3Arena::open(&arena_dir, &base_path, None, true, None).unwrap();
        assert!(ro.recovered_torn_tail());
        assert_eq!(ro.latest_snap_id(), last_snap);
    }
    {
        let rw = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        assert!(rw.recovered_torn_tail());
        assert_eq!(rw.latest_snap_id(), last_snap);
        assert_eq!(rw.manifest_file_len() as usize, valid_end);
    }

    // Case 3: Torn frame followed by a LATER valid frame (mid-log corruption) MUST still fail closed!
    let mut mid_corrupt = clean.clone();
    mid_corrupt.extend_from_slice(&crate::cow3::format::MAN_MAGIC.to_le_bytes());
    mid_corrupt.extend_from_slice(&rec_len.to_le_bytes());
    mid_corrupt.push(5);
    mid_corrupt.extend_from_slice(&[0u8; 3]);
    mid_corrupt.extend_from_slice(&[0x5Au8; 52]);
    // Append a valid DeleteSnap frame after the corrupt frame.
    let mut del_frame = Vec::new();
    del_frame.extend_from_slice(&crate::cow3::format::MAN_MAGIC.to_le_bytes());
    del_frame.extend_from_slice(&32u32.to_le_bytes());
    del_frame.push(2); // REC_DELETE_SNAP
    del_frame.extend_from_slice(&[0u8; 3]);
    del_frame.extend_from_slice(&1u64.to_le_bytes());
    del_frame.extend_from_slice(&999u64.to_le_bytes());
    let del_crc = crate::crypto::crc32c(&del_frame);
    del_frame.extend_from_slice(&del_crc.to_le_bytes());
    mid_corrupt.extend_from_slice(&del_frame);
    mid_corrupt.extend_from_slice(&vec![0u8; 64 * 1024]);
    std::fs::write(&man_path, &mid_corrupt).unwrap();
    assert!(
        Cow3Arena::open(&arena_dir, &base_path, None, true, None).is_err(),
        "mid-log corruption followed by a later valid frame must still fail closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_plan_direct_read_reuses_pinned_seg_fd_and_falls_back_on_radix_emfile() {
    use std::sync::Arc;
    use crate::cow3::DirectReadExtent;

    let dir = unique_tmp_dir("direct-read-reuse-emfile");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let _base = write_pattern_base(&base_path, 4 * 1024 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.segment_max_bytes = 1024 * 1024;
    cfg.fd_lru_cap = 4; // max_seg_handles = 2
    cfg.sync_on_commit = false;
    {
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg.clone(), None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

        // Commit 1 -> seg 1 holds block 0 and block 2 (plus filler so commit 2 rotates to seg 2).
        let filler = vec![0xEEu8; 960 * 1024];
        disk.write_at(0, &[0xA1u8; 4096]).unwrap();
        disk.write_at(2 * 4096, &[0xA3u8; 4096]).unwrap();
        disk.write_at(1024 * 1024, &filler).unwrap();
        disk.commit_snapshot().unwrap();

        // Commit 2 -> seg 2 holds block 1 (plus filler so commit 3 rotates to seg 3).
        disk.write_at(4096, &[0xB2u8; 4096]).unwrap();
        disk.write_at(2 * 1024 * 1024, &filler).unwrap();
        disk.commit_snapshot().unwrap();
    }

    // Reopen read-only with fd_lru_cap = 4 (max_seg_handles = 2).
    let arena = Cow3Arena::open(&arena_dir, &base_path, Some(&cfg), true, None).unwrap();
    let mut disk = Cow3Disk::from_arena(arena, None, true).unwrap();

    // Part A: Single 3-block read [0..3] visits seg 1 -> seg 2 -> seg 1.
    // Even if seg 1 is revisited, plan_direct_read MUST reuse the exact same Arc<File>
    // (zero duplicate FD opens for seg 1).
    disk.arena().reset_io_counters();
    let plan = disk
        .plan_direct_read(0, 3 * 4096)
        .unwrap()
        .expect("2-segment interleaved read within cap must produce DirectReadPlan");
    assert_eq!(plan.extents.len(), 3);
    let f0 = match &plan.extents[0] {
        DirectReadExtent::Seg { file, .. } => Arc::clone(file),
        other => panic!("expected Seg extent 0, got {other:?}"),
    };
    let f1 = match &plan.extents[1] {
        DirectReadExtent::Seg { file, .. } => Arc::clone(file),
        other => panic!("expected Seg extent 1, got {other:?}"),
    };
    let f2 = match &plan.extents[2] {
        DirectReadExtent::Seg { file, .. } => Arc::clone(file),
        other => panic!("expected Seg extent 2, got {other:?}"),
    };
    assert!(
        Arc::ptr_eq(&f0, &f2),
        "revisited segment inside plan_direct_read must reuse pinned Arc<File>"
    );
    assert!(!Arc::ptr_eq(&f0, &f1));
    assert!(
        disk.arena().segments.seg_opens() <= 2,
        "revisited segment must not open duplicate OS FDs (opens={})",
        disk.arena().segments.seg_opens()
    );
    drop(plan);

    // Part B: EMFILE during resolve_block_in_l0 radix node load must fall back to Ok(None)
    // rather than bubbling up as Err(CowError::Io(EMFILE)) -> guest IOERR.
    let fresh_arena = Cow3Arena::open(&arena_dir, &base_path, Some(&cfg), true, None).unwrap();
    let mut fresh_disk = Cow3Disk::from_arena(fresh_arena, None, true).unwrap();
    fresh_disk.arena_mut().clear_radix_cache();
    fresh_disk
        .arena_mut()
        .fail_next_open_ro_with_emfile_after(Some(0));
    let fallback = fresh_disk
        .plan_direct_read(0, 3 * 4096)
        .expect("EMFILE during radix load in plan_direct_read must fall back cleanly to Ok(None)");
    assert!(
        fallback.is_none(),
        "EMFILE during radix metadata open must return Ok(None) for locked fallback"
    );

    // Locked fallback read succeeds bit-exact after the transient EMFILE clears.
    let mut buf = vec![0u8; 3 * 4096];
    fresh_disk.read_at(0, &mut buf).unwrap();
    assert!(buf[..4096].iter().all(|&b| b == 0xA1));
    assert!(buf[4096..8192].iter().all(|&b| b == 0xB2));
    assert!(buf[8192..].iter().all(|&b| b == 0xA3));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_ram_pool_stays_within_budget_exact_lru_rollback_and_full_segment_resync() {
    let dir = unique_tmp_dir("pool-lru-fullseg");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let _base = write_pattern_base(&base_path, 2 * 1024 * 1024);

    // 1. RAM pool cap respects remaining budget (live + pooled <= ram_budget) and preserves
    //    exact interleaved LRU order when a spill open fails during eviction with skip_range.
    let mut cfg = Cow3Config::layout_4k();
    cfg.ram_budget = 64 * 1024; // 16 blocks max
    cfg.sync_on_commit = false;
    {
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg.clone(), None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

        for blk in 0u64..16 {
            disk.write_at(blk * 4096, &[blk as u8; 4096]).unwrap();
        }
        assert_eq!(disk.ram_used_bytes_for_test(), 64 * 1024);
        assert_eq!(disk.free_ram_blocks_len_for_test(), 0);
        let lru_before = disk.lru_live_block_order_for_test();
        assert_eq!(lru_before, (0u64..16).collect::<Vec<_>>());

        // Populate 16 dirty blocks with an interleaved order where blocks 4 and 5 are NOT dirty:
        // LRU = [0, 2, 1, 3, 6, 7, ..., 17].
        // Writing contiguous [2, 3, 4, 5] requires net_add = 2 blocks (batch_cap = 2) with
        // skip_range = (2, 5), so eviction pops 0 (victim), 2 (deferred), 1 (victim).
        // Rollback MUST restore exact interleaved order [0, 2, 1, 3, ...] (not [2, 0, 1, 3, ...]).
        disk.commit_snapshot().unwrap();
        assert!(
            disk.ram_used_bytes_for_test()
                + (disk.free_ram_blocks_len_for_test() as u64) * 4096
                <= 64 * 1024,
            "live + pooled RAM blocks must never exceed ram_budget"
        );
        let interleaved: Vec<u64> = vec![0, 2, 1, 3, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
        for &blk in &interleaved {
            disk.write_at(blk * 4096, &[blk as u8; 4096]).unwrap();
        }
        assert_eq!(disk.lru_live_block_order_for_test(), interleaved);
        assert!(
            disk.ram_used_bytes_for_test()
                + (disk.free_ram_blocks_len_for_test() as u64) * 4096
                <= 64 * 1024
        );

        disk.set_fail_spill_open_for_test(true);
        let err = disk.write_at(2 * 4096, &[0x99u8; 4 * 4096]);
        assert!(err.is_err());
        assert_eq!(
            disk.lru_live_block_order_for_test(),
            interleaved,
            "eviction rollback must preserve exact interleaved LRU order"
        );
        disk.set_fail_spill_open_for_test(false);
        disk.set_auto_commit_on_flush(false);
    }

    // 2. Exactly full unsynced Standard active segment (active_tail == segment_max_bytes)
    //    must still be reopened dirty so sync_durable() flushes it cleanly.
    let full_dir = dir.join("full-seg-arena");
    let mut full_cfg = Cow3Config::layout_4k();
    full_cfg.segment_max_bytes = 1024 * 1024; // 1 MiB exact (4 KiB hdr + 255 * 4 KiB pages)
    full_cfg.sync_on_commit = false;
    {
        let arena = Cow3Arena::create(&full_dir, &base_path, full_cfg, None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
        // Fill segment 1 until active_tail reaches exact 1 MiB (or fill in small commits so we
        // can stop cleanly when active_tail == segment_max_bytes).
        // Each 4 KiB layout commit writes data pages + L1 (1) + Leaf (1) = N + 2 pages.
        // 255 payload pages = 253 data blocks + 1 leaf + 1 L1 = exact 255 pages -> 1,048,576 B!
        let payload = vec![0x5Cu8; 253 * 4096];
        disk.write_at(0, &payload).unwrap();
        disk.commit_snapshot().unwrap();
        assert_eq!(
            std::fs::metadata(
                full_dir
                    .join(crate::cow3::disk::SEGS_DIR_NAME)
                    .join("seg-00000001.kc3")
            )
            .unwrap()
            .len(),
            1024 * 1024,
            "seg-00000001.kc3 must be exactly full (segment_max_bytes)"
        );
    }
    let reopened = Cow3Arena::open(&full_dir, &base_path, None, false, None).unwrap();
    assert!(
        reopened.is_active_segment_dirty_for_test(),
        "reopened exactly-full Standard active segment must start dirty for sync_durable()"
    );
    reopened.sync_durable().unwrap();
    assert!(!reopened.is_active_segment_dirty_for_test());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_ro_open_does_not_seed_incremental_baseline_before_locked_rw_commit() {
    use std::os::unix::fs::MetadataExt;

    let dir = unique_tmp_dir("ro-no-incremental-seed");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = true;
    let snap1 = {
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
        disk.write_at(0, &[0x11u8; 4096]).unwrap();
        disk.commit_snapshot().unwrap()
    };
    let man_path = arena_dir.join(MANIFEST_FILE_NAME);
    let len_after_snap1 = std::fs::metadata(&man_path).unwrap().len();

    // Commit snap 2A (0x22) on the manifest inode.
    let snap2a = {
        let arena = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, Some(snap1), false).unwrap();
        disk.write_at(4096, &[0x22u8; 4096]).unwrap();
        disk.commit_snapshot().unwrap()
    };
    let meta_2a = std::fs::metadata(&man_path).unwrap();

    // Open a lock-free RO shared disk: its manifest file_id MUST remain unpinned (`None`)
    // until a flock-verified RW session completes.
    let mut shared = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        snap1,
        None,
        false,
        false,
        None,
        dir.join("spill"),
        Some(dir.join("cow3.tip")),
    )
    .unwrap();
    assert!(
        !shared.arena().manifest_file_id_is_pinned_for_test(),
        "lock-free RO open must not seed a pinned incremental file_id"
    );

    // Simulate a rolled-back + same-size-replaced manifest prefix on the EXACT SAME inode:
    // truncate manifest.log in-place back to snap1 and commit a different snap 2B (0x33)
    // with identical file length and identical (dev, ino).
    {
        let mf = std::fs::OpenOptions::new()
            .write(true)
            .open(&man_path)
            .unwrap();
        mf.set_len(len_after_snap1).unwrap();
        mf.sync_all().unwrap();
    }
    let snap2b = {
        let arena = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, Some(snap1), false).unwrap();
        disk.write_at(4096, &[0x33u8; 4096]).unwrap();
        disk.commit_snapshot().unwrap()
    };
    assert_eq!(snap2b, snap2a);
    let meta_2b = std::fs::metadata(&man_path).unwrap();
    assert_eq!(meta_2b.dev(), meta_2a.dev());
    assert_eq!(meta_2b.ino(), meta_2a.ino());
    assert_eq!(meta_2b.len(), meta_2a.len());

    // First locked RW commit from `shared`: MUST replay from disk rather than trusting its
    // unverified RO baseline (so snap2b's 0x33 state is preserved, and write counters roll up).
    shared.arena().reset_io_counters();
    shared.write_at(8192, &[0x44u8; 4096]).unwrap();
    let snap3 = shared.commit_snapshot().unwrap();
    assert!(
        shared.arena().manifest_file_id_is_pinned_for_test(),
        "locked RW commit must promote and pin the flock-verified file_id"
    );
    assert!(
        shared.arena().phys_bytes_written() > 0,
        "shared writer commit must roll rw_segments write counters back into arena"
    );

    // Subsequent verified RW commit reuses the pinned incremental path cleanly.
    shared.write_at(12288, &[0x55u8; 4096]).unwrap();
    let snap4 = shared.commit_snapshot().unwrap();
    shared.set_auto_commit_on_flush(false);
    drop(shared);

    // Fresh reopen verifies snap2b (0x33, NOT stale 0x22), snap3, and snap4 are intact.
    let mut verify = Cow3Arena::open(&arena_dir, &base_path, None, true, None).unwrap();
    let mut buf = [0u8; 4096];
    verify.read_snapshot_range(snap2b, 4096, &mut buf).unwrap();
    assert!(
        buf.iter().all(|&b| b == 0x33),
        "first locked RW commit must replay disk rather than overwriting with stale RO state"
    );
    verify.read_snapshot_range(snap3, 8192, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x44));
    verify.read_snapshot_range(snap4, 12288, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0x55));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_sub_4k_never_preallocated_manifest_fails_closed_on_damaged_crc_and_zero_tail() {
    let dir = unique_tmp_dir("sub4k-manifest-fail-closed");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = true;
    {
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg.clone(), None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
        disk.write_at(0, &[0x11u8; 4096]).unwrap();
        disk.commit_snapshot().unwrap();
        disk.write_at(4096, &[0x22u8; 4096]).unwrap();
        disk.commit_snapshot().unwrap();
    }

    let man_path = arena_dir.join(MANIFEST_FILE_NAME);
    let clean_small = std::fs::read(&man_path).unwrap();
    assert!(
        clean_small.len() < 4096,
        "test requires a < 4 KiB never-preallocated manifest (got {} B)",
        clean_small.len()
    );

    // Case A: Damaged CRC record followed by a zeroed 4 KiB sector in a < 4 KiB manifest
    // MUST fail closed (never silently truncated as prealloc zero padding).
    let mut bad_crc_zero_tail = clean_small.clone();
    bad_crc_zero_tail.extend_from_slice(&crate::cow3::format::MAN_MAGIC.to_le_bytes());
    bad_crc_zero_tail.extend_from_slice(&64u32.to_le_bytes());
    bad_crc_zero_tail.push(5); // REC_CREATE_SNAP_V2
    bad_crc_zero_tail.extend_from_slice(&[0u8; 3]);
    bad_crc_zero_tail.extend_from_slice(&[0x5Au8; 52]); // damaged CRC
    bad_crc_zero_tail.extend_from_slice(&[0u8; 4096]);
    std::fs::write(&man_path, &bad_crc_zero_tail).unwrap();
    assert!(
        Cow3Arena::open(&arena_dir, &base_path, None, true, None).is_err(),
        "< 4 KiB manifest with damaged CRC + zeroed tail must fail closed (RO)"
    );
    assert!(
        Cow3Arena::open(&arena_dir, &base_path, None, false, None).is_err(),
        "< 4 KiB manifest with damaged CRC + zeroed tail must fail closed (RW)"
    );

    // Case B: Non-zero reserved bytes followed by a zeroed 4 KiB sector in a < 4 KiB manifest
    // MUST fail closed.
    let mut bad_rsv_zero_tail = clean_small.clone();
    bad_rsv_zero_tail.extend_from_slice(&crate::cow3::format::MAN_MAGIC.to_le_bytes());
    bad_rsv_zero_tail.extend_from_slice(&64u32.to_le_bytes());
    bad_rsv_zero_tail.push(5);
    bad_rsv_zero_tail.extend_from_slice(&[0xFF, 0x00, 0x00]); // non-zero reserved
    bad_rsv_zero_tail.extend_from_slice(&[0x33u8; 52]);
    bad_rsv_zero_tail.extend_from_slice(&[0u8; 4096]);
    std::fs::write(&man_path, &bad_rsv_zero_tail).unwrap();
    assert!(
        Cow3Arena::open(&arena_dir, &base_path, None, true, None).is_err(),
        "< 4 KiB manifest with bad reserved bytes + zeroed tail must fail closed"
    );

    // Case C: 4-byte MAN_MAGIC with rec_len == 0 followed by a zeroed 4 KiB sector in a
    // < 4 KiB manifest MUST fail closed.
    let mut bad_len_zero_tail = clean_small.clone();
    bad_len_zero_tail.extend_from_slice(&crate::cow3::format::MAN_MAGIC.to_le_bytes());
    bad_len_zero_tail.extend_from_slice(&[0u8; 4096]);
    std::fs::write(&man_path, &bad_len_zero_tail).unwrap();
    assert!(
        Cow3Arena::open(&arena_dir, &base_path, None, true, None).is_err(),
        "< 4 KiB manifest with rec_len==0 + zeroed tail must fail closed"
    );

    // Case D: Even on a >= 4 KiB manifest, trailing zeros extending PAST the writer's
    // 256 KiB chunk boundary (`abs_rec_end.next_multiple_of(256 KiB)`) MUST fail closed.
    std::fs::write(&man_path, &clean_small).unwrap();
    {
        let arena = Cow3Arena::open(&arena_dir, &base_path, None, false, None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
        for round in 3u8..=45 {
            disk.write_at(((round as u64) % 8) * 4096, &[round; 4096])
                .unwrap();
            disk.commit_snapshot().unwrap();
        }
    }
    let clean_big = std::fs::read(&man_path).unwrap();
    assert!(clean_big.len() >= 4096);
    let mut past_chunk = clean_big.clone();
    past_chunk.extend_from_slice(&crate::cow3::format::MAN_MAGIC.to_le_bytes());
    past_chunk.extend_from_slice(&64u32.to_le_bytes());
    past_chunk.push(5);
    past_chunk.extend_from_slice(&[0u8; 3]);
    past_chunk.extend_from_slice(&[0x5Au8; 52]); // damaged CRC
    // Pad strictly past next 256 KiB chunk boundary (e.g. +260 KiB zeros > 256 KiB chunk).
    let abs_rec_end = past_chunk.len();
    let overshoot = abs_rec_end.next_multiple_of(256 * 1024) - abs_rec_end + 4096;
    past_chunk.extend_from_slice(&vec![0u8; overshoot]);
    std::fs::write(&man_path, &past_chunk).unwrap();
    assert!(
        Cow3Arena::open(&arena_dir, &base_path, None, true, None).is_err(),
        "zero padding crossing past 256 KiB prealloc boundary must fail closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_shared_flush_coalesces_manifest_retire_sync_and_unlocks_arena_during_tip_publish() {
    use std::os::unix::io::AsRawFd;
    let dir = unique_tmp_dir("shared-flush-batched-retire");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let tip_path = dir.join("cow3.tip");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = true;
    drop(Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap());

    {
        let mut disk = Cow3Disk::open_shared_arena(
            &arena_dir,
            &base_path,
            0,
            None,
            false,
            false,
            None,
            dir.clone(),
            Some(tip_path.clone()),
        )
        .unwrap();
        disk.arena().reset_io_counters();

        // 8 consecutive dirty flushes in shared tip-file mode must execute at most 1 manifest
        // sync per flush (coalescing prior superseded tip deletions into the next commit's
        // CreateSnap+DeleteSnap batch instead of running a separate DeleteSnap manifest sync).
        for round in 1u8..=8 {
            disk.write_at(0, &[round; 4096]).unwrap();
            disk.flush(true).unwrap();
        }
        assert_eq!(
            disk.arena().manifest_sync_count(),
            8,
            "expected exactly 1 manifest sync per shared dirty flush (got {})",
            disk.arena().manifest_sync_count()
        );

        // Prepare flush 9 and verify that before tip publish completes:
        // (1) disk reads still observe exact written data (dirty overlay intact),
        // (2) arena header flock is NOT held (a second shared writer can commit concurrently).
        disk.write_at(4096, &[0x99u8; 4096]).unwrap();
        let prep = disk
            .prepare_shared_flush(true)
            .unwrap()
            .expect("shared tip flush must return PreparedSharedFlushTip");
        let mut read_buf = [0u8; 4096];
        disk.read_at(4096, &mut read_buf).unwrap();
        assert!(read_buf.iter().all(|&b| b == 0x99));

        // Non-blocking flock on header.kc3 must succeed immediately during unlocked tip publish.
        let hdr = File::open(arena_dir.join(HEADER_FILE_NAME)).unwrap();
        let rc = unsafe { libc::flock(hdr.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(
            rc, 0,
            "arena header flock must be released before cow3.tip fsync/rename"
        );
        drop(hdr);

        let pub_res = Cow3Disk::publish_shared_flush_tip(&prep);
        assert!(pub_res.is_ok());
        disk.finish_shared_flush(prep, pub_res).unwrap();
    }

    // Drop must drain the final deferred superseded tip so only the latest tip remains live.
    let tip_id: u64 = std::fs::read_to_string(&tip_path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut reopened = Cow3Arena::open(&arena_dir, &base_path, None, true, None).unwrap();
    assert_eq!(reopened.snapshot_count(), 1);
    assert!(reopened.snapshot_record(tip_id).is_some());
    let mut verify = [0u8; 4096];
    reopened.read_snapshot_range(tip_id, 0, &mut verify).unwrap();
    assert!(verify.iter().all(|&b| b == 8));
    reopened
        .read_snapshot_range(tip_id, 4096, &mut verify)
        .unwrap();
    assert!(verify.iter().all(|&b| b == 0x99));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_exclusive_flush_retires_previous_tip_in_single_manifest_sync() {
    let dir = unique_tmp_dir("exclusive-flush-single-sync");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let _base = write_pattern_base(&base_path, 256 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = true;
    let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
    let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();
    disk.arena().reset_io_counters();

    for round in 1u8..=6 {
        disk.write_at(0, &[round; 4096]).unwrap();
        disk.flush(true).unwrap();
        assert!(disk.arena().snapshot_count() <= 1);
    }
    assert_eq!(
        disk.arena().manifest_sync_count(),
        6,
        "exclusive dirty flush must batch CreateSnap+DeleteSnap into 1 manifest sync"
    );
    drop(disk);

    let mut reopened = Cow3Arena::open(&arena_dir, &base_path, None, true, None).unwrap();
    assert_eq!(reopened.snapshot_count(), 1);
    let latest = reopened.latest_snap_id();
    let mut verify = [0u8; 4096];
    reopened
        .read_snapshot_range(latest, 0, &mut verify)
        .unwrap();
    assert!(verify.iter().all(|&b| b == 6));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow3_delete_snapshot_rejects_post_rename_sync_pending_tip() {
    let dir = unique_tmp_dir("reject-post-rename-delete");
    let base_path = dir.join("base.img");
    let arena_dir = dir.join("arena");
    let tip_path = dir.join("cow3.tip");
    let spill_dir = dir.join("spill");
    std::fs::create_dir_all(&spill_dir).unwrap();
    let _base = write_pattern_base(&base_path, 128 * 1024);

    let mut cfg = Cow3Config::layout_4k();
    cfg.sync_on_commit = true;
    drop(Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap());

    let mut disk = Cow3Disk::open_shared_arena(
        &arena_dir,
        &base_path,
        0,
        None,
        false,
        false,
        None,
        spill_dir,
        Some(tip_path.clone()),
    )
    .unwrap();
    disk.write_at(0, &[0x77u8; 4096]).unwrap();
    let prep = disk.prepare_shared_flush(true).unwrap().unwrap();
    let committed_id = prep.committed_id;
    // Publish tip via rename, then simulate a PostRenameSync parent-dir fsync failure.
    Cow3Disk::publish_shared_flush_tip(&prep).unwrap();
    assert!(disk
        .finish_shared_flush(
            prep,
            Err(super::TipWriteError::PostRenameSync(
                "simulated EIO".to_string()
            )),
        )
        .is_err());

    // committed_id is now live on disk in cow3.tip and tracked in pending_retire_tips;
    // delete_snapshot MUST reject deleting it.
    let err = disk
        .delete_snapshot(committed_id)
        .expect_err("must reject deleting PostRenameSync live tip snapshot");
    assert!(err.contains("published tip snapshot"), "unexpected: {err}");

    // Follow-up successful flush moves committed_id into deferred_retire_tips. If a direct
    // delete_snapshot(committed_id) fails (e.g. arena header locked or invalid state),
    // deferred_retire_tips MUST retain committed_id until deletion actually succeeds.
    disk.write_at(4096, &[0x88u8; 4096]).unwrap();
    let prep2 = disk.prepare_shared_flush(true).unwrap().unwrap();
    Cow3Disk::publish_shared_flush_tip(&prep2).unwrap();
    disk.finish_shared_flush(prep2, Ok(())).unwrap();
    assert!(disk.has_deferred_retire_tips());
    // Deleting a non-existent ID fails without disturbing deferred_retire_tips.
    assert!(disk.delete_snapshot(999_999).is_err());
    assert!(disk.has_deferred_retire_tips());
    // Temporarily move manifest.log aside so deleting committed_id fails deterministically
    // regardless of host UID (including root with CAP_DAC_OVERRIDE), and verify
    // deferred_retire_tips stays intact until deletion actually succeeds.
    let manifest_path = arena_dir.join("manifest.log");
    let manifest_backup = arena_dir.join("manifest.log.tmp_missing");
    std::fs::rename(&manifest_path, &manifest_backup).unwrap();
    let del_res = disk.delete_snapshot(committed_id);
    std::fs::rename(&manifest_backup, &manifest_path).unwrap();
    assert!(
        del_res.is_err(),
        "deleting snapshot while manifest.log is missing must fail"
    );
    assert!(
        disk.has_deferred_retire_tips(),
        "failed delete_snapshot must not strip snap_id from deferred_retire_tips"
    );
    disk.delete_snapshot(committed_id)
        .expect("restored manifest.log must allow deleting deferred tip snapshot");
    assert!(
        !disk.has_deferred_retire_tips(),
        "successful delete_snapshot must clear snap_id from deferred_retire_tips"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
