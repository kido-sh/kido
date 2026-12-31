use super::*;
#[cfg(target_os = "macos")]
use super::dirty::{query_page_states, PageState};
use super::snapshot::bitmap_set;

use std::fs::File;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use crate::snapshot::HotPageExtent;

#[test]
fn bounds_and_overflow_rejected() {
    let page = host_page_size();
    let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; page]);
    assert!(mem.validate_range(RAM_BASE, page).is_ok());
    assert!(mem.validate_range(RAM_BASE - 1, 1).is_err());
    assert!(mem.validate_range(RAM_BASE + page as u64, 1).is_err());
    assert!(mem.validate_range(RAM_BASE + page as u64 - 96, 100).is_err());
    assert!(mem.validate_range(u64::MAX, 16).is_err());
    assert!(GuestMemory::allocate(RAM_BASE + 1, page).is_err());
    assert!(RAM_BASE + ARM64_40B_MAX_RAM as u64 <= crate::boot::PCIE_ECAM_HIGH_BASE);
}

#[test]
fn page_size_alignment_math_for_4k_16k_and_64k_hosts() {
    for page in [4096usize, 16384, 65536] {
        let p64 = page as u64;
        assert!(validate_ram_region(RAM_BASE, page, page).is_ok());
        assert!(validate_ram_region(RAM_BASE + p64, page * 2, page).is_ok());
        assert_eq!(
            validate_ram_region(RAM_BASE + (p64 / 2), page, page),
            Err(MemError::Misaligned {
                gpa: RAM_BASE + (p64 / 2),
                align: page,
            })
        );
        assert_eq!(
            validate_ram_region(RAM_BASE, page / 2, page),
            Err(MemError::OutOfBounds {
                gpa: RAM_BASE,
                len: page / 2,
            })
        );
        assert!(validate_ram_region(RAM_BASE, 0, page).is_err());
        assert!(validate_ram_region(u64::MAX - p64 + 1, page * 2, page).is_err());
    }

    // 4 KiB-only alignment must be rejected on 16 KiB and 64 KiB hosts.
    assert_eq!(
        validate_ram_region(RAM_BASE + 4096, 16384, 16384),
        Err(MemError::Misaligned {
            gpa: RAM_BASE + 4096,
            align: 16384,
        })
    );
    assert!(validate_ram_region(RAM_BASE, 4096, 16384).is_err());
    assert_eq!(
        validate_ram_region(RAM_BASE + 16384, 65536, 65536),
        Err(MemError::Misaligned {
            gpa: RAM_BASE + 16384,
            align: 65536,
        })
    );
    assert!(validate_ram_region(RAM_BASE, 16384, 65536).is_err());

    // Host runtime page size itself must be a valid power of two >= 4 KiB.
    let cur = host_page_size();
    assert!(cur >= MIN_HOST_PAGE_SIZE && cur.is_power_of_two());
}

#[test]
fn alignment_and_rw_roundtrip() {
    let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 4096]);
    assert!(mem.load_u16_le(RAM_BASE + 1, Ordering::Acquire).is_err());
    assert!(mem.load_u32_le(RAM_BASE + 2, Ordering::Acquire).is_err());
    assert!(mem.load_u64_le(RAM_BASE + 4, Ordering::Acquire).is_err());

    mem.store_u16_le(RAM_BASE + 8, 0x1234, Ordering::Release)
        .unwrap();
    assert_eq!(
        mem.load_u16_le(RAM_BASE + 8, Ordering::Acquire).unwrap(),
        0x1234
    );

    mem.store_u32_le(RAM_BASE + 16, 0xdead_beef, Ordering::Release)
        .unwrap();
    assert_eq!(
        mem.load_u32_le(RAM_BASE + 16, Ordering::Acquire).unwrap(),
        0xdead_beef
    );

    let payload: Vec<u8> = (0u8..37).collect();
    mem.write_slice(RAM_BASE + 3, &payload).unwrap();
    let mut out = vec![0u8; 37];
    mem.read_slice(RAM_BASE + 3, &mut out).unwrap();
    assert_eq!(out, payload);
    mem.zero_range(RAM_BASE + 3, 37).unwrap();
    mem.read_slice(RAM_BASE + 3, &mut out).unwrap();
    assert!(out.iter().all(|&b| b == 0));
}

#[test]
fn reserved_va_hole_map_private_fixed_isolates_forks_and_hot_extents_roundtrip() {
    use std::os::unix::io::AsRawFd;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let ram_path = std::env::temp_dir().join(format!(
        "kido-mem-reserved-{}-{nanos}.bin",
        std::process::id()
    ));

    let src = GuestMemory::allocate_with_options(
        RAM_BASE,
        512 * 1024,
        MemoryMappingOptions::cold_boot(IsolationProfile::Strict),
    )
    .unwrap();
    src.write_slice(RAM_BASE + 0x1000, b"PAGE_ONE_DATA").unwrap();
    src.write_slice(RAM_BASE + 0x4000, b"PAGE_FOUR_DATA").unwrap();
    let hot = src.collect_hot_extents(16 * 1024 * 1024, 4096);
    assert!(!hot.is_empty(), "expected non-empty hot extents");
    src.save_sparse(&ram_path).unwrap();

    let file_a = File::open(&ram_path).unwrap();
    let file_b = File::open(&ram_path).unwrap();
    let hole_a = ReservedMemory::reserve(RAM_BASE, 1024 * 1024).unwrap();
    assert_eq!(hole_a.len(), 1024 * 1024);
    let hole_b = ReservedMemory::reserve(RAM_BASE, 1024 * 1024).unwrap();

    let opts_std = MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard);
    assert!(!opts_std.hugepages);
    let opts_strict = MemoryMappingOptions::fork_restore(true, IsolationProfile::Strict);
    assert!(opts_strict.hugepages);

    let fork_a = hole_a
        .map_private_fixed(file_a.as_raw_fd(), 512 * 1024, opts_std)
        .unwrap();
    let fork_b = hole_b
        .map_private_fixed(file_b.as_raw_fd(), 512 * 1024, opts_strict)
        .unwrap();

    fork_a.prefetch_hot_extents(&hot);

    let mut buf = [0u8; 13];
    fork_a.read_slice(RAM_BASE + 0x1000, &mut buf).unwrap();
    assert_eq!(&buf, b"PAGE_ONE_DATA");
    fork_a.write_slice(RAM_BASE + 0x1000, b"FORK_A_MUTATE").unwrap();

    // Sibling fork B and on-disk ram.bin must never observe fork A's writes.
    fork_b.read_slice(RAM_BASE + 0x1000, &mut buf).unwrap();
    assert_eq!(&buf, b"PAGE_ONE_DATA");

    let disk_bytes = std::fs::read(&ram_path).unwrap();
    assert_eq!(&disk_bytes[0x1000..0x100d], b"PAGE_ONE_DATA");

    // Oversized RAM request exceeding reserved hole must fail cleanly.
    let small_hole = ReservedMemory::reserve(RAM_BASE, 256 * 1024).unwrap();
    assert!(small_hole
        .map_private_fixed(file_b.as_raw_fd(), 512 * 1024, opts_std)
        .is_err());

    let _ = std::fs::remove_file(&ram_path);
}

#[test]
fn guest_memory_with_hole_splits_regions_and_rejects_hole_access() {
    let mem = GuestMemory::allocate(0, 256 * 1024)
        .unwrap()
        .with_hole(128 * 1024, 64 * 1024);
    assert_eq!(
        mem.regions(),
        vec![(0, 0, 128 * 1024), (192 * 1024, 128 * 1024, 128 * 1024)]
    );
    assert_eq!(mem.end(), 320 * 1024);
    assert_eq!(mem.file_offset_to_gpa(0), Some(0));
    assert_eq!(mem.file_offset_to_gpa(128 * 1024), Some(192 * 1024));

    mem.write_slice(0x1000, b"LOW!").unwrap();
    mem.write_slice(192 * 1024 + 0x1000, b"HIGH").unwrap();
    let mut out = [0u8; 4];
    mem.read_slice(0x1000, &mut out).unwrap();
    assert_eq!(&out, b"LOW!");
    mem.read_slice(192 * 1024 + 0x1000, &mut out).unwrap();
    assert_eq!(&out, b"HIGH");

    // Access inside or straddling the hole must fail cleanly.
    assert!(mem.read_slice(128 * 1024, &mut out).is_err());
    assert!(mem.read_slice(128 * 1024 - 2, &mut out).is_err());
    assert!(mem.read_slice(192 * 1024 - 2, &mut out).is_err());
}

#[test]
fn strict_map_private_and_reserved_fixed_use_anonymous_ram_and_preserve_hole() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let page = host_page_size();
    let ram_len = page * 32;
    let hole_start = (page * 16) as u64;
    let hole_size = (page * 8) as u64;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let ram_path = std::env::temp_dir().join(format!(
        "kido-mem-strict-{}-{nanos}.bin",
        std::process::id()
    ));

    let src = GuestMemory::allocate_with_options(
        0,
        ram_len,
        MemoryMappingOptions::cold_boot(IsolationProfile::Strict),
    )
    .unwrap()
    .with_hole(hole_start, hole_size);
    src.write_slice(page as u64, b"STRICT_LOW_PAGE").unwrap();
    src.write_slice(hole_start + hole_size + (page as u64) * 2, b"STRICT_HIGH_PG")
        .unwrap();
    src.save_sparse(&ram_path).unwrap();

    let f_direct = File::open(&ram_path).unwrap();
    let f_fixed = File::open(&ram_path).unwrap();
    let f_std = File::open(&ram_path).unwrap();

    let direct_strict = GuestMemory::map_private_opened_file(
        0,
        &f_direct,
        ram_len,
        MemoryMappingOptions::fork_restore(true, IsolationProfile::Strict),
    )
    .unwrap()
    .with_hole(hole_start, hole_size);

    let hole = ReservedMemory::reserve(0, ram_len * 2).unwrap();
    let fixed_strict = hole
        .map_private_fixed(
            f_fixed.as_raw_fd(),
            ram_len,
            MemoryMappingOptions::fork_restore(true, IsolationProfile::Strict),
        )
        .unwrap()
        .with_hole(hole_start, hole_size);

    let std_mem = GuestMemory::map_private_opened_file(
        0,
        &f_std,
        ram_len,
        MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard),
    )
    .unwrap()
    .with_hole(hole_start, hole_size);

    assert!(direct_strict.is_strict());
    assert!(direct_strict.backing_file_id().is_none());
    assert!(fixed_strict.is_strict());
    assert!(fixed_strict.backing_file_id().is_none());
    assert!(!std_mem.is_strict());
    assert!(std_mem.backing_file_id().is_some());

    // Bit-for-bit identical across low and high RAM around the MMIO hole.
    for mem in [&direct_strict, &fixed_strict] {
        let mut low = [0u8; 15];
        let mut high = [0u8; 14];
        mem.read_slice(page as u64, &mut low).unwrap();
        mem.read_slice(hole_start + hole_size + (page as u64) * 2, &mut high)
            .unwrap();
        assert_eq!(&low, b"STRICT_LOW_PAGE");
        assert_eq!(&high, b"STRICT_HIGH_PG");
        let mut zero_chk = [0xffu8; 16];
        mem.read_slice((page * 5) as u64, &mut zero_chk).unwrap();
        assert!(zero_chk.iter().all(|&b| b == 0));
        assert!(mem.read_slice(hole_start, &mut low).is_err());
    }

    // Empirical kernel-level proof that strict mappings have zero file backing.
    #[cfg(target_os = "linux")]
    {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        for mem in [&direct_strict, &fixed_strict] {
            let target_addr = mem.host_ptr() as usize;
            let mut found = false;
            let mut header = String::new();
            let mut vm_flags = String::new();
            for line in smaps.lines() {
                if let Some((range, _rest)) = line.split_once(' ') {
                    if let Some((s, e)) = range.split_once('-') {
                        if let (Ok(sa), Ok(ea)) =
                            (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16))
                        {
                            if found {
                                break;
                            }
                            if target_addr >= sa && target_addr < ea {
                                found = true;
                                header = line.to_string();
                            }
                            continue;
                        }
                    }
                }
                if found && line.starts_with("VmFlags:") {
                    vm_flags = line.to_string();
                }
            }
            assert!(found, "failed to locate strict GuestMemory VMA in /proc/self/smaps");
            assert!(
                !header.contains("kido-mem-strict-"),
                "strict VMA must be anonymous, not file-backed: {header}"
            );
            let flags: Vec<&str> = vm_flags.split_whitespace().collect();
            assert!(
                !flags.contains(&"mg"),
                "strict VMA must not enable KSM (mg): {vm_flags}"
            );
            assert!(
                !flags.contains(&"hg"),
                "strict VMA must not enable THP (hg): {vm_flags}"
            );
            if Path::new("/sys/kernel/mm/transparent_hugepage/enabled").exists() {
                assert!(
                    flags.contains(&"nh"),
                    "strict VMA must force MADV_NOHUGEPAGE (nh) when kernel supports THP: {vm_flags}"
                );
            }
            assert!(
                flags.contains(&"dd"),
                "strict VMA must set MADV_DONTDUMP (dd): {vm_flags}"
            );
            assert!(
                flags.contains(&"wf"),
                "strict VMA must set MADV_WIPEONFORK (wf): {vm_flags}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    {
        // Touch page 1 in std_mem read-only so it faults in as an external file page.
        let mut tmp = [0u8; 4];
        std_mem.read_slice(page as u64, &mut tmp).unwrap();
        let std_states = query_page_states(std_mem.host_ptr(), 32, page).unwrap();
        assert_eq!(
            std_states[1],
            PageState::CleanExternal,
            "standard mode read-only page should stay clean external"
        );
        for mem in [&direct_strict, &fixed_strict] {
            let st = query_page_states(mem.host_ptr(), 32, page).unwrap();
            assert_eq!(
                st[1],
                PageState::PrivateOrDirty,
                "strict mode loaded page must be private anonymous, not external"
            );
            assert_eq!(
                st[18],
                PageState::PrivateOrDirty,
                "strict mode high RAM page must be private anonymous"
            );
            assert_eq!(
                st[10],
                PageState::Untouched,
                "strict mode sparse hole must stay untouched (0 RSS)"
            );
        }
    }

    // Verify mutations never leak across strict forks.
    direct_strict
        .write_slice(page as u64, b"MUTATED_STRICT1")
        .unwrap();
    let mut check = [0u8; 15];
    fixed_strict.read_slice(page as u64, &mut check).unwrap();
    assert_eq!(&check, b"STRICT_LOW_PAGE");

    let _ = std::fs::remove_file(&ram_path);
}

#[test]
fn incremental_ram_snapshot_10_deep_chain_and_punch_hole_and_fallback() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let page = host_page_size();
    let num_pages = 48usize;
    let ram_len = page * num_pages;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "kido-mem-chain-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // Seed generation 0 with 16 non-zero pages (pages 0..16).
    let s0_path = dir.join("s0.bin");
    let base_mem = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
    for p in 0..16usize {
        let tag = format!("GEN0_PAGE_{p:02}");
        base_mem
            .write_slice(RAM_BASE + (p * page) as u64, tag.as_bytes())
            .unwrap();
    }
    let s0_nz = base_mem.save_sparse(&s0_path).unwrap();
    assert_eq!(s0_nz, 16);
    let mut expected_images: Vec<(PathBuf, Vec<u8>)> =
        vec![(s0_path.clone(), std::fs::read(&s0_path).unwrap())];

    // Build a 10-deep nested chain: each step maps parent MAP_PRIVATE, mutates 2 pages,
    // zeroes 1 previously non-zero page (testing hole punch), and saves incrementally.
    let mut prev_path = s0_path.clone();
    let mut saw_reflink = false;
    for gen in 1..=10usize {
        let parent_file = File::open(&prev_path).unwrap();
        let parent_id = file_identity_of_file(&parent_file).unwrap();
        let mem = GuestMemory::map_private_opened_file(
            RAM_BASE,
            &parent_file,
            ram_len,
            MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard),
        )
        .unwrap();
        drop(parent_file);

        // Dirty one existing page (page 2) and one previously sparse page (16 + gen).
        let p_mod = 2usize;
        let p_new = 16 + gen;
        let p_zero = 4 + gen; // previously non-zero in gen 0 (4..15)
        let tag_mod = format!("GEN{gen:02}_MOD_PAGE2");
        let tag_new = format!("GEN{gen:02}_NEW_PAGE{p_new:02}");
        mem.write_slice(RAM_BASE + (p_mod * page) as u64, tag_mod.as_bytes())
            .unwrap();
        mem.write_slice(RAM_BASE + (p_new * page) as u64, tag_new.as_bytes())
            .unwrap();
        mem.zero_range(RAM_BASE + (p_zero * page) as u64, page)
            .unwrap();

        let mut expected = vec![0u8; ram_len];
        mem.read_slice(RAM_BASE, &mut expected).unwrap();

        let dst_path = dir.join(format!("s{gen}.bin"));
        let stats = mem
            .save_snapshot_ram_stats(&dst_path, Some((&prev_path, Some(parent_id))))
            .unwrap();
        if stats.used_reflink {
            saw_reflink = true;
            assert_eq!(
                stats.pages_written, 2,
                "gen {gen}: expected exactly 2 dirty pages written"
            );
            assert_eq!(
                stats.pages_punched, 1,
                "gen {gen}: expected exactly 1 zeroed page punched"
            );
        }
        let actual = std::fs::read(&dst_path).unwrap();
        assert_eq!(
            actual, expected,
            "gen {gen}: incremental RAM snapshot must be bit-for-bit identical"
        );
        expected_images.push((dst_path.clone(), expected));
        prev_path = dst_path;
    }

    // Verify ALL 11 generations (s0..s10) remain completely immutable and byte-exact.
    for (idx, (path, want)) in expected_images.iter().enumerate() {
        let got = std::fs::read(path).unwrap();
        assert_eq!(
            &got, want,
            "ancestor snapshot s{idx} was mutated or corrupted"
        );
    }

    // On macOS APFS, verify physical extent sharing via F_LOG2PHYS_EXT!
    #[cfg(target_os = "macos")]
    {
        assert!(saw_reflink, "expected APFS fclonefileat reflink on macOS");
        #[repr(C, packed(4))]
        struct Log2Phys {
            l2p_flags: u32,
            l2p_contigbytes: libc::off_t,
            l2p_devoffset: libc::off_t,
        }
        const F_LOG2PHYS_EXT: libc::c_int = 65;
        let phys_off = |p: &Path, file_off: usize| -> i64 {
            let f = File::open(p).unwrap();
            let mut l2p = Log2Phys {
                l2p_flags: 0,
                l2p_contigbytes: page as libc::off_t,
                l2p_devoffset: file_off as libc::off_t,
            };
            let rc = unsafe { libc::fcntl(f.as_raw_fd(), F_LOG2PHYS_EXT, &mut l2p) };
            assert_eq!(rc, 0, "F_LOG2PHYS_EXT failed on {}", p.display());
            l2p.l2p_devoffset
        };
        // Page 0 was never modified across all 10 generations: must share physical block!
        assert_eq!(
            phys_off(&s0_path, 0),
            phys_off(&prev_path, 0),
            "unmodified page 0 in s10 must share physical APFS extent with s0"
        );
        // Page 2 was modified in s10: must occupy a distinct physical block from s0!
        assert_ne!(
            phys_off(&s0_path, 2 * page),
            phys_off(&prev_path, 2 * page),
            "modified page 2 in s10 must allocate a distinct APFS extent from s0"
        );
    }
    let _ = saw_reflink;

    // Verify strict anonymous VM NEVER reflinks from parent (breaks all physical extent sharing).
    let strict_f = File::open(&prev_path).unwrap();
    let strict_mem = GuestMemory::map_private_opened_file(
        RAM_BASE,
        &strict_f,
        ram_len,
        MemoryMappingOptions::fork_restore(false, IsolationProfile::Strict),
    )
    .unwrap();
    drop(strict_f);
    strict_mem
        .write_slice(RAM_BASE + (3 * page) as u64, b"STRICT_INC_DELTA")
        .unwrap();
    let mut strict_want = vec![0u8; ram_len];
    strict_mem.read_slice(RAM_BASE, &mut strict_want).unwrap();
    let strict_dst = dir.join("s_strict.bin");
    let strict_stats = strict_mem
        .save_snapshot_ram_stats(&strict_dst, Some((&prev_path, None)))
        .unwrap();
    assert!(
        !strict_stats.used_reflink,
        "strict VM snapshot must not reflink physical extents from parent"
    );
    assert_eq!(std::fs::read(&strict_dst).unwrap(), strict_want);

    // Verify atomic non-overwriting rename rejects existing dst_path.
    let dup_err = strict_mem
        .save_snapshot_ram_stats(&strict_dst, None)
        .unwrap_err();
    assert!(
        dup_err.contains("already exists"),
        "expected already-exists error, got: {dup_err}"
    );

    // Verify pre-existing .tmp file is NOT unlinked when save_sparse fails with EEXIST.
    let eexist_dst = dir.join("s_eexist.bin");
    let eexist_tmp = dir.join("s_eexist.bin.tmp");
    std::fs::write(&eexist_tmp, b"KEEP_ME_INTACT").unwrap();
    assert!(strict_mem.save_sparse(&eexist_dst).is_err());
    assert_eq!(
        std::fs::read(&eexist_tmp).unwrap(),
        b"KEEP_ME_INTACT",
        "save_sparse must not unlink a pre-existing .tmp file it did not create"
    );

    // Verify fallback when expected inode does not match on standard GuestMemory.
    let std_f2 = File::open(&prev_path).unwrap();
    let std_mem2 = GuestMemory::map_private_opened_file(
        RAM_BASE,
        &std_f2,
        ram_len,
        MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard),
    )
    .unwrap();
    drop(std_f2);
    let mut std2_want = vec![0u8; ram_len];
    std_mem2.read_slice(RAM_BASE, &mut std2_want).unwrap();
    let bad_id = FileIdentity {
        dev: 0,
        ino: u64::MAX,
        len: ram_len as u64,
        mtime: 0,
        mtime_nsec: 0,
    };
    let fb_dst = dir.join("s_fallback.bin");
    let fb_stats = std_mem2
        .save_snapshot_ram_stats(&fb_dst, Some((&prev_path, Some(bad_id))))
        .unwrap();
    assert!(!fb_stats.used_reflink);
    assert_eq!(std::fs::read(&fb_dst).unwrap(), std2_want);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn arch_split_max_ram_and_dynamic_slot_va_defaults() {
    // ARM64 IPA RAM limits: 36-bit -> 63 GiB, 40-bit -> 255.25 GiB, 42/44/48-bit expand cleanly.
    assert_eq!(arm64_max_ram_for_ipa_bits(31), 0);
    assert_eq!(arm64_max_ram_for_ipa_bits(36), 63usize << 30);
    assert_eq!(arm64_max_ram_for_ipa_bits(40), ARM64_40B_MAX_RAM);
    assert_eq!(
        arm64_max_ram_for_ipa_bits(42),
        (4096usize << 30) - (512usize << 30) - (256usize << 20) - (1usize << 30)
    );
    assert_eq!(
        arm64_max_ram_for_ipa_bits(44),
        (16384usize << 30) - (512usize << 30) - (256usize << 20) - (1usize << 30)
    );
    assert_eq!(
        arm64_max_ram_for_ipa_bits(48),
        (262144usize << 30) - (512usize << 30) - (256usize << 20) - (1usize << 30)
    );

    // x86_64 phys_bits RAM limits account for the 1 GiB PCI hole (3..4 GiB), independent of ARM64 ECAM!
    assert_eq!(x86_max_ram_for_phys_bits(31), 0);
    assert_eq!(x86_max_ram_for_phys_bits(32), 3usize << 30);
    assert_eq!(x86_max_ram_for_phys_bits(36), 63usize << 30);
    assert_eq!(x86_max_ram_for_phys_bits(39), 511usize << 30);
    assert_eq!(x86_max_ram_for_phys_bits(46), 65535usize << 30);
    assert_eq!(x86_max_ram_for_phys_bits(48), 262143usize << 30);
    assert!(x86_max_ram_for_phys_bits(39) > ARM64_40B_MAX_RAM);

    // Zero-RSS slot VA hole reservation scales with host RAM and clamps to arch max.
    assert_eq!(
        default_slot_max_ram_mib_for(Some(16u64 << 30), ARM64_40B_MAX_RAM),
        65_536
    );
    assert_eq!(
        default_slot_max_ram_mib_for(Some(48u64 << 30), ARM64_40B_MAX_RAM),
        65_536
    );
    assert_eq!(
        default_slot_max_ram_mib_for(Some(128u64 << 30), ARM64_40B_MAX_RAM),
        131_072
    );
    assert_eq!(
        default_slot_max_ram_mib_for(Some(512u64 << 30), ARM64_40B_MAX_RAM),
        ARM64_40B_MAX_RAM >> 20
    );
    assert_eq!(
        default_slot_max_ram_mib_for(Some(512u64 << 30), x86_max_ram_for_phys_bits(46)),
        524_288
    );
    assert_eq!(
        default_slot_max_ram_mib_for(Some(4u64 << 30), arm64_max_ram_for_ipa_bits(36)),
        64_512
    );
    assert_eq!(
        default_slot_max_ram_mib_for(None, ARM64_40B_MAX_RAM),
        DEFAULT_SLOT_MAX_RAM_MIB
    );
    assert!(probe_host_ram_bytes().is_some());
}

#[test]
fn tenant_isolation_preserves_cow_ram_mapping_while_strict_forces_anonymous() {
    let page = host_page_size();
    let ram_len = page * 4;
    let dir = std::env::temp_dir().join(format!(
        "kido-mem-tenant-cow-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let ram_path = dir.join("ram.bin");
    let mut init = vec![0x3Cu8; ram_len];
    init[0..12].copy_from_slice(b"TENANT_BASE!");
    std::fs::write(&ram_path, &init).unwrap();

    // Cold boot disables THP under both Tenant and Strict, while keeping it for Standard.
    assert!(MemoryMappingOptions::cold_boot(IsolationProfile::Standard).hugepages);
    assert!(!MemoryMappingOptions::cold_boot(IsolationProfile::Tenant).hugepages);
    assert!(!MemoryMappingOptions::cold_boot(IsolationProfile::Strict).hugepages);

    // Two sibling Tenant mappings share file-backed MAP_PRIVATE CoW without leaking writes.
    let f1 = File::open(&ram_path).unwrap();
    let f2 = File::open(&ram_path).unwrap();
    let t1 = GuestMemory::map_private_opened_file(
        RAM_BASE,
        &f1,
        ram_len,
        MemoryMappingOptions::fork_restore(false, IsolationProfile::Tenant),
    )
    .unwrap();
    let t2 = ReservedMemory::reserve(RAM_BASE, ram_len * 2)
        .unwrap()
        .map_private_fixed(
            f2.as_raw_fd(),
            ram_len,
            MemoryMappingOptions::fork_restore(false, IsolationProfile::Tenant),
        )
        .unwrap();
    assert!(!t1.is_strict(), "tenant mode must preserve MAP_PRIVATE CoW");
    assert!(
        t1.backing_file_id().is_some(),
        "tenant MAP_PRIVATE mapping must retain backing file identity"
    );
    assert!(!t2.is_strict(), "tenant slot claim must preserve MAP_PRIVATE CoW");

    t1.write_slice(RAM_BASE, b"SIBLING_1_WR").unwrap();
    let mut buf2 = [0u8; 12];
    t2.read_slice(RAM_BASE, &mut buf2).unwrap();
    assert_eq!(&buf2, b"TENANT_BASE!", "CoW write must not leak to sibling");
    assert_eq!(&std::fs::read(&ram_path).unwrap()[..12], b"TENANT_BASE!");

    // Strict mode forces anonymous private copy (no backing file identity).
    let f3 = File::open(&ram_path).unwrap();
    let strict_mem = ReservedMemory::reserve(RAM_BASE, ram_len)
        .unwrap()
        .map_private_fixed(
            f3.as_raw_fd(),
            ram_len,
            MemoryMappingOptions::fork_restore(false, IsolationProfile::Strict),
        )
        .unwrap();
    assert!(strict_mem.is_strict());
    assert!(strict_mem.backing_file_id().is_none());

    drop(t1);
    drop(t2);
    drop(strict_mem);
    drop(f1);
    drop(f2);
    drop(f3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "macos")]
#[test]
fn advise_hot_extents_fd_handles_valid_oob_and_strict_profiles() {
    let page = host_page_size();
    let ram_len = page * 16;
    let dir = std::env::temp_dir().join(format!(
        "kido-mem-rdadvise-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let ram_path = dir.join("ram.bin");
    std::fs::write(&ram_path, vec![0x5Au8; ram_len]).unwrap();

    let extents = vec![
        HotPageExtent {
            offset: 0,
            len: (page * 4) as u64,
        },
        // Out-of-bounds extent must be safely ignored.
        HotPageExtent {
            offset: (ram_len as u64) + (page as u64),
            len: page as u64,
        },
    ];

    let f_tenant = File::open(&ram_path).unwrap();
    let tenant_mem = GuestMemory::map_private_opened_file(
        RAM_BASE,
        &f_tenant,
        ram_len,
        MemoryMappingOptions::fork_restore(false, IsolationProfile::Tenant),
    )
    .unwrap();
    tenant_mem.advise_hot_extents_fd(f_tenant.as_raw_fd(), &extents);
    let mut buf = [0u8; 8];
    tenant_mem.read_slice(RAM_BASE, &mut buf).unwrap();
    assert_eq!(buf, [0x5Au8; 8]);

    let f_strict = File::open(&ram_path).unwrap();
    let strict_mem = GuestMemory::map_private_opened_file(
        RAM_BASE,
        &f_strict,
        ram_len,
        MemoryMappingOptions::fork_restore(false, IsolationProfile::Strict),
    )
    .unwrap();
    // Must no-op cleanly without touching host page cache under Strict mode.
    strict_mem.advise_hot_extents_fd(f_strict.as_raw_fd(), &extents);

    drop(tenant_mem);
    drop(strict_mem);
    drop(f_tenant);
    drop(f_strict);
    let _ = std::fs::remove_dir_all(&dir);
}

fn bitmap_bit(bitmap: &[u64], page_idx: usize) -> bool {
    (bitmap[page_idx >> 6] & (1u64 << (page_idx & 63))) != 0
}

fn dirty_page_indices(bitmap: &[u64]) -> Vec<usize> {
    let mut out = Vec::new();
    for (w_idx, &word) in bitmap.iter().enumerate() {
        let mut rem = word;
        while rem != 0 {
            let bit = rem.trailing_zeros() as usize;
            out.push((w_idx << 6) + bit);
            rem &= rem - 1;
        }
    }
    out
}

#[test]
fn dma_dirty_tracker_disabled_fast_path_non_4k_pages_multi_word_and_oob() {
    for page_size in [4096usize, 16384, 65536] {
        let total_pages = 192usize; // 3 full u64 words
        let ram_len = total_pages * page_size;
        let tracker = DmaDirtyTracker::new(ram_len, page_size);

        assert!(!tracker.is_enabled());
        assert!(!tracker.is_allocated());
        assert_eq!(tracker.page_size(), page_size);
        assert_eq!(tracker.num_pages(), total_pages);
        assert_eq!(tracker.word_count(), 3);

        // Disabled fast path: writes do not allocate or mark any bits.
        tracker.mark_range(0, page_size * 10);
        tracker.mark_range(ram_len - 1, 1);
        assert!(!tracker.is_allocated());
        assert_eq!(tracker.take_bitmap(), vec![0u64; 3]);
        assert!(!tracker.is_allocated());

        // Enable allocates bitmap lazily and starts clean.
        tracker.enable();
        assert!(tracker.is_enabled());
        assert!(tracker.is_allocated());
        assert_eq!(tracker.take_bitmap(), vec![0u64; 3]);

        // Zero-length and out-of-bounds / overflowing ranges are safely ignored.
        tracker.mark_range(0, 0);
        tracker.mark_range(ram_len, 16);
        tracker.mark_range(ram_len + page_size, page_size);
        tracker.mark_range(usize::MAX, 4096);
        assert_eq!(tracker.take_bitmap(), vec![0u64; 3]);

        // Exact single-page boundary write marks only page 0 (never spills into page 1).
        tracker.mark_range(0, page_size);
        assert_eq!(dirty_page_indices(&tracker.take_bitmap()), vec![0]);

        // Cross-page write straddling page 1 and page 2.
        tracker.mark_range(page_size * 2 - 1, 2);
        assert_eq!(dirty_page_indices(&tracker.take_bitmap()), vec![1, 2]);

        // Multi-word range spanning words 0, 1, and 2 (pages 62..=130).
        tracker.mark_range(62 * page_size + 7, (130 - 62) * page_size + 1);
        let expected: Vec<usize> = (62..=130).collect();
        assert_eq!(dirty_page_indices(&tracker.take_bitmap()), expected);

        // Clamped tail write with saturating length marks up to the final page without panic.
        tracker.mark_range((total_pages - 2) * page_size + 3, usize::MAX);
        assert_eq!(
            dirty_page_indices(&tracker.take_bitmap()),
            vec![total_pages - 2, total_pages - 1]
        );

        // Idempotent enable preserves already-dirty pages; disable + re-enable clears stale bits.
        tracker.mark_range(5 * page_size, 16);
        tracker.enable();
        assert_eq!(dirty_page_indices(&tracker.take_bitmap()), vec![5]);

        tracker.mark_range(7 * page_size, 16);
        tracker.disable();
        assert!(!tracker.is_enabled());
        // New writes while disabled are ignored.
        tracker.mark_range(9 * page_size, 16);
        // Re-enable wipes undrained stale bits from previous disabled session.
        tracker.enable();
        assert_eq!(tracker.take_bitmap(), vec![0u64; 3]);
    }
}

#[test]
fn guest_memory_dma_dirty_tracking_hooks_all_writes_hole_and_atomic_swap() {
    use std::sync::Arc;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    let page = host_page_size();
    let num_pages = 80usize; // > 64 pages so word 0 and word 1 are both exercised
    let ram_len = num_pages * page;
    let hole_start = (40 * page) as u64;
    let hole_size = (16 * page) as u64;

    let mem = GuestMemory::allocate(0, ram_len)
        .unwrap()
        .with_hole(hole_start, hole_size);
    assert!(!mem.is_dma_dirty_tracking_enabled());
    assert_eq!(mem.dma_dirty_page_size(), page);

    // Disabled by default: writes leave bitmap completely clean.
    mem.write_slice(0, b"PRE_ENABLE").unwrap();
    mem.write_u8(page as u64, 0xAB).unwrap();
    assert!(mem.take_dma_dirty_bitmap().iter().all(|&w| w == 0));

    // Prepare backing file for pread_into_guest testing (including partial-read EOF).
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_path = std::env::temp_dir().join(format!(
        "kido-dma-dirty-pread-{}-{nanos}.bin",
        std::process::id()
    ));
    std::fs::write(&tmp_path, vec![0x5Cu8; page + 64]).unwrap();
    let src_file = File::open(&tmp_path).unwrap();

    mem.enable_dma_dirty_tracking();
    assert!(mem.is_dma_dirty_tracking_enabled());

    // 1. write_slice (cross-page straddle across pages 2 and 3)
    mem.write_slice((3 * page - 4) as u64, b"STRADDLE").unwrap();
    // 2. zero_range (page 5)
    mem.zero_range((5 * page + 16) as u64, 32).unwrap();
    // 3. write_u8 (page 7)
    mem.write_u8((7 * page + 3) as u64, 0x42).unwrap();
    // 4. store_u16_le (page 9)
    mem.store_u16_le((9 * page + 8) as u64, 0x1234, Ordering::Release)
        .unwrap();
    // 5. store_u32_le (page 11)
    mem.store_u32_le((11 * page + 16) as u64, 0xdead_beef, Ordering::Release)
        .unwrap();
    // 6. pread_into_guest spanning pages 14 and 15
    let n = mem
        .pread_into_guest(&src_file, 0, (14 * page + 32) as u64, page + 32)
        .unwrap();
    assert_eq!(n, page + 32);
    // 7. High-RAM write above PCI hole (backing offset page 66 -> word 1, bit 2)
    let high_gpa = hole_start + hole_size + (26 * page) as u64;
    mem.write_slice(high_gpa, b"ABOVE_HOLE").unwrap();
    // 8. Reads must NOT mark pages dirty (page 20 remains clean)
    let mut rbuf = [0u8; 16];
    mem.read_slice((20 * page) as u64, &mut rbuf).unwrap();
    let _ = mem.read_u8((21 * page) as u64).unwrap();
    let _ = mem.load_u16_le((22 * page) as u64, Ordering::Acquire).unwrap();
    let _ = mem.load_u32_le((23 * page) as u64, Ordering::Acquire).unwrap();

    let bm = mem.take_dma_dirty_bitmap();
    assert_eq!(bm.len(), num_pages.div_ceil(64));
    assert_eq!(
        dirty_page_indices(&bm),
        vec![2, 3, 5, 7, 9, 11, 14, 15, 66]
    );
    assert!(!bitmap_bit(&bm, 20));
    assert!(!bitmap_bit(&bm, 21));

    // Second immediate take must be all zero (atomic swap cleared every word).
    assert!(mem.take_dma_dirty_bitmap().iter().all(|&w| w == 0));

    // Partial pread error after reading some bytes still marks written pages dirty.
    let partial_err = mem.pread_into_guest(&src_file, 0, (30 * page) as u64, page * 3);
    assert!(partial_err.is_err());
    assert_eq!(
        dirty_page_indices(&mem.take_dma_dirty_bitmap()),
        vec![30, 31]
    );

    let _ = std::fs::remove_file(&tmp_path);

    // Concurrent clear-before-read stress test: writers mutate distinct pages while a
    // reader atomically swaps dirty bitmaps and snapshots those pages. After joining all
    // writers and performing one final drain, the shadow copy MUST match guest RAM byte-for-byte.
    let shared = Arc::new(GuestMemory::allocate(RAM_BASE, 64 * page).unwrap());
    shared.enable_dma_dirty_tracking();
    let mut shadow = vec![0u8; 64 * page];
    let stop = Arc::new(AtomicBool::new(false));

    let mut writers = Vec::new();
    for tid in 0..4usize {
        let m = Arc::clone(&shared);
        writers.push(thread::spawn(move || {
            for iter in 1u64..=200 {
                let p = (tid * 16) + ((iter as usize) % 16);
                let val = ((tid as u64) << 48) | iter;
                m.write_slice(RAM_BASE + (p * page) as u64, &val.to_le_bytes())
                    .unwrap();
            }
        }));
    }

    let reader_mem = Arc::clone(&shared);
    let reader_stop = Arc::clone(&stop);
    let reader = thread::spawn(move || {
        let mut local = vec![0u8; 64 * page];
        let mut page_buf = vec![0u8; page];
        while !reader_stop.load(Ordering::Acquire) {
            // Strictly clear bitmap BEFORE reading RAM pages.
            let dirty = reader_mem.take_dma_dirty_bitmap();
            for p in dirty_page_indices(&dirty) {
                reader_mem
                    .read_slice(RAM_BASE + (p * page) as u64, &mut page_buf)
                    .unwrap();
                local[p * page..(p + 1) * page].copy_from_slice(&page_buf);
            }
            thread::yield_now();
        }
        // Final post-pause drain guarantees convergence.
        let final_dirty = reader_mem.take_dma_dirty_bitmap();
        for p in dirty_page_indices(&final_dirty) {
            reader_mem
                .read_slice(RAM_BASE + (p * page) as u64, &mut page_buf)
                .unwrap();
            local[p * page..(p + 1) * page].copy_from_slice(&page_buf);
        }
        local
    });

    for w in writers {
        w.join().unwrap();
    }
    stop.store(true, Ordering::Release);
    shadow.copy_from_slice(&reader.join().unwrap());

    let mut actual = vec![0u8; 64 * page];
    shared.read_slice(RAM_BASE, &mut actual).unwrap();
    assert_eq!(
        shadow, actual,
        "clear-before-read DMA dirty tracking missed a concurrent write"
    );
}

#[test]
fn hotset_prefault_bounds_clamp_and_strict_mode_skip() {
    let page = host_page_size();
    let ram_size = 4 * 1024 * 1024usize;
    let max_sync = SYNC_HOTSET_PREFAULT_MAX_BYTES; // 1 MiB

    // Extents totaling 2.5 MiB + out-of-bounds/unaligned entries.
    let extents = vec![
        HotPageExtent {
            offset: 0,
            len: 512 * 1024,
        },
        // Straddles the 1 MiB synchronous cap (512 KiB sync + 512 KiB async tail).
        HotPageExtent {
            offset: 1024 * 1024,
            len: 1024 * 1024,
        },
        // Entirely in async tail.
        HotPageExtent {
            offset: 2 * 1024 * 1024,
            len: 1024 * 1024,
        },
        // Unaligned extent safely aligns outward to page boundaries in tail (2 pages).
        HotPageExtent {
            offset: 123,
            len: page as u64,
        },
        // Zero-length unaligned extent and out-of-bounds extent must be skipped.
        HotPageExtent {
            offset: 123,
            len: 0,
        },
        HotPageExtent {
            offset: ram_size as u64,
            len: page as u64,
        },
    ];

    let (sync_part, tail_part) = clamp_hot_extents(&extents, max_sync, ram_size, page);
    let sync_bytes: u64 = sync_part.iter().map(|e| e.len).sum();
    let tail_bytes: u64 = tail_part.iter().map(|e| e.len).sum();
    assert_eq!(sync_bytes, max_sync as u64);
    assert_eq!(sync_part.len(), 2);
    assert_eq!(sync_part[1].offset, 1024 * 1024);
    assert_eq!(sync_part[1].len, 512 * 1024);
    assert_eq!(tail_bytes, 1536 * 1024 + (2 * page) as u64);
    assert_eq!(tail_part.len(), 3);
    assert_eq!(tail_part[0].offset, 1536 * 1024);
    assert_eq!(tail_part[0].len, 512 * 1024);
    assert_eq!(tail_part[2].offset, 0);
    assert_eq!(tail_part[2].len, (2 * page) as u64);

    // Standard mapping prefaults strictly <= 1 MiB synchronously.
    let std_mem = GuestMemory::allocate(RAM_BASE, ram_size).unwrap();
    let touched = std_mem.prefault_hotset_sync_bounded(&extents, max_sync);
    assert_eq!(touched, max_sync);
    assert_eq!(std_mem.prefault_hotset_sync_bounded(&extents, 0), 0);

    // Strict isolation mapping skips prefaulting (anonymous RAM already populated).
    let strict_mem = GuestMemory::allocate_with_options(
        RAM_BASE,
        ram_size,
        MemoryMappingOptions::cold_boot(IsolationProfile::Strict),
    )
    .unwrap();
    assert_eq!(strict_mem.prefault_hotset_sync_bounded(&extents, max_sync), 0);
}

#[test]
fn dma_dirty_tracker_swap_dirty_pages_alias_clears_atomically() {
    let page = host_page_size();
    let mem = GuestMemory::allocate(RAM_BASE, 8 * page).unwrap();
    mem.enable_dma_dirty_tracking();
    mem.write_slice(RAM_BASE + (3 * page) as u64, &[0x5Au8; 16])
        .unwrap();
    let first = mem.swap_dma_dirty_pages();
    assert_eq!(dirty_page_indices(&first), vec![3]);
    let second = mem.swap_dma_dirty_pages();
    assert!(dirty_page_indices(&second).is_empty());
}

#[test]
fn ram_weave_coalescing_vma_cap_strict_bypass_and_byte_exact_chain() {
    let page = host_page_size();
    let mib = 1024 * 1024usize;

    // 1. Verify >= 2 MiB coalescing and <= 128 VMA cap on synthetic 512 MiB layout.
    let big_ram = 512 * mib as u64;
    let big_pages = (big_ram as usize) / page;
    let mut mod_bits = vec![0u8; big_pages.div_ceil(8)];
    // Dirty 1 page every 3 MiB -> creates ~170 unmodified ~3 MiB runs (> 128 VMA cap).
    let stride_pages = (3 * mib) / page;
    let mut p = stride_pages - 1;
    while p < big_pages {
        bitmap_set(&mut mod_bits, p);
        p += stride_pages;
    }
    // Also create one small 1 MiB run at the end that must be filtered out (< 2 MiB).
    let anc_s0 = RamWeaveAncestor {
        path: PathBuf::from("/tmp/kido-weave-synth/s0/ram.bin"),
        dev: 1,
        ino: 100,
        len: big_ram,
        mtime: 1_700_000_000,
        mtime_nsec: 123_456_789,
    };
    let m_cap = build_ram_weave_manifest(big_ram, page, &mod_bits, anc_s0.clone(), None);
    assert_eq!(m_cap.extents.len(), RAM_WEAVE_MAX_VMAS);
    assert_eq!(m_cap.ancestors.len(), 1);
    for w in m_cap.extents.windows(2) {
        assert!(w[0].offset + w[0].len <= w[1].offset);
    }
    for ext in &m_cap.extents {
        assert!(ext.len >= RAM_WEAVE_MIN_EXTENT_BYTES);
    }
    // Encode/decode roundtrip + CRC verification.
    let encoded = m_cap.encode().unwrap();
    let decoded = RamWeaveManifest::decode(&encoded, big_ram).unwrap();
    assert_eq!(decoded, m_cap);
    let mut bad = encoded.clone();
    *bad.last_mut().unwrap() ^= 0xff;
    assert!(RamWeaveManifest::decode(&bad, big_ram).is_err());

    // 2. End-to-end 3-level lineage S0 -> S1 -> S2 with real files (10 MiB RAM).
    let dir = std::env::temp_dir().join(format!(
        "kido-ram-weave-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let s0_dir = dir.join("s0");
    let s1_dir = dir.join("s1");
    let s2_dir = dir.join("s2");
    let strict_dir = dir.join("strict");
    std::fs::create_dir_all(&s0_dir).unwrap();
    std::fs::create_dir_all(&s1_dir).unwrap();
    std::fs::create_dir_all(&s2_dir).unwrap();
    std::fs::create_dir_all(&strict_dir).unwrap();

    let ram_size = 10 * mib;
    let opts_std = MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard);
    let opts_tenant = MemoryMappingOptions::fork_restore(false, IsolationProfile::Tenant);
    let opts_strict = MemoryMappingOptions::fork_restore(false, IsolationProfile::Strict);

    // Build S0 with deterministic per-page signatures across 10 MiB.
    let mem0 = GuestMemory::allocate(RAM_BASE, ram_size).unwrap();
    for pg in 0..(ram_size / page) {
        let off = (pg * page) as u64;
        let tag = [
            0xA0u8,
            (pg & 0xff) as u8,
            ((pg >> 8) & 0xff) as u8,
            0x5Au8,
        ];
        mem0.write_slice(RAM_BASE + off, &tag).unwrap();
    }
    let s0_ram = s0_dir.join("ram.bin");
    mem0.save_sparse(&s0_ram).unwrap();
    let s0_id = file_identity_of_file(&File::open(&s0_ram).unwrap()).unwrap();

    // S1 restores from S0, dirties 1 page at 4 MiB, saves incrementally from S0.
    let mem1 =
        GuestMemory::map_private_file_with_options(RAM_BASE, &s0_ram, ram_size, opts_std)
            .unwrap();
    mem1.write_slice(RAM_BASE + (4 * mib) as u64, b"S1-DIRTY-4M!!")
        .unwrap();
    let s1_ram = s1_dir.join("ram.bin");
    let s1_stats = mem1
        .save_snapshot_ram_stats(&s1_ram, Some((&s0_ram, Some(s0_id))))
        .unwrap();
    let s1_id = file_identity_of_file(&File::open(&s1_ram).unwrap()).unwrap();

    // S2 restores from S1, applies S1 weave (if generated), dirties 1 page at 7 MiB, saves from S1.
    let mem2 =
        GuestMemory::map_private_file_with_options(RAM_BASE, &s1_ram, ram_size, opts_std)
            .unwrap();
    let _ = mem2.apply_ram_weave_for_ram_path(&s1_ram, opts_std).unwrap();
    mem2.write_slice(RAM_BASE + (7 * mib) as u64, b"S2-DIRTY-7M!!")
        .unwrap();
    let s2_ram = s2_dir.join("ram.bin");
    let s2_stats = mem2
        .save_snapshot_ram_stats(&s2_ram, Some((&s1_ram, Some(s1_id))))
        .unwrap();

    // Verify multi-level manifest resolution directly (independent of host filesystem reflink support)
    // AND verify real file manifest when reflink is supported (macOS APFS / Linux XFS/Btrfs).
    let mut s1_mod = vec![0u8; (ram_size / page).div_ceil(8)];
    bitmap_set(&mut s1_mod, (4 * mib) / page);
    let s1_manifest = build_ram_weave_manifest(
        ram_size as u64,
        page,
        &s1_mod,
        RamWeaveAncestor {
            path: s0_ram.clone(),
            dev: s0_id.dev,
            ino: s0_id.ino,
            len: s0_id.len,
            mtime: s0_id.mtime,
            mtime_nsec: s0_id.mtime_nsec,
        },
        None,
    );
    // [0..4MiB) = 4MiB and [4MiB+page..10MiB) ~= 6MiB both point to S0.
    assert_eq!(s1_manifest.ancestors.len(), 1);
    assert_eq!(s1_manifest.ancestors[0].path, s0_ram);
    assert_eq!(s1_manifest.extents.len(), 2);

    let mut s2_mod = vec![0u8; (ram_size / page).div_ceil(8)];
    bitmap_set(&mut s2_mod, (7 * mib) / page);
    let s2_manifest = build_ram_weave_manifest(
        ram_size as u64,
        page,
        &s2_mod,
        RamWeaveAncestor {
            path: s1_ram.clone(),
            dev: s1_id.dev,
            ino: s1_id.ino,
            len: s1_id.len,
            mtime: s1_id.mtime,
            mtime_nsec: s1_id.mtime_nsec,
        },
        Some(&s1_manifest),
    );
    // All three unmodified >= 2 MiB ranges ([0..4MiB), [4MiB+page..7MiB), [7MiB+page..10MiB))
    // resolve canonically back to S0 (never duplicating on S1).
    assert_eq!(s2_manifest.ancestors.len(), 1);
    assert_eq!(s2_manifest.ancestors[0].path, s0_ram);
    assert_eq!(s2_manifest.extents.len(), 3);

    if s1_stats.used_reflink && s2_stats.used_reflink {
        let disk_s2 = RamWeaveManifest::read_from_file(
            &s2_dir.join(RAM_WEAVE_FILE_NAME),
            ram_size as u64,
        )
        .unwrap()
        .expect("reflink S2 must write ram.weave");
        assert_eq!(disk_s2.ancestors.len(), 1);
        assert_eq!(disk_s2.ancestors[0].ino, s0_id.ino);
        assert_eq!(disk_s2.ancestors[0].mtime, s0_id.mtime);
        assert_eq!(disk_s2.ancestors[0].mtime_nsec, s0_id.mtime_nsec);
        assert!(!disk_s2.extents.is_empty());
    }

    // Apply s2_manifest within trusted snapshot root `dir` onto Standard and explicitly
    // verified Tenant restored VMs and verify byte-exact RAM equivalence + CoW isolation.
    let s2_expected = std::fs::read(&s2_ram).unwrap();
    let s0_before = std::fs::read(&s0_ram).unwrap();
    for opts in [opts_std, opts_tenant] {
        let restored =
            GuestMemory::map_private_file_with_options(RAM_BASE, &s2_ram, ram_size, opts)
                .unwrap();
        let applied = restored
            .apply_ram_weave_manifest(&s2_manifest, &dir, opts)
            .unwrap();
        assert_eq!(applied, 3);
        let mut got = vec![0u8; ram_size];
        restored.read_slice(RAM_BASE, &mut got).unwrap();
        assert_eq!(got, s2_expected, "ram weave RAM must be byte-exact");
        // Mutate an overlaid extent (offset 0) and confirm MAP_PRIVATE CoW isolation.
        restored.write_slice(RAM_BASE, b"FORK-PRIVATE-WR!").unwrap();
    }
    assert_eq!(std::fs::read(&s0_ram).unwrap(), s0_before);
    assert_eq!(std::fs::read(&s2_ram).unwrap(), s2_expected);

    // Strict mode MUST bypass ram.weave completely (0 overlaid VMAs, 100% MAP_ANONYMOUS RAM,
    // and never writes ram.weave on save).
    let strict_restored =
        GuestMemory::map_private_file_with_options(RAM_BASE, &s2_ram, ram_size, opts_strict)
            .unwrap();
    assert!(strict_restored.is_strict());
    assert_eq!(
        strict_restored
            .apply_ram_weave_manifest(&s2_manifest, &dir, opts_strict)
            .unwrap(),
        0,
        "strict isolation must strictly bypass ram weave ancestor overlays"
    );
    let strict_dst = strict_dir.join("ram.bin");
    let strict_stats = strict_restored
        .save_snapshot_ram_stats(&strict_dst, Some((&s2_ram, None)))
        .unwrap();
    assert!(!strict_stats.used_reflink);
    assert!(
        !strict_dir.join(RAM_WEAVE_FILE_NAME).exists(),
        "strict snapshot must never emit ram.weave"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ram_weave_rejects_out_of_root_symlinks_stale_mtime_and_tenant_cross_snapshot() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let page = host_page_size();
    let mib = 1024 * 1024usize;
    let ram_size = 6 * mib;
    let opts_std = MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard);
    let opts_tenant = MemoryMappingOptions::fork_restore(false, IsolationProfile::Tenant);

    let base = std::env::temp_dir().join(format!(
        "kido-ram-weave-sec-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let store_a = base.join("store-a");
    let store_b = base.join("store-b");
    let snap0_a = store_a.join("s0");
    let snap1_a = store_a.join("s1");
    let snap_victim = store_b.join("victim");
    std::fs::create_dir_all(&snap0_a).unwrap();
    std::fs::create_dir_all(&snap1_a).unwrap();
    std::fs::create_dir_all(&snap_victim).unwrap();

    // Populate legitimate ancestor s0/ram.bin (0x11), descendant s1/ram.bin (0x22),
    // and victim/ram.bin in another store (0xEE).
    let mem_s0 = GuestMemory::allocate(RAM_BASE, ram_size).unwrap();
    mem_s0.write_slice(RAM_BASE, &vec![0x11u8; ram_size]).unwrap();
    let s0_ram = snap0_a.join("ram.bin");
    mem_s0.save_sparse(&s0_ram).unwrap();
    let s0_id = file_identity_of_file(&File::open(&s0_ram).unwrap()).unwrap();

    let mem_s1 = GuestMemory::allocate(RAM_BASE, ram_size).unwrap();
    mem_s1.write_slice(RAM_BASE, &vec![0x22u8; ram_size]).unwrap();
    let s1_ram = snap1_a.join("ram.bin");
    mem_s1.save_sparse(&s1_ram).unwrap();

    let mem_victim = GuestMemory::allocate(RAM_BASE, ram_size).unwrap();
    mem_victim
        .write_slice(RAM_BASE, &vec![0xEEu8; ram_size])
        .unwrap();
    let victim_ram = snap_victim.join("ram.bin");
    mem_victim.save_sparse(&victim_ram).unwrap();
    let victim_id = file_identity_of_file(&File::open(&victim_ram).unwrap()).unwrap();

    let make_manifest = |anc: RamWeaveAncestor| RamWeaveManifest {
        ram_size: ram_size as u64,
        ancestors: vec![anc],
        extents: vec![RamWeaveExtent {
            ancestor_idx: 0,
            offset: 0,
            len: 4 * mib as u64,
        }],
    };

    // 1. Out-of-root ancestor (victim in store-b while trusted root is store-a) MUST be rejected.
    let m_victim = make_manifest(RamWeaveAncestor {
        path: victim_ram.clone(),
        dev: victim_id.dev,
        ino: victim_id.ino,
        len: victim_id.len,
        mtime: victim_id.mtime,
        mtime_nsec: victim_id.mtime_nsec,
    });
    let restored =
        GuestMemory::map_private_file_with_options(RAM_BASE, &s1_ram, ram_size, opts_std).unwrap();
    assert_eq!(
        restored
            .apply_ram_weave_manifest(&m_victim, &store_a, opts_std)
            .unwrap(),
        0,
        "ancestor outside trusted_root must be rejected"
    );
    let mut probe = [0u8; 64];
    restored.read_slice(RAM_BASE, &mut probe).unwrap();
    assert_eq!(probe, [0x22u8; 64], "victim bytes must never be mapped");

    // Broad system root (temp_dir itself or /) MUST be rejected even if ancestor lies beneath it.
    assert_eq!(
        restored
            .apply_ram_weave_manifest(&m_victim, &std::env::temp_dir(), opts_std)
            .unwrap(),
        0,
        "broad temp_dir root must be rejected"
    );
    assert_eq!(
        restored
            .apply_ram_weave_manifest(&m_victim, Path::new("/"), opts_std)
            .unwrap(),
        0,
        "filesystem root / must be rejected"
    );

    // Non-ram.bin filename (e.g., disk.img) MUST be rejected during encode/decode and apply.
    let non_ram_path = snap0_a.join("disk.img");
    std::fs::copy(&s0_ram, &non_ram_path).unwrap();
    let non_ram_id = file_identity_of_file(&File::open(&non_ram_path).unwrap()).unwrap();
    let m_disk = make_manifest(RamWeaveAncestor {
        path: non_ram_path,
        dev: non_ram_id.dev,
        ino: non_ram_id.ino,
        len: non_ram_id.len,
        mtime: non_ram_id.mtime,
        mtime_nsec: non_ram_id.mtime_nsec,
    });
    assert!(m_disk.encode().is_err(), "non-ram.bin ancestor must fail encode");
    assert_eq!(
        restored
            .apply_ram_weave_manifest(&m_disk, &store_a, opts_std)
            .unwrap(),
        0,
        "non-ram.bin ancestor must be rejected"
    );

    // 2a. Symlinked ancestor file inside trusted root MUST be rejected.
    let sym_snap = store_a.join("sym-file");
    std::fs::create_dir_all(&sym_snap).unwrap();
    let sym_ram = sym_snap.join("ram.bin");
    symlink(&victim_ram, &sym_ram).unwrap();
    let m_sym_file = make_manifest(RamWeaveAncestor {
        path: sym_ram,
        dev: victim_id.dev,
        ino: victim_id.ino,
        len: victim_id.len,
        mtime: victim_id.mtime,
        mtime_nsec: victim_id.mtime_nsec,
    });
    assert_eq!(
        restored
            .apply_ram_weave_manifest(&m_sym_file, &store_a, opts_std)
            .unwrap(),
        0,
        "symlinked ram.bin ancestor must be rejected"
    );

    // 2b. Symlinked intermediate snapshot directory inside trusted root MUST be rejected.
    let sym_dir = store_a.join("sym-dir");
    symlink(&snap_victim, &sym_dir).unwrap();
    let m_sym_dir = make_manifest(RamWeaveAncestor {
        path: sym_dir.join("ram.bin"),
        dev: victim_id.dev,
        ino: victim_id.ino,
        len: victim_id.len,
        mtime: victim_id.mtime,
        mtime_nsec: victim_id.mtime_nsec,
    });
    assert_eq!(
        restored
            .apply_ram_weave_manifest(&m_sym_dir, &store_a, opts_std)
            .unwrap(),
        0,
        "symlinked intermediate snapshot directory must be rejected"
    );

    // 2c. Symlinked trusted_root itself MUST be rejected.
    let sym_root = base.join("sym-root");
    symlink(&store_a, &sym_root).unwrap();
    let m_valid_s0 = make_manifest(RamWeaveAncestor {
        path: s0_ram.clone(),
        dev: s0_id.dev,
        ino: s0_id.ino,
        len: s0_id.len,
        mtime: s0_id.mtime,
        mtime_nsec: s0_id.mtime_nsec,
    });
    assert_eq!(
        restored
            .apply_ram_weave_manifest(&m_valid_s0, &sym_root, opts_std)
            .unwrap(),
        0,
        "symlinked trusted_root must be rejected"
    );

    // 3a. Stale whole-second mtime MUST be rejected even with identical dev/ino/len.
    let m_stale_sec = make_manifest(RamWeaveAncestor {
        path: s0_ram.clone(),
        dev: s0_id.dev,
        ino: s0_id.ino,
        len: s0_id.len,
        mtime: s0_id.mtime.wrapping_sub(1),
        mtime_nsec: s0_id.mtime_nsec,
    });
    assert_eq!(
        restored
            .apply_ram_weave_manifest(&m_stale_sec, &store_a, opts_std)
            .unwrap(),
        0,
        "stale mtime second must be rejected"
    );

    // 3b. Stale sub-second mtime_nsec MUST be rejected even with identical dev/ino/len/mtime.
    let alt_nsec = if s0_id.mtime_nsec == 500_000_000 {
        500_000_001
    } else {
        500_000_000
    };
    let m_stale_nsec = make_manifest(RamWeaveAncestor {
        path: s0_ram.clone(),
        dev: s0_id.dev,
        ino: s0_id.ino,
        len: s0_id.len,
        mtime: s0_id.mtime,
        mtime_nsec: alt_nsec,
    });
    assert_eq!(
        restored
            .apply_ram_weave_manifest(&m_stale_nsec, &store_a, opts_std)
            .unwrap(),
        0,
        "stale mtime_nsec must be rejected"
    );

    // 3c. Mutate the real file's mtime_nsec on disk while preserving dev/ino/len/mtime -> must fail.
    let c_s0 = CString::new(s0_ram.as_os_str().as_bytes()).unwrap();
    let bumped_nsec = if s0_id.mtime_nsec < 999_000_000 {
        s0_id.mtime_nsec + 1000
    } else {
        s0_id.mtime_nsec - 1000
    };
    let times = [
        libc::timespec {
            tv_sec: s0_id.mtime as _,
            tv_nsec: s0_id.mtime_nsec as _,
        },
        libc::timespec {
            tv_sec: s0_id.mtime as _,
            tv_nsec: bumped_nsec as _,
        },
    ];
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_s0.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(rc, 0, "utimensat should succeed");
    let after_id = file_identity_of_file(&File::open(&s0_ram).unwrap()).unwrap();
    if after_id.mtime != s0_id.mtime || after_id.mtime_nsec != s0_id.mtime_nsec {
        assert_eq!(
            restored
                .apply_ram_weave_manifest(&m_valid_s0, &store_a, opts_std)
                .unwrap(),
            0,
            "on-disk mtime/mtime_nsec change must invalidate ram weave ancestor"
        );
    }

    // Build a fresh manifest matching the current on-disk timestamp of s0_ram and write s1/ram.weave.
    let m_current_s0 = make_manifest(RamWeaveAncestor {
        path: s0_ram.clone(),
        dev: after_id.dev,
        ino: after_id.ino,
        len: after_id.len,
        mtime: after_id.mtime,
        mtime_nsec: after_id.mtime_nsec,
    });
    m_current_s0
        .write_to_file_with_sync(&snap1_a.join(RAM_WEAVE_FILE_NAME), false)
        .unwrap();

    // 4. Tenant isolation MUST disable cross-snapshot weave via apply_ram_weave_for_ram_path
    // (locks containment to s1/ only, rejecting sibling s0/ram.bin), while Standard accepts it
    // within store_a and explicit tenant-verified root works inside store_a.
    let restored_tenant =
        GuestMemory::map_private_file_with_options(RAM_BASE, &s1_ram, ram_size, opts_tenant)
            .unwrap();
    assert_eq!(
        restored_tenant
            .apply_ram_weave_for_ram_path(&s1_ram, opts_tenant)
            .unwrap(),
        0,
        "tenant isolation must block implicit cross-snapshot weave mapping"
    );
    restored_tenant.read_slice(RAM_BASE, &mut probe).unwrap();
    assert_eq!(probe, [0x22u8; 64]);

    // Explicitly verified tenant snapshot root allows contained ancestor s0/ram.bin,
    // while still rejecting out-of-root victim_ram.
    assert_eq!(
        restored_tenant
            .apply_ram_weave_manifest(&m_victim, &store_a, opts_tenant)
            .unwrap(),
        0
    );
    assert_eq!(
        restored_tenant
            .apply_ram_weave_for_ram_path_in_root(&s1_ram, &store_a, opts_tenant)
            .unwrap(),
        1
    );
    restored_tenant.read_slice(RAM_BASE, &mut probe).unwrap();
    assert_eq!(probe, [0x11u8; 64]);

    // Standard mode resolves store_a as trusted root and applies the valid sibling ancestor.
    let restored_std =
        GuestMemory::map_private_file_with_options(RAM_BASE, &s1_ram, ram_size, opts_std).unwrap();
    assert_eq!(
        restored_std
            .apply_ram_weave_for_ram_path(&s1_ram, opts_std)
            .unwrap(),
        1
    );
    restored_std.read_slice(RAM_BASE, &mut probe).unwrap();
    assert_eq!(probe, [0x11u8; 64]);

    // 5. Symlinked ram.weave itself MUST be rejected.
    let outside_weave = store_b.join("crafted.weave");
    m_current_s0
        .write_to_file_with_sync(&outside_weave, false)
        .unwrap();
    std::fs::remove_file(snap1_a.join(RAM_WEAVE_FILE_NAME)).unwrap();
    symlink(&outside_weave, snap1_a.join(RAM_WEAVE_FILE_NAME)).unwrap();
    let restored_sym_weave =
        GuestMemory::map_private_file_with_options(RAM_BASE, &s1_ram, ram_size, opts_std).unwrap();
    assert_eq!(
        restored_sym_weave
            .apply_ram_weave_for_ram_path(&s1_ram, opts_std)
            .unwrap(),
        0,
        "symlinked ram.weave must be rejected"
    );

    // 6. Legacy version-1 ram.weave (without mtime/mtime_nsec) MUST fail decode.
    let mut v1_raw = m_current_s0.encode().unwrap();
    v1_raw[8..12].copy_from_slice(&1u32.to_le_bytes());
    assert!(
        RamWeaveManifest::decode(&v1_raw, ram_size as u64).is_err(),
        "v1 ram.weave lacking mtime/mtime_nsec must be rejected"
    );

    let _ = page;
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn guest_memory_backing_kind_and_gpa_offset_translation() {
    let page = host_page_size();
    let ram_size = 8 * page;
    let anon = GuestMemory::allocate(RAM_BASE, ram_size).unwrap();
    assert_eq!(anon.backing_kind(), RamBackingKind::Anonymous);
    assert_eq!(anon.gpa_to_backing_offset(RAM_BASE, page).unwrap(), 0);
    assert_eq!(
        anon.gpa_to_backing_offset(RAM_BASE + (2 * page) as u64, page)
            .unwrap(),
        2 * page
    );
    assert!(anon
        .gpa_to_backing_offset(RAM_BASE - page as u64, page)
        .is_err());
    assert!(anon
        .gpa_to_backing_offset(RAM_BASE + ram_size as u64, page)
        .is_err());

    let dir = std::env::temp_dir().join(format!(
        "kido-ram-backing-kind-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let snap_path = dir.join("ram.bin");
    anon.write_slice(RAM_BASE + page as u64, &[0x5Au8; 64])
        .unwrap();
    anon.save_sparse(&snap_path).unwrap();

    let file_backed = GuestMemory::map_private_file(RAM_BASE, &snap_path, ram_size).unwrap();
    assert_eq!(file_backed.backing_kind(), RamBackingKind::FileBacked);

    anon.enable_dma_dirty_tracking();
    anon.mark_dma_dirty_gpa(RAM_BASE + (3 * page) as u64, page);
    let bm = anon.take_dma_dirty_bitmap();
    assert_ne!(bm[0] & (1u64 << 3), 0);

    #[cfg(target_os = "linux")]
    {
        let opts = MemoryMappingOptions::cold_boot(IsolationProfile::Standard);
        let shared = GuestMemory::try_allocate_shared_memfd(RAM_BASE, ram_size, opts).unwrap();
        assert_eq!(shared.backing_kind(), RamBackingKind::SharedMemfd);
        assert!(shared.shared_memfd_raw_fd().is_some());
        shared
            .write_slice(RAM_BASE + (2 * page) as u64, &[0xA5u8; 64])
            .unwrap();
        let out_path = dir.join("ram-shared-inc.bin");
        let _ = shared
            .save_snapshot_ram_stats(&out_path, Some((&snap_path, None)))
            .unwrap();
        let saved = std::fs::read(&out_path).unwrap();
        assert_eq!(&saved[2 * page..2 * page + 64], &[0xA5u8; 64]);
        assert_eq!(&saved[page..page + 64], &[0u8; 64]);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn thp_policy_parsing_and_env_resolution() {
    assert_eq!(ThpPolicy::parse("auto").unwrap(), ThpPolicy::Auto);
    assert_eq!(ThpPolicy::parse(" ALWAYS ").unwrap(), ThpPolicy::Always);
    assert_eq!(ThpPolicy::parse("Never").unwrap(), ThpPolicy::Never);
    assert!(ThpPolicy::parse("madvise").is_err());
    assert!(ThpPolicy::parse("").is_err());

    assert_eq!(ThpPolicy::resolve(None, None).unwrap(), ThpPolicy::Auto);
    assert_eq!(
        ThpPolicy::resolve(None, Some("  ")).unwrap(),
        ThpPolicy::Auto
    );
    assert_eq!(
        ThpPolicy::resolve(None, Some("always")).unwrap(),
        ThpPolicy::Always
    );
    assert_eq!(
        ThpPolicy::resolve(Some(ThpPolicy::Never), Some("always")).unwrap(),
        ThpPolicy::Never
    );
    assert!(ThpPolicy::resolve(None, Some("invalid")).is_err());
}

#[test]
fn linux_kernel_release_and_shmem_sysfs_parsers() {
    assert_eq!(parse_linux_kernel_release("6.6.89-cix"), Some((6, 6)));
    assert_eq!(
        parse_linux_kernel_release("6.18.65+rpt-rpi-2712\n"),
        Some((6, 18))
    );
    assert_eq!(parse_linux_kernel_release("7.0.11-arch1"), Some((7, 0)));
    assert_eq!(parse_linux_kernel_release("6.1-rc4"), Some((6, 1)));
    assert_eq!(parse_linux_kernel_release("not-a-kernel"), None);
    assert_eq!(parse_linux_kernel_release("6."), None);

    assert_eq!(
        parse_shmem_enabled_sysfs("always within_size [advise] never deny force\n"),
        ShmemThpMode::Advise
    );
    assert_eq!(
        parse_shmem_enabled_sysfs("always within_size advise [never] deny force"),
        ShmemThpMode::Never
    );
    assert_eq!(
        parse_shmem_enabled_sysfs("[always] within_size advise never deny force"),
        ShmemThpMode::Always
    );
    assert_eq!(
        parse_shmem_enabled_sysfs("always [within_size] advise never deny force"),
        ShmemThpMode::WithinSize
    );
    assert_eq!(
        parse_shmem_enabled_sysfs("always within_size advise never [deny] force"),
        ShmemThpMode::Deny
    );
    assert_eq!(
        parse_shmem_enabled_sysfs("always within_size advise never deny [force]"),
        ShmemThpMode::Force
    );
    assert_eq!(parse_shmem_enabled_sysfs("advise"), ShmemThpMode::Advise);
    assert_eq!(parse_shmem_enabled_sysfs(""), ShmemThpMode::Unavailable);
}

#[test]
fn shared_memfd_thp_decision_matrix_respects_kernel_page_size_and_isolation() {
    let safe_6_6_advise = HostThpEnv {
        host_page_size: 4096,
        kernel_version: Some((6, 6)),
        shmem_enabled: ShmemThpMode::Advise,
    };
    let safe_7_2_advise = HostThpEnv {
        host_page_size: 4096,
        kernel_version: Some((7, 2)),
        shmem_enabled: ShmemThpMode::Advise,
    };
    let safe_never = HostThpEnv {
        host_page_size: 4096,
        kernel_version: Some((6, 6)),
        shmem_enabled: ShmemThpMode::Never,
    };
    let safe_deny = HostThpEnv {
        host_page_size: 4096,
        kernel_version: Some((7, 2)),
        shmem_enabled: ShmemThpMode::Deny,
    };
    let old_kernel = HostThpEnv {
        host_page_size: 4096,
        kernel_version: Some((6, 5)),
        shmem_enabled: ShmemThpMode::Advise,
    };
    let bug_kernel_6_11 = HostThpEnv {
        host_page_size: 4096,
        kernel_version: Some((6, 11)),
        shmem_enabled: ShmemThpMode::Advise,
    };
    let bug_kernel_7_1 = HostThpEnv {
        host_page_size: 4096,
        kernel_version: Some((7, 1)),
        shmem_enabled: ShmemThpMode::Advise,
    };
    let host_16k = HostThpEnv {
        host_page_size: 16384,
        kernel_version: Some((7, 2)),
        shmem_enabled: ShmemThpMode::Advise,
    };
    let host_unavail = HostThpEnv {
        host_page_size: 4096,
        kernel_version: Some((7, 2)),
        shmem_enabled: ShmemThpMode::Unavailable,
    };

    let auto_opts = MemoryMappingOptions::cold_boot(IsolationProfile::Standard)
        .with_shared_memfd(true)
        .with_thp(ThpPolicy::Auto);
    let always_opts = MemoryMappingOptions::cold_boot(IsolationProfile::Standard)
        .with_shared_memfd(true)
        .with_thp(ThpPolicy::Always);
    let never_opts = MemoryMappingOptions::cold_boot(IsolationProfile::Standard)
        .with_shared_memfd(true)
        .with_thp(ThpPolicy::Never);
    let tenant_always = MemoryMappingOptions::cold_boot(IsolationProfile::Tenant)
        .with_shared_memfd(true)
        .with_thp(ThpPolicy::Always);

    // Safe 4K kernels (6.6..=6.10 and >= 7.2) with shmem_enabled=advise allow MADV_HUGEPAGE.
    for env in [&safe_6_6_advise, &safe_7_2_advise] {
        assert_eq!(
            decide_shared_memfd_thp(auto_opts, env),
            SharedMemfdThpDecision::Hugepage {
                host_shmem_never: false
            }
        );
        assert_eq!(
            decide_shared_memfd_thp(always_opts, env),
            SharedMemfdThpDecision::Hugepage {
                host_shmem_never: false
            }
        );
    }
    assert_eq!(
        decide_shared_memfd_thp(never_opts, &safe_7_2_advise),
        SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::PolicyNever)
    );
    assert_eq!(
        decide_shared_memfd_thp(tenant_always, &safe_7_2_advise),
        SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::HardenedIsolation)
    );
    assert!(!tenant_always.hugepages);

    assert_eq!(
        decide_shared_memfd_thp(auto_opts, &safe_never),
        SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::ShmemThpDisabled)
    );
    assert_eq!(
        decide_shared_memfd_thp(always_opts, &safe_never),
        SharedMemfdThpDecision::Hugepage {
            host_shmem_never: true
        }
    );

    // Kernels affected by Linux 6.11..=7.1 udmabuf folio scatterlist bug stay on MADV_NOHUGEPAGE.
    for env in [&bug_kernel_6_11, &bug_kernel_7_1] {
        assert_eq!(
            decide_shared_memfd_thp(auto_opts, env),
            SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::UdmabufShmemThpBugKernel)
        );
        assert_eq!(
            decide_shared_memfd_thp(always_opts, env),
            SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::UdmabufShmemThpBugKernel)
        );
    }

    assert_eq!(
        decide_shared_memfd_thp(always_opts, &old_kernel),
        SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::UnsupportedKernel)
    );
    assert_eq!(
        decide_shared_memfd_thp(always_opts, &host_16k),
        SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::Non4kHostPageSize)
    );
    assert_eq!(
        decide_shared_memfd_thp(always_opts, &safe_deny),
        SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::ShmemThpDenied)
    );
    assert_eq!(
        decide_shared_memfd_thp(always_opts, &host_unavail),
        SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::ShmemThpUnavailable)
    );
}

#[test]
fn preadv_and_pwritev_scatter_gather_coalescing_and_dma_dirty_tracking() {
    let page = host_page_size();
    let ram_size = 16 * page;
    let mem = GuestMemory::allocate(RAM_BASE, ram_size).unwrap();

    let path = std::env::temp_dir().join(format!(
        "kido-mem-iov-{}-{}.bin",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    file.set_len((8 * page) as u64).unwrap();

    // Populate 4 source segments: two contiguous (pages 1 and 2) + two disjoint (pages 4 and 7).
    let seg_a = vec![0x11u8; page];
    let seg_b = vec![0x22u8; page];
    let seg_c = vec![0x33u8; page];
    let seg_d = vec![0x44u8; page / 2];
    mem.write_slice(RAM_BASE + page as u64, &seg_a).unwrap();
    mem.write_slice(RAM_BASE + (2 * page) as u64, &seg_b)
        .unwrap();
    mem.write_slice(RAM_BASE + (4 * page) as u64, &seg_c)
        .unwrap();
    mem.write_slice(RAM_BASE + (7 * page) as u64, &seg_d)
        .unwrap();

    let write_segs = [
        (RAM_BASE + page as u64, page),
        (RAM_BASE + (2 * page) as u64, page),
        (RAM_BASE + (4 * page) as u64, 0),
        (RAM_BASE + (4 * page) as u64, page),
        (RAM_BASE + (7 * page) as u64, page / 2),
    ];
    let wrote = mem
        .pwritev_from_guest(&file, page as u64, &write_segs)
        .unwrap();
    assert_eq!(wrote, 3 * page + page / 2);

    // Read back into disjoint destination pages (9, 10 contiguous + 13 + 15) with DMA dirty tracking.
    mem.enable_dma_dirty_tracking();
    let _ = mem.take_dma_dirty_bitmap();
    let read_segs = [
        (RAM_BASE + (9 * page) as u64, page),
        (RAM_BASE + (10 * page) as u64, page),
        (RAM_BASE + (13 * page) as u64, page),
        (RAM_BASE + (15 * page) as u64, page / 2),
    ];
    let read = mem
        .preadv_into_guest(&file, page as u64, &read_segs)
        .unwrap();
    assert_eq!(read, 3 * page + page / 2);

    let bm = mem.take_dma_dirty_bitmap();
    for dirty_page in [9usize, 10, 13, 15] {
        assert_ne!(
            bm[dirty_page / 64] & (1u64 << (dirty_page % 64)),
            0,
            "page {dirty_page} must be marked DMA-dirty by preadv_into_guest"
        );
    }
    for clean_page in [0usize, 8, 11, 12, 14] {
        assert_eq!(
            bm[clean_page / 64] & (1u64 << (clean_page % 64)),
            0,
            "untouched page {clean_page} must remain clean"
        );
    }

    let mut out = vec![0u8; page];
    mem.read_slice(RAM_BASE + (9 * page) as u64, &mut out)
        .unwrap();
    assert_eq!(out, seg_a);
    mem.read_slice(RAM_BASE + (10 * page) as u64, &mut out)
        .unwrap();
    assert_eq!(out, seg_b);
    mem.read_slice(RAM_BASE + (13 * page) as u64, &mut out)
        .unwrap();
    assert_eq!(out, seg_c);
    let mut half = vec![0u8; page / 2];
    mem.read_slice(RAM_BASE + (15 * page) as u64, &mut half)
        .unwrap();
    assert_eq!(half, seg_d);

    // Out-of-bounds trailing segment must fail atomically before mutating earlier destination pages.
    mem.write_slice(RAM_BASE + (11 * page) as u64, &[0x99u8; 64])
        .unwrap();
    let bad_segs = [
        (RAM_BASE + (11 * page) as u64, page),
        (RAM_BASE + ram_size as u64, page),
    ];
    assert!(mem.preadv_into_guest(&file, page as u64, &bad_segs).is_err());
    assert!(mem
        .pwritev_from_guest(&file, page as u64, &bad_segs)
        .is_err());
    let mut check = [0u8; 64];
    mem.read_slice(RAM_BASE + (11 * page) as u64, &mut check)
        .unwrap();
    assert_eq!(check, [0x99u8; 64]);

    drop(file);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn guest_ram_allocation_aligns_hva_to_2mib_for_stage2_hugepages() {
    let mem = GuestMemory::allocate(RAM_BASE, 4 * 1024 * 1024).unwrap();
    let hva = mem.ptr.as_ptr() as usize;
    assert_eq!(
        hva % HUGE_PAGE_ALIGN_2M,
        0,
        "2 MiB-aligned GPA requires 2 MiB-aligned HVA for KVM Stage-2 block descriptors (got {hva:#x})"
    );
    mem.write_slice(RAM_BASE, &[0x5Au8; 4096]).unwrap();
    mem.write_slice(RAM_BASE + (4 * 1024 * 1024 - 4096), &[0xA5u8; 4096])
        .unwrap();
    let mut head = [0u8; 4096];
    let mut tail = [0u8; 4096];
    mem.read_slice(RAM_BASE, &mut head).unwrap();
    mem.read_slice(RAM_BASE + (4 * 1024 * 1024 - 4096), &mut tail)
        .unwrap();
    assert!(head.iter().all(|&b| b == 0x5A));
    assert!(tail.iter().all(|&b| b == 0xA5));

    // Pre-reserved warm slot holes must also be 2 MiB-aligned so MAP_FIXED restore keeps
    // 2 MiB Stage-2/EPT hugepage alignment.
    let reserved = ReservedMemory::reserve(RAM_BASE, 4 * 1024 * 1024).unwrap();
    assert_eq!((reserved.ptr.as_ptr() as usize) % HUGE_PAGE_ALIGN_2M, 0);
}
