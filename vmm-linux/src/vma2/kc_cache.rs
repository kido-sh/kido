//! Persistent disk cache for decompressed, resolved, and patched `vma2` kernelcache images.
//!
//! Caches the post-patch Mach-O kernelcache payload under `$XDG_CACHE_HOME/kido/vma2-kc/`
//! (or `$KIDO_HOME/cache/vma2-kc/`) keyed by a SHA-256 over the raw kernelcache, optional
//! shim/AuxKC inputs, host `CNTFRQ_EL0`, patch flags, guest profile, and executable
//! fingerprint. Reads fail closed on header/payload CRC-32C mismatch and fall back to fresh
//! decompression and patching.

use std::ffi::CString;
use std::fs::{self, DirBuilder, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kido_vmm::cow_io::{open_dir_nofollow, sha256_file, sha256_file_cached, write_all_at_retry};
use kido_vmm::crypto::{crc32c, sha256_hex, Sha256};

use crate::boot::GicVersion;

use super::adt::Vma2GuestProfile;
use super::isa_compat::IsaCompatPatchSummary;
use super::macho::MachoKernelInfo;

pub const KC_CACHE_HEADER_LEN: usize = 160;
const KC_CACHE_MAGIC: &[u8; 8] = b"KDOV2KC1";
const KC_CACHE_FORMAT_VERSION: u32 = 2;
const KC_CACHE_DOMAIN: &[u8] = b"KIDOVMA2-KCCACHE-V2\0";
const MAX_KC_CACHE_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;
const MIN_KC_CACHE_PAYLOAD_BYTES: u64 = 4096;
const MAX_KC_CACHE_ENTRIES: usize = 8;

const FLAG_HAS_ISA_COMPAT_SUMMARY: u32 = 1 << 0;

static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedKcMeta {
    pub kc_info: MachoKernelInfo,
    pub kc_payload_len: u64,
    pub effective_cntfrq_hz: u64,
    pub payload_crc32c: u32,
    pub isa_compat_summary: Option<IsaCompatPatchSummary>,
}

pub struct CachedKcHandle {
    pub file: File,
    pub path: PathBuf,
    pub meta: CachedKcMeta,
}

pub struct KcCacheKeyInput<'a> {
    pub kernel_path: &'a Path,
    pub el1_shim_path: Option<&'a Path>,
    pub auxkc_path: Option<&'a Path>,
    pub host_cntfrq_hz: u64,
    pub gic_version: GicVersion,
    pub apply_kvm_patches: bool,
    pub full_os_patches: bool,
    pub isa_compat: bool,
    pub guest_profile: Vma2GuestProfile,
}

fn parse_safe_abs_env_dir(val: &std::ffi::OsStr) -> Option<PathBuf> {
    if val.is_empty() {
        return None;
    }
    let p = PathBuf::from(val);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    Some(p)
}

pub fn kc_cache_dir() -> Option<PathBuf> {
    if let Ok(v) = std::env::var("KIDO_VMA2_KC_CACHE") {
        let t = v.trim();
        if t == "0" || t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("off") {
            return None;
        }
    }
    if let Some(kh) = std::env::var_os("KIDO_HOME") {
        if let Some(base) = parse_safe_abs_env_dir(&kh) {
            return Some(base.join("cache").join("vma2-kc"));
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        if let Some(base) = parse_safe_abs_env_dir(&xdg) {
            return Some(base.join("kido").join("vma2-kc"));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if let Some(base) = parse_safe_abs_env_dir(&home) {
            return Some(base.join(".cache").join("kido").join("vma2-kc"));
        }
    }
    if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR") {
        if let Some(base) = parse_safe_abs_env_dir(&rt) {
            return Some(base.join("kido").join("vma2-kc"));
        }
    }
    None
}

fn open_verified_cache_dir(dir: &Path) -> Option<File> {
    let df = File::from(open_dir_nofollow(dir, "vma2 kc cache dir").ok()?);
    let meta = df.metadata().ok()?;
    if !meta.is_dir() {
        return None;
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid || (meta.mode() & 0o022) != 0 {
        return None;
    }
    Some(df)
}

fn hash_optional_file(h: &mut Sha256, path: Option<&Path>) -> Option<()> {
    match path {
        Some(p) => {
            let f = File::open(p).ok()?;
            let digest = sha256_file(&f).ok()?;
            h.update(&[1u8]);
            h.update(&digest);
        }
        None => {
            h.update(&[0u8]);
        }
    }
    Some(())
}

pub fn compute_kc_cache_key(input: &KcCacheKeyInput<'_>) -> Option<String> {
    let kc_file = File::open(input.kernel_path).ok()?;
    let kc_sha = sha256_file_cached(&kc_file, true).ok()?;

    let mut h = Sha256::new();
    h.update(KC_CACHE_DOMAIN);
    h.update(&KC_CACHE_FORMAT_VERSION.to_le_bytes());
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update(&[0u8]);

    // Mix running binary metadata so any VMM rebuild invalidates cached patches automatically.
    if let Ok(exe_meta) = std::env::current_exe().and_then(fs::metadata) {
        h.update(&[1u8]);
        h.update(&exe_meta.len().to_le_bytes());
        h.update(&exe_meta.mtime().to_le_bytes());
        h.update(&exe_meta.mtime_nsec().to_le_bytes());
    } else {
        h.update(&[0u8]);
    }

    h.update(&kc_sha);
    hash_optional_file(&mut h, input.el1_shim_path)?;
    hash_optional_file(&mut h, input.auxkc_path)?;

    h.update(&input.host_cntfrq_hz.to_le_bytes());
    let gic_byte = match input.gic_version {
        GicVersion::V2 => 2u8,
        GicVersion::V3 => 3u8,
    };
    h.update(&[gic_byte]);
    let patch_flags = u8::from(input.apply_kvm_patches)
        | (u8::from(input.full_os_patches) << 1)
        | (u8::from(input.isa_compat) << 2);
    h.update(&[patch_flags]);
    let profile_byte = match input.guest_profile {
        Vma2GuestProfile::Stock => 0u8,
        Vma2GuestProfile::DevFast => 1u8,
    };
    h.update(&[profile_byte]);

    Some(sha256_hex(&h.finalize()))
}

fn encode_header(meta: &CachedKcMeta) -> [u8; KC_CACHE_HEADER_LEN] {
    let mut hdr = [0u8; KC_CACHE_HEADER_LEN];
    let mut flags = 0u32;
    if meta.isa_compat_summary.is_some() {
        flags |= FLAG_HAS_ISA_COMPAT_SUMMARY;
    }
    hdr[0..8].copy_from_slice(KC_CACHE_MAGIC);
    hdr[8..12].copy_from_slice(&KC_CACHE_FORMAT_VERSION.to_le_bytes());
    hdr[12..16].copy_from_slice(&flags.to_le_bytes());
    hdr[16..24].copy_from_slice(&meta.kc_info.virt_base.to_le_bytes());
    hdr[24..32].copy_from_slice(&meta.kc_info.entry_va.to_le_bytes());
    hdr[32..40].copy_from_slice(&meta.kc_info.virt_span.to_le_bytes());
    hdr[40..48].copy_from_slice(&meta.kc_payload_len.to_le_bytes());
    hdr[48..56].copy_from_slice(&meta.effective_cntfrq_hz.to_le_bytes());
    if let Some(compat) = meta.isa_compat_summary {
        hdr[56..64].copy_from_slice(&compat.text_exec_rewritten.to_le_bytes());
        hdr[64..72].copy_from_slice(&(compat.shim_support_bytes as u64).to_le_bytes());
        hdr[72..80].copy_from_slice(&(compat.verified_sites as u64).to_le_bytes());
        hdr[80..84].copy_from_slice(&u32::from(compat.gicv2_hooks_applied).to_le_bytes());
    }
    hdr[84..88].copy_from_slice(&meta.payload_crc32c.to_le_bytes());
    let hcrc = crc32c(&hdr[..156]);
    hdr[156..160].copy_from_slice(&hcrc.to_le_bytes());
    hdr
}

fn decode_header(hdr: &[u8; KC_CACHE_HEADER_LEN], file_len: u64) -> Option<CachedKcMeta> {
    if &hdr[0..8] != KC_CACHE_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(hdr[8..12].try_into().ok()?);
    if version != KC_CACHE_FORMAT_VERSION {
        return None;
    }
    let stored_hcrc = u32::from_le_bytes(hdr[156..160].try_into().ok()?);
    if stored_hcrc != crc32c(&hdr[..156]) {
        return None;
    }
    let flags = u32::from_le_bytes(hdr[12..16].try_into().ok()?);
    if (flags & !FLAG_HAS_ISA_COMPAT_SUMMARY) != 0 {
        return None;
    }
    let virt_base = u64::from_le_bytes(hdr[16..24].try_into().ok()?);
    let entry_va = u64::from_le_bytes(hdr[24..32].try_into().ok()?);
    let virt_span = u64::from_le_bytes(hdr[32..40].try_into().ok()?);
    let kc_payload_len = u64::from_le_bytes(hdr[40..48].try_into().ok()?);
    let effective_cntfrq_hz = u64::from_le_bytes(hdr[48..56].try_into().ok()?);
    if !(MIN_KC_CACHE_PAYLOAD_BYTES..=MAX_KC_CACHE_PAYLOAD_BYTES).contains(&kc_payload_len) {
        return None;
    }
    if file_len != (KC_CACHE_HEADER_LEN as u64).checked_add(kc_payload_len)? {
        return None;
    }
    if entry_va < virt_base || entry_va.saturating_sub(virt_base) >= kc_payload_len.max(virt_span) {
        return None;
    }

    let isa_compat_summary = if (flags & FLAG_HAS_ISA_COMPAT_SUMMARY) != 0 {
        let gic_raw = u32::from_le_bytes(hdr[80..84].try_into().ok()?);
        if gic_raw > 1 {
            return None;
        }
        Some(IsaCompatPatchSummary {
            text_exec_rewritten: u64::from_le_bytes(hdr[56..64].try_into().ok()?),
            shim_support_bytes: usize::try_from(u64::from_le_bytes(hdr[64..72].try_into().ok()?))
                .ok()?,
            verified_sites: usize::try_from(u64::from_le_bytes(hdr[72..80].try_into().ok()?))
                .ok()?,
            gicv2_hooks_applied: gic_raw != 0,
        })
    } else {
        None
    };

    let payload_crc32c = u32::from_le_bytes(hdr[84..88].try_into().ok()?);

    Some(CachedKcMeta {
        kc_info: MachoKernelInfo {
            virt_base,
            entry_va,
            virt_span,
        },
        kc_payload_len,
        effective_cntfrq_hz,
        payload_crc32c,
        isa_compat_summary,
    })
}

pub fn try_open_cached_kc(dir: &Path, key_hex: &str) -> Option<CachedKcHandle> {
    let dir_file = open_verified_cache_dir(dir)?;
    let fname = format!("{key_hex}.kc");
    let c_name = CString::new(fname.as_bytes()).ok()?;
    let raw_fd = unsafe {
        libc::openat(
            dir_file.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        return None;
    }
    let file = unsafe { File::from_raw_fd(raw_fd) };
    let st = file.metadata().ok()?;
    if !st.is_file() || st.uid() != unsafe { libc::geteuid() } || (st.mode() & 0o022) != 0 {
        return None;
    }
    let mut hdr = [0u8; KC_CACHE_HEADER_LEN];
    let mut done = 0usize;
    while done < hdr.len() {
        match file.read_at(&mut hdr[done..], done as u64) {
            Ok(0) => return None,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let meta = decode_header(&hdr, st.len())?;
    Some(CachedKcHandle {
        file,
        path: dir.join(fname),
        meta,
    })
}

pub fn store_cached_kc(dir: &Path, key_hex: &str, meta: &CachedKcMeta, payload: &[u8]) {
    if !dir.is_absolute() || dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return;
    }
    if payload.len() as u64 != meta.kc_payload_len
        || payload.len() < MIN_KC_CACHE_PAYLOAD_BYTES as usize
        || (payload.len() as u64) > MAX_KC_CACHE_PAYLOAD_BYTES
    {
        return;
    }
    if let Ok(m) = fs::symlink_metadata(dir) {
        if m.file_type().is_symlink() || !m.is_dir() {
            return;
        }
    } else if DirBuilder::new().recursive(true).mode(0o700).create(dir).is_err() {
        return;
    }
    let Some(dir_file) = open_verified_cache_dir(dir) else {
        return;
    };

    let final_name = format!("{key_hex}.kc");
    let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{key_hex}.tmp.{}.{seq}", std::process::id());
    let (Ok(c_final), Ok(c_tmp)) = (
        CString::new(final_name.as_bytes()),
        CString::new(tmp_name.as_bytes()),
    ) else {
        return;
    };
    let raw_fd = unsafe {
        libc::openat(
            dir_file.as_raw_fd(),
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        return;
    }
    let f = unsafe { File::from_raw_fd(raw_fd) };
    let hdr = encode_header(meta);
    let wrote = write_all_at_retry(&f, &hdr, 0).is_ok()
        && write_all_at_retry(&f, payload, KC_CACHE_HEADER_LEN as u64).is_ok();
    drop(f);
    if wrote {
        let rc = unsafe {
            libc::renameat(
                dir_file.as_raw_fd(),
                c_tmp.as_ptr(),
                dir_file.as_raw_fd(),
                c_final.as_ptr(),
            )
        };
        if rc == 0 {
            prune_cache_dir(dir, dir_file.as_raw_fd(), &final_name, MAX_KC_CACHE_ENTRIES);
            return;
        }
    }
    unsafe {
        libc::unlinkat(dir_file.as_raw_fd(), c_tmp.as_ptr(), 0);
    }
}

fn prune_cache_dir(dir: &Path, dir_fd: libc::c_int, keep_name: &str, max_entries: usize) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(i64, i64, String)> = Vec::new();
    for entry in rd.flatten() {
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if !name.ends_with(".kc") || name.starts_with('.') {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                entries.push((meta.mtime(), meta.mtime_nsec(), name.to_string()));
            }
        }
    }
    if entries.len() <= max_entries {
        return;
    }
    entries.sort_by_key(|(s, ns, _)| (*s, *ns));
    let mut excess = entries.len() - max_entries;
    for (_, _, name) in entries {
        if excess == 0 {
            break;
        }
        if name == keep_name {
            continue;
        }
        if let Ok(c_name) = CString::new(name.as_bytes()) {
            unsafe {
                libc::unlinkat(dir_fd, c_name.as_ptr(), 0);
            }
            excess -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "kido-vma2-kccache-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p
    }

    #[test]
    fn kc_cache_roundtrip_corruption_rejection_and_bounded_pruning() {
        let dir = unique_tmp_dir("roundtrip");
        let payload = vec![0xA5u8; 64 * 1024];
        let meta = CachedKcMeta {
            kc_info: MachoKernelInfo {
                virt_base: 0xffff_fe00_0700_4000,
                entry_va: 0xffff_fe00_0700_5000,
                virt_span: payload.len() as u64,
            },
            kc_payload_len: payload.len() as u64,
            effective_cntfrq_hz: 24_000_000,
            payload_crc32c: crc32c(&payload),
            isa_compat_summary: Some(IsaCompatPatchSummary {
                text_exec_rewritten: 123,
                shim_support_bytes: 256,
                gicv2_hooks_applied: true,
                verified_sites: 25,
            }),
        };

        let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        store_cached_kc(&dir, key, &meta, &payload);
        let hit = try_open_cached_kc(&dir, key).expect("cache hit expected");
        assert_eq!(hit.meta, meta);

        // Corrupt a header byte -> decode must fail closed.
        let mut raw = fs::read(&hit.path).unwrap();
        raw[20] ^= 0xff;
        fs::write(&hit.path, &raw).unwrap();
        assert!(try_open_cached_kc(&dir, key).is_none());

        // Restore valid file and verify bounded eviction keeps <= MAX_KC_CACHE_ENTRIES.
        store_cached_kc(&dir, key, &meta, &payload);
        for i in 0..(MAX_KC_CACHE_ENTRIES + 4) {
            let k = format!("{i:064x}");
            store_cached_kc(&dir, &k, &meta, &payload);
        }
        let kc_count = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_str().is_some_and(|s| s.ends_with(".kc")))
            .count();
        assert!(
            kc_count <= MAX_KC_CACHE_ENTRIES,
            "expected <= {MAX_KC_CACHE_ENTRIES} cached entries, got {kc_count}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kc_cache_key_changes_with_profile_cntfrq_and_inputs() {
        let dir = unique_tmp_dir("key");
        let kc = dir.join("kc.bin");
        let auxkc = dir.join("drv.auxkc");
        fs::write(&kc, vec![0x11u8; 8192]).unwrap();
        fs::write(&auxkc, vec![0x22u8; 4096]).unwrap();

        let base_in = KcCacheKeyInput {
            kernel_path: &kc,
            el1_shim_path: None,
            auxkc_path: Some(&auxkc),
            host_cntfrq_hz: 1_000_000_000,
            gic_version: GicVersion::V3,
            apply_kvm_patches: true,
            full_os_patches: true,
            isa_compat: false,
            guest_profile: Vma2GuestProfile::Stock,
        };
        let k_stock = compute_kc_cache_key(&base_in).unwrap();
        let k_devfast = compute_kc_cache_key(&KcCacheKeyInput {
            guest_profile: Vma2GuestProfile::DevFast,
            ..base_in
        })
        .unwrap();
        let k_54mhz = compute_kc_cache_key(&KcCacheKeyInput {
            host_cntfrq_hz: 54_000_000,
            ..base_in
        })
        .unwrap();
        let k_isa_compat = compute_kc_cache_key(&KcCacheKeyInput {
            isa_compat: true,
            ..base_in
        })
        .unwrap();
        let k_noaux = compute_kc_cache_key(&KcCacheKeyInput {
            auxkc_path: None,
            ..base_in
        })
        .unwrap();

        assert_ne!(k_stock, k_devfast);
        assert_ne!(k_stock, k_54mhz);
        assert_ne!(k_stock, k_isa_compat);
        assert_ne!(k_stock, k_noaux);

        let _ = fs::remove_dir_all(&dir);
    }
}
