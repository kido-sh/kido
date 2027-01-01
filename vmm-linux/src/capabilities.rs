#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::sync::OnceLock;

static CACHED_CAPS: OnceLock<VmmCapabilities> = OnceLock::new();

/// Compiled and runtime capability inventory reported by `kido-vmm --capabilities --json`
/// and the `CAPS` control socket RPC so orchestrators never need version-string parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmmCapabilities {
    pub version: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub backend: &'static str,
    pub host_page_size: u32,
    pub apple_vma2: bool,
    pub gpu_kmst: bool,
    pub cow3: bool,
    pub snapshot_fast: bool,
    pub snapshot_stats: bool,
    pub snapshot_timed: bool,
    pub slot_wait: bool,
    pub display_web: bool,
    pub display_kms: bool,
    pub power_profile: bool,
    pub thp_control: bool,
    pub control_fd: bool,
    pub ready_fd: bool,
    pub live_migration: bool,
    pub landlock: bool,
    pub seccomp: bool,
    pub vsock: bool,
    pub kvm_available: bool,
    pub udmabuf_available: bool,
    pub pagemap_available: bool,
    pub cgroup2_favordynmods: bool,
    pub hvf_tso: bool,
    pub hvf_ipa_granule_4k: bool,
    pub hvf_vcpu_invalidate_tlb: bool,
}

pub fn current_host_page_size() -> u32 {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps >= 4096 && ps <= u32::MAX as libc::c_long && (ps as u32).is_power_of_two() {
        ps as u32
    } else {
        4096
    }
}

#[cfg(target_os = "linux")]
fn path_accessible(path: &str, mode: libc::c_int) -> bool {
    let Ok(c_path) = CString::new(path) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), mode) == 0 }
}

/// Parses Linux `/proc/self/mountinfo` and returns `true` when an active `cgroup2`
/// mount exposes the `favordynmods` option.
pub fn parse_mountinfo_favordynmods(content: &str) -> bool {
    for line in content.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut right_fields = right.split_whitespace();
        if right_fields.next() != Some("cgroup2") {
            continue;
        }
        let _source = right_fields.next();
        let super_opts = right_fields.next().unwrap_or("");
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        if left_fields.len() < 6 {
            continue;
        }
        let mount_point = left_fields[4];
        if !mount_point.starts_with('/') || mount_point.bytes().any(|b| b.is_ascii_control()) {
            continue;
        }
        let mount_opts = left_fields[5];
        if super_opts.split(',').any(|t| t == "favordynmods")
            || mount_opts.split(',').any(|t| t == "favordynmods")
        {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn detect_cgroup2_favordynmods() -> bool {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|s| parse_mountinfo_favordynmods(&s))
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn detect_cgroup2_favordynmods() -> bool {
    false
}

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
fn resolve_hv_support_status(
    sysctl_res: Result<u32, i32>,
    fallback_max_vcpus: impl FnOnce() -> Option<u32>,
) -> bool {
    match sysctl_res {
        Ok(val) => val != 0,
        Err(err) if err == libc::EPERM || err == libc::EACCES => {
            fallback_max_vcpus().is_some_and(|n| n > 0)
        }
        Err(_) => false,
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct DlHandle(*mut libc::c_void);

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl Drop for DlHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                libc::dlclose(self.0);
            }
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn detect_hvf_features() -> (bool, bool, bool) {
    let handle = DlHandle(unsafe {
        libc::dlopen(
            c"/System/Library/Frameworks/Hypervisor.framework/Hypervisor".as_ptr(),
            libc::RTLD_LAZY,
        )
    });
    if handle.0.is_null() {
        return (false, false, false);
    }
    let sym = |name: &std::ffi::CStr| -> *mut libc::c_void {
        unsafe { libc::dlsym(handle.0, name.as_ptr()) }
    };
    let has_sym = |name: &std::ffi::CStr| -> bool { !sym(name).is_null() };

    let mut hv_supported: u32 = 0;
    let mut len = std::mem::size_of::<u32>();
    let sysctl_res = if unsafe {
        libc::sysctlbyname(
            c"kern.hv_support".as_ptr(),
            (&mut hv_supported as *mut u32).cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } == 0
    {
        Ok(hv_supported)
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(0))
    };

    let hv_ok = resolve_hv_support_status(sysctl_res, || {
        let p = sym(c"hv_vm_get_max_vcpu_count");
        if p.is_null() {
            return None;
        }
        type FnMaxVcpus = unsafe extern "C" fn(*mut u32) -> i32;
        let f: FnMaxVcpus = unsafe { std::mem::transmute(p) };
        let mut count = 0u32;
        if unsafe { f(&mut count) } == 0 {
            Some(count)
        } else {
            None
        }
    });
    // hv_gic_create and HV_SYS_REG_ACTLR_EL1 (EnTSO) were both introduced in macOS 15.0.
    let hvf_tso = hv_ok && has_sym(c"hv_gic_create");
    let hvf_ipa_4k = hv_ok && has_sym(c"hv_vm_config_set_ipa_granule");
    let hvf_tlbi = hv_ok && has_sym(c"hv_vcpu_invalidate_tlb");
    (hvf_tso, hvf_ipa_4k, hvf_tlbi)
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn detect_hvf_features() -> (bool, bool, bool) {
    (false, false, false)
}

pub fn probe() -> VmmCapabilities {
    let backend = if cfg!(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )) {
        "kvm"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "hvf"
    } else {
        "none"
    };

    let has_vmm_backend = backend != "none";
    let is_arm64_vmm = cfg!(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "macos")
    ));
    let is_linux_arm64 = cfg!(all(target_os = "linux", target_arch = "aarch64"));
    let is_linux_kvm = cfg!(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ));

    #[cfg(target_os = "linux")]
    let (kvm_available, udmabuf_available, pagemap_available) = (
        path_accessible("/dev/kvm", libc::R_OK | libc::W_OK),
        path_accessible("/dev/udmabuf", libc::R_OK | libc::W_OK),
        path_accessible("/proc/self/pagemap", libc::R_OK),
    );
    #[cfg(not(target_os = "linux"))]
    let (kvm_available, udmabuf_available, pagemap_available) = (false, false, false);

    let (hvf_tso, hvf_ipa_granule_4k, hvf_vcpu_invalidate_tlb) = detect_hvf_features();

    VmmCapabilities {
        version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        backend,
        host_page_size: current_host_page_size(),
        apple_vma2: is_arm64_vmm,
        gpu_kmst: is_arm64_vmm,
        cow3: true,
        snapshot_fast: has_vmm_backend,
        snapshot_stats: has_vmm_backend,
        snapshot_timed: has_vmm_backend,
        slot_wait: has_vmm_backend,
        display_web: is_arm64_vmm,
        display_kms: is_linux_arm64,
        power_profile: cfg!(any(target_os = "linux", target_os = "macos")),
        thp_control: cfg!(target_os = "linux"),
        control_fd: true,
        ready_fd: true,
        live_migration: is_linux_kvm,
        landlock: cfg!(target_os = "linux"),
        seccomp: cfg!(target_os = "linux"),
        vsock: cfg!(target_os = "linux"),
        kvm_available,
        udmabuf_available,
        pagemap_available,
        cgroup2_favordynmods: detect_cgroup2_favordynmods(),
        hvf_tso,
        hvf_ipa_granule_4k,
        hvf_vcpu_invalidate_tlb,
    }
}

/// Probes and caches host capabilities once (intended to be called before Landlock
/// confinement so `/dev/kvm`, `/dev/udmabuf`, `/proc/self/pagemap`, and `/proc/self/mountinfo`
/// checks reflect the real host environment when later queried via the `CAPS` RPC).
pub fn init_cached() -> &'static VmmCapabilities {
    CACHED_CAPS.get_or_init(probe)
}

/// Returns the cached pre-confinement capability snapshot, probing lazily if not initialized yet.
pub fn cached() -> &'static VmmCapabilities {
    CACHED_CAPS.get_or_init(probe)
}

pub fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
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

impl VmmCapabilities {
    /// Formats a compact single-line JSON document suitable for `--capabilities --json`
    /// and the `CAPS` control socket RPC.
    pub fn to_json(&self) -> String {
        let mut out = format!(
            concat!(
                "{{",
                "\"version\":{},\"os\":{},\"arch\":{},\"backend\":{},",
                "\"host_page_size\":{},"
            ),
            json_escape(self.version),
            json_escape(self.os),
            json_escape(self.arch),
            json_escape(self.backend),
            self.host_page_size,
        );
        out.push_str(&format!("\"apple_vma2\":{},", self.apple_vma2));
        out.push_str(&format!(
            concat!(
                "\"gpu_kmst\":{},\"cow3\":{},",
                "\"snapshot_fast\":{},\"snapshot_stats\":{},\"snapshot_timed\":{},",
                "\"slot_wait\":{},"
            ),
            self.gpu_kmst,
            self.cow3,
            self.snapshot_fast,
            self.snapshot_stats,
            self.snapshot_timed,
            self.slot_wait,
        ));
        out.push_str(&format!(
            concat!(
                "\"display_web\":{},\"display_kms\":{},",
                "\"power_profile\":{},\"thp_control\":{},",
                "\"control_fd\":{},\"ready_fd\":{},\"live_migration\":{},",
                "\"landlock\":{},\"seccomp\":{},\"vsock\":{},",
                "\"kvm_available\":{},\"udmabuf_available\":{},",
                "\"pagemap_available\":{},\"cgroup2_favordynmods\":{},",
                "\"hvf_tso\":{},\"hvf_ipa_granule_4k\":{},\"hvf_vcpu_invalidate_tlb\":{}",
                "}}"
            ),
            self.display_web,
            self.display_kms,
            self.power_profile,
            self.thp_control,
            self.control_fd,
            self.ready_fd,
            self.live_migration,
            self.landlock,
            self.seccomp,
            self.vsock,
            self.kvm_available,
            self.udmabuf_available,
            self.pagemap_available,
            self.cgroup2_favordynmods,
            self.hvf_tso,
            self.hvf_ipa_granule_4k,
            self.hvf_vcpu_invalidate_tlb,
        ));
        out
    }

    pub fn to_text(&self) -> String {
        let mut out = format!(
            "version={}\nos={}\narch={}\nbackend={}\nhost_page_size={}\n",
            self.version, self.os, self.arch, self.backend, self.host_page_size,
        );
        out.push_str(&format!("apple_vma2={}\n", self.apple_vma2));
        out.push_str(&format!(
            "gpu_kmst={}\ncow3={}\nsnapshot_fast={}\nsnapshot_stats={}\nsnapshot_timed={}\nslot_wait={}\n",
            self.gpu_kmst,
            self.cow3,
            self.snapshot_fast,
            self.snapshot_stats,
            self.snapshot_timed,
            self.slot_wait,
        ));
        out.push_str(&format!(
            concat!(
                "display_web={}\ndisplay_kms={}\npower_profile={}\nthp_control={}\n",
                "control_fd={}\nready_fd={}\nlive_migration={}\nlandlock={}\n",
                "seccomp={}\nvsock={}\nkvm_available={}\nudmabuf_available={}\n",
                "pagemap_available={}\ncgroup2_favordynmods={}\n",
                "hvf_tso={}\nhvf_ipa_granule_4k={}\nhvf_vcpu_invalidate_tlb={}"
            ),
            self.display_web,
            self.display_kms,
            self.power_profile,
            self.thp_control,
            self.control_fd,
            self.ready_fd,
            self.live_migration,
            self.landlock,
            self.seccomp,
            self.vsock,
            self.kvm_available,
            self.udmabuf_available,
            self.pagemap_available,
            self.cgroup2_favordynmods,
            self.hvf_tso,
            self.hvf_ipa_granule_4k,
            self.hvf_vcpu_invalidate_tlb,
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_produces_valid_compact_json() {
        let caps = probe();
        assert!(!caps.version.is_empty());
        assert!(caps.host_page_size >= 4096 && caps.host_page_size.is_power_of_two());
        assert!(caps.cow3);
        assert!(caps.control_fd);
        assert!(caps.ready_fd);

        let json = caps.to_json();
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(!json.contains('\n') && !json.contains('\r'));
        assert!(json.is_ascii());
        for key in [
            "\"version\":",
            "\"arch\":",
            "\"host_page_size\":",
            "\"apple_vma2\":",
            "\"gpu_kmst\":",
            "\"cow3\":",
            "\"snapshot_fast\":",
            "\"snapshot_stats\":",
            "\"snapshot_timed\":",
            "\"slot_wait\":",
            "\"display_web\":",
            "\"power_profile\":",
            "\"thp_control\":",
            "\"cgroup2_favordynmods\":",
            "\"hvf_tso\":",
            "\"hvf_ipa_granule_4k\":",
            "\"hvf_vcpu_invalidate_tlb\":",
        ] {
            assert!(json.contains(key), "missing key {key} in {json}");
        }
        assert!(caps.to_text().contains("cow3=true"));
    }

    #[test]
    fn mountinfo_favordynmods_parser_handles_variants() {
        let yes = "28 21 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot,favordynmods\n";
        assert!(parse_mountinfo_favordynmods(yes));

        let no = "28 21 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw,nsdelegate\n";
        assert!(!parse_mountinfo_favordynmods(no));

        let other_fs = "28 21 0:26 / /tmp rw,favordynmods - tmpfs tmpfs rw,favordynmods\n";
        assert!(!parse_mountinfo_favordynmods(other_fs));

        assert!(!parse_mountinfo_favordynmods(""));
    }

    #[test]
    fn json_escape_handles_special_chars() {
        assert_eq!(json_escape("a\"b\\c\n\x01"), "\"a\\\"b\\\\c\\n\\u0001\"");
    }

    #[test]
    fn hv_support_status_handles_eperm_fallback_and_explicit_zero() {
        let mut fallback_called = false;
        assert!(resolve_hv_support_status(Ok(1), || {
            fallback_called = true;
            None
        }));
        assert!(!fallback_called);

        assert!(!resolve_hv_support_status(Ok(0), || {
            fallback_called = true;
            Some(8)
        }));
        assert!(
            !fallback_called,
            "explicit kern.hv_support=0 must not invoke fallback"
        );

        assert!(resolve_hv_support_status(Err(libc::EPERM), || Some(8)));
        assert!(!resolve_hv_support_status(Err(libc::EPERM), || Some(0)));
        assert!(!resolve_hv_support_status(Err(libc::EPERM), || None));
        assert!(resolve_hv_support_status(Err(libc::EACCES), || Some(4)));
        assert!(!resolve_hv_support_status(Err(libc::EACCES), || None));
        assert!(!resolve_hv_support_status(Err(libc::ENOENT), || Some(8)));

        // Repeated probe() calls must keep loader handle refcounts balanced and return consistent results.
        let first = probe();
        for _ in 0..8 {
            assert_eq!(probe(), first);
        }
    }
}
