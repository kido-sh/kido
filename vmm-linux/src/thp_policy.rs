//! Shared Linux transparent hugepage (THP) shmem policy helpers used by both
//! `power_profile` (RAII `shmem_enabled=advise` promotion) and `memory`
//! (`SharedMemfd` `MADV_HUGEPAGE` gating).

/// Minimum supported host page size (`4 KiB`) required for Linux 2 MiB shmem THP.
pub const MIN_HOST_PAGE_SIZE: usize = 4096;

/// Minimum Linux kernel `(major, minor)` considered safe for shmem THP + `udmabuf` folios.
pub const MIN_UDMABUF_SHMEM_THP_KERNEL: (u32, u32) = (6, 6);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShmemThpMode {
    Always,
    WithinSize,
    Advise,
    Never,
    Deny,
    Force,
    Unavailable,
}

impl ShmemThpMode {
    #[allow(dead_code)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::WithinSize => "within_size",
            Self::Advise => "advise",
            Self::Never => "never",
            Self::Deny => "deny",
            Self::Force => "force",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Parses `/sys/kernel/mm/transparent_hugepage/shmem_enabled` (for example
/// `"always within_size [advise] never deny force"`).
pub fn parse_shmem_enabled_sysfs(raw: &str) -> ShmemThpMode {
    let selected = raw
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        .or_else(|| {
            let mut it = raw.split_whitespace();
            let first = it.next()?;
            if it.next().is_none() {
                Some(first)
            } else {
                None
            }
        });
    match selected {
        Some("always") => ShmemThpMode::Always,
        Some("within_size") => ShmemThpMode::WithinSize,
        Some("advise") => ShmemThpMode::Advise,
        Some("never") => ShmemThpMode::Never,
        Some("deny") => ShmemThpMode::Deny,
        Some("force") => ShmemThpMode::Force,
        _ => ShmemThpMode::Unavailable,
    }
}

/// Parses a Linux kernel release string (for example `"6.18.65+rpt-rpi-2712"`)
/// into `(major, minor)`.
pub fn parse_linux_kernel_release(raw: &str) -> Option<(u32, u32)> {
    let mut parts = raw.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if minor_digits.is_empty() {
        return None;
    }
    let minor = minor_digits.parse::<u32>().ok()?;
    Some((major, minor))
}

/// Returns true for Linux kernel releases affected by the `udmabuf` 2 MiB shmem
/// THP folio scatterlist bug (`6.11..=7.1`, fixed in 7.2 commit `5bf888673e0d`).
pub const fn is_udmabuf_shmem_thp_bug_kernel(version: (u32, u32)) -> bool {
    let (major, minor) = version;
    (major == 6 && minor >= 11) || (major == 7 && minor <= 1)
}

/// Probes the active host page size in bytes.
pub fn probe_host_page_size() -> usize {
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if raw > 0 {
        raw as usize
    } else {
        MIN_HOST_PAGE_SIZE
    }
}

/// Probes the running Linux kernel `(major, minor)` from `/proc/sys/kernel/osrelease`.
pub fn probe_host_kernel_version() -> Option<(u32, u32)> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .and_then(|s| parse_linux_kernel_release(&s))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}
