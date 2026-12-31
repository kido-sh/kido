//! Host power-profile management (`--power-profile auto|performance`) for `kido-vmm`.
//!
//! When `PowerProfile::Auto` (the default) is selected, activation is a strict no-op that
//! performs zero host mutations and zero syscalls.
//!
//! When `PowerProfile::Performance` is selected, `PowerProfileGuard` activates host
//! performance controls best-effort and fail-open, always ordering kernel/daemon
//! auto-released mechanisms before RAII sysfs DVFS controls:
//!
//! 1. Linux `/dev/cpu_dma_latency` PM QoS handle (`0i32` held open until `Drop`).
//! 2. Linux `power-profiles-daemon` D-Bus v1 `HoldProfile("performance", ...)` over
//!    `/run/dbus/system_bus_socket` with tight timeouts and fallback from
//!    `org.freedesktop.UPower.PowerProfiles` to `net.hadess.PowerProfiles`.
//! 3. Linux RAII sysfs DVFS controls (`cpufreq` policies + boost/no_turbo, GPU `devfreq`,
//!    and `amdgpu` DPM) using pre-opened file descriptors and a crash-safe, two-lock
//!    `flock` multi-VM coordination protocol so restoration works even after Linux
//!    Landlock and seccomp-bpf confinement are active.
//! 4. macOS `IOKit` `PreventUserIdleSystemSleep` power assertion via dynamic lookup.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Environment variable consulted when `--power-profile` is not passed on the CLI.
pub const ENV_POWER_PROFILE: &str = "KIDO_POWER_PROFILE";

const BASELINE_HEADER: &str = "kido-power-baseline-v1";
const BASELINE_BOOT_ID_PREFIX: &str = "boot_id\t";
const DBUS_IO_TIMEOUT: Duration = Duration::from_millis(200);
const DBUS_HANDSHAKE_BUDGET: Duration = Duration::from_millis(400);
const DBUS_MAX_MSG_BYTES: usize = 64 * 1024;
const DBUS_MAX_REPLY_FRAMES: usize = 16;

const DBUS_MSG_METHOD_CALL: u8 = 1;
const DBUS_MSG_METHOD_RETURN: u8 = 2;
const DBUS_MSG_ERROR: u8 = 3;
const DBUS_FLAG_NO_REPLY_EXPECTED: u8 = 1;

const DBUS_FIELD_PATH: u8 = 1;
const DBUS_FIELD_INTERFACE: u8 = 2;
const DBUS_FIELD_MEMBER: u8 = 3;
const DBUS_FIELD_REPLY_SERIAL: u8 = 5;
const DBUS_FIELD_DESTINATION: u8 = 6;
const DBUS_FIELD_SIGNATURE: u8 = 8;

const PPD_PRIMARY_DEST: &str = "org.freedesktop.UPower.PowerProfiles";
const PPD_PRIMARY_PATH: &str = "/org/freedesktop/UPower/PowerProfiles";
const PPD_PRIMARY_IFACE: &str = "org.freedesktop.UPower.PowerProfiles";

const PPD_LEGACY_DEST: &str = "net.hadess.PowerProfiles";
const PPD_LEGACY_PATH: &str = "/net/hadess/PowerProfiles";
const PPD_LEGACY_IFACE: &str = "net.hadess.PowerProfiles";

const PPD_HOLD_REASON: &str = "Kido VM performance profile";
const PPD_HOLD_APP_ID: &str = "kido-vmm";

/// Host power profile requested for a VM run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PowerProfile {
    /// Complete no-op; never modifies host power or DVFS state.
    #[default]
    Auto,
    /// Best-effort performance mode with RAII restoration on exit.
    Performance,
}

impl PowerProfile {
    /// Parses `auto` or `performance` (ASCII case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("auto") {
            Ok(Self::Auto)
        } else if trimmed.eq_ignore_ascii_case("performance") {
            Ok(Self::Performance)
        } else {
            Err(format!(
                "invalid power profile '{raw}' (expected auto|performance)"
            ))
        }
    }

    /// Resolves effective profile with CLI flag taking precedence over `KIDO_POWER_PROFILE`.
    pub fn resolve(cli_flag: Option<&str>, env_val: Option<&str>) -> Result<Self, String> {
        if let Some(raw) = cli_flag {
            return Self::parse(raw);
        }
        if let Some(raw) = env_val {
            if !raw.trim().is_empty() {
                return Self::parse(raw);
            }
        }
        Ok(Self::Auto)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Performance => "performance",
        }
    }
}

/// Outcome for single-handle host power controls (PM QoS, D-Bus, macOS IOKit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerOutcome {
    Inactive,
    Active,
    Unavailable,
    PermissionDenied,
    Failed,
}

impl LayerOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "off",
            Self::Active => "active",
            Self::Unavailable => "unavailable",
            Self::PermissionDenied => "denied",
            Self::Failed => "failed",
        }
    }
}

/// Summary counters for a sysfs DVFS subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SysfsLayerSummary {
    pub updated: usize,
    pub already_optimal: usize,
    pub shared_existing: usize,
    pub permission_denied: usize,
    pub failed: usize,
}

impl SysfsLayerSummary {
    #[must_use]
    pub fn total_active(&self) -> usize {
        self.updated + self.already_optimal + self.shared_existing
    }

    #[must_use]
    pub fn has_activity(&self) -> bool {
        self.total_active() > 0 || self.permission_denied > 0 || self.failed > 0
    }
}

impl fmt::Display for SysfsLayerSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.shared_existing > 0 {
            write!(f, "shared({})", self.shared_existing)?;
        } else if self.updated > 0 && self.already_optimal > 0 {
            write!(f, "active({}+{}opt)", self.updated, self.already_optimal)?;
        } else if self.updated > 0 {
            write!(f, "active({})", self.updated)?;
        } else if self.already_optimal > 0 {
            write!(f, "optimal({})", self.already_optimal)?;
        } else if self.permission_denied > 0 {
            write!(f, "denied({})", self.permission_denied)?;
        } else if self.failed > 0 {
            write!(f, "failed({})", self.failed)?;
        } else {
            f.write_str("none")?;
        }
        if self.total_active() > 0 && self.permission_denied > 0 {
            write!(f, ",denied({})", self.permission_denied)?;
        }
        Ok(())
    }
}

/// Diagnostic summary produced when activating `PowerProfile::Performance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivationReport {
    pub cpu_dma_latency: LayerOutcome,
    pub dbus_hold: LayerOutcome,
    pub cpufreq: SysfsLayerSummary,
    pub cpufreq_boost: SysfsLayerSummary,
    pub devfreq: SysfsLayerSummary,
    pub amdgpu_dpm: SysfsLayerSummary,
    pub thp_shmem: SysfsLayerSummary,
    pub macos_assertion: LayerOutcome,
}

impl Default for ActivationReport {
    fn default() -> Self {
        Self {
            cpu_dma_latency: LayerOutcome::Inactive,
            dbus_hold: LayerOutcome::Inactive,
            cpufreq: SysfsLayerSummary::default(),
            cpufreq_boost: SysfsLayerSummary::default(),
            devfreq: SysfsLayerSummary::default(),
            amdgpu_dpm: SysfsLayerSummary::default(),
            thp_shmem: SysfsLayerSummary::default(),
            macos_assertion: LayerOutcome::Inactive,
        }
    }
}

impl ActivationReport {
    /// Formats a single concise diagnostic summary line.
    #[must_use]
    pub fn format_summary(&self) -> String {
        let mut parts = Vec::new();
        if self.cpu_dma_latency != LayerOutcome::Inactive {
            parts.push(format!("dma_latency={}", self.cpu_dma_latency.as_str()));
        }
        if self.dbus_hold != LayerOutcome::Inactive {
            parts.push(format!("dbus={}", self.dbus_hold.as_str()));
        }
        if self.cpufreq.has_activity() {
            parts.push(format!("cpufreq={}", self.cpufreq));
        }
        if self.cpufreq_boost.has_activity() {
            parts.push(format!("boost={}", self.cpufreq_boost));
        }
        if self.devfreq.has_activity() {
            parts.push(format!("devfreq={}", self.devfreq));
        }
        if self.amdgpu_dpm.has_activity() {
            parts.push(format!("amdgpu={}", self.amdgpu_dpm));
        }
        if self.thp_shmem.has_activity() {
            parts.push(format!("thp_shmem={}", self.thp_shmem));
        }
        if self.macos_assertion != LayerOutcome::Inactive {
            parts.push(format!("iokit_assertion={}", self.macos_assertion.as_str()));
        }
        if parts.is_empty() {
            "no controllable host power layers found".to_string()
        } else {
            parts.join(" ")
        }
    }
}

/// Configurable paths for Linux power-profile activation (used directly in unit tests).
#[derive(Debug, Clone)]
pub struct LinuxPowerConfig {
    pub sysfs_root: PathBuf,
    pub dev_cpu_dma_latency: Option<PathBuf>,
    pub dbus_socket: Option<PathBuf>,
    pub coord_dir: Option<PathBuf>,
    pub boot_id_path: Option<PathBuf>,
}

impl LinuxPowerConfig {
    #[must_use]
    pub fn system_default() -> Self {
        let coord_dir = default_coord_dir();
        Self {
            sysfs_root: PathBuf::from("/sys"),
            dev_cpu_dma_latency: Some(PathBuf::from("/dev/cpu_dma_latency")),
            dbus_socket: Some(PathBuf::from("/run/dbus/system_bus_socket")),
            coord_dir,
            boot_id_path: Some(PathBuf::from("/proc/sys/kernel/random/boot_id")),
        }
    }
}

fn default_coord_dir() -> Option<PathBuf> {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        let run_dir = PathBuf::from("/run/kido-power-profile");
        if open_verified_coord_dir(&run_dir).is_ok() {
            return Some(run_dir);
        }
    }
    let tmp_dir = std::env::temp_dir().join(format!("kido-power-profile-{euid}"));
    if open_verified_coord_dir(&tmp_dir).is_ok() {
        return Some(tmp_dir);
    }
    None
}

fn open_verified_coord_dir(dir: &Path) -> io::Result<OwnedFd> {
    let c_path = path_to_cstring(dir)?;
    if unsafe { libc::mkdir(c_path.as_ptr(), 0o700) } != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err);
        }
    }
    let dirfd = open_fd(
        dir,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
    .map_err(io::Error::from_raw_os_error)?;

    let st = fstat_fd(dirfd.as_raw_fd()).map_err(io::Error::from_raw_os_error)?;
    let euid = unsafe { libc::geteuid() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "coordination path is not a directory",
        ));
    }
    if st.st_uid != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "coordination directory is not owned by current effective UID",
        ));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "coordination directory has group or other permissions",
        ));
    }
    Ok(dirfd)
}

/// Classification of a managed sysfs knob determining strict restore ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SysfsKnobKind {
    /// Restored first so `scaling_min_freq <= scaling_max_freq` never fails with `EINVAL`.
    CpufreqMinFreq,
    /// Restored second after `scaling_min_freq`.
    CpufreqMaxFreq,
    /// Restored third before EPP (`intel_pstate`/`amd-pstate` lock EPP while governor is `performance`).
    CpufreqGovernor,
    /// Restored fourth after `scaling_governor`.
    CpufreqEpp,
    /// Global CPU boost / turbo toggle.
    CpufreqBoost,
    /// Restored before `devfreq max_freq`.
    DevfreqMinFreq,
    /// Restored before `devfreq governor`.
    DevfreqMaxFreq,
    /// Restored after `devfreq min_freq` and `max_freq`.
    DevfreqGovernor,
    /// Arm Mali `kbase` `device/power_policy` (`always_on` during VM run, original on exit).
    DevfreqPowerPolicy,
    /// DRM `amdgpu` `power_dpm_force_performance_level`.
    AmdgpuDpm,
    /// Linux `/sys/kernel/mm/transparent_hugepage/shmem_enabled` (`advise` on safe kernels).
    ThpShmemEnabled,
}

impl SysfsKnobKind {
    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::CpufreqMinFreq => "cf_min",
            Self::CpufreqMaxFreq => "cf_max",
            Self::CpufreqGovernor => "cf_gov",
            Self::CpufreqEpp => "cf_epp",
            Self::CpufreqBoost => "cf_boost",
            Self::DevfreqMinFreq => "df_min",
            Self::DevfreqMaxFreq => "df_max",
            Self::DevfreqGovernor => "df_gov",
            Self::DevfreqPowerPolicy => "df_pp",
            Self::AmdgpuDpm => "drm_dpm",
            Self::ThpShmemEnabled => "thp_shmem",
        }
    }

    fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "cf_min" => Some(Self::CpufreqMinFreq),
            "cf_max" => Some(Self::CpufreqMaxFreq),
            "cf_gov" => Some(Self::CpufreqGovernor),
            "cf_epp" => Some(Self::CpufreqEpp),
            "cf_boost" => Some(Self::CpufreqBoost),
            "df_min" => Some(Self::DevfreqMinFreq),
            "df_max" => Some(Self::DevfreqMaxFreq),
            "df_gov" => Some(Self::DevfreqGovernor),
            "df_pp" => Some(Self::DevfreqPowerPolicy),
            "drm_dpm" => Some(Self::AmdgpuDpm),
            "thp_shmem" => Some(Self::ThpShmemEnabled),
            _ => None,
        }
    }

    #[must_use]
    pub const fn restore_priority(self) -> u8 {
        match self {
            Self::CpufreqMinFreq => 10,
            Self::CpufreqMaxFreq => 20,
            Self::CpufreqGovernor => 30,
            Self::CpufreqEpp => 40,
            Self::CpufreqBoost => 50,
            Self::DevfreqMinFreq => 60,
            Self::DevfreqMaxFreq => 70,
            Self::DevfreqGovernor => 80,
            Self::DevfreqPowerPolicy => 85,
            Self::AmdgpuDpm => 90,
            Self::ThpShmemEnabled => 95,
        }
    }
}

#[derive(Debug)]
struct SysfsRestoreEntry {
    kind: SysfsKnobKind,
    path: PathBuf,
    original_value: String,
    write_fd: OwnedFd,
}

#[derive(Debug)]
struct CoordHandles {
    mutex_fd: OwnedFd,
    holders_fd: OwnedFd,
    baseline_fd: OwnedFd,
}

#[derive(Debug)]
struct DbusHoldHandle {
    stream: UnixStream,
    dest: &'static str,
    path: &'static str,
    iface: &'static str,
    cookie: u32,
    next_serial: u32,
}

impl DbusHoldHandle {
    fn release(&mut self) {
        let mut body = Vec::with_capacity(4);
        body.extend_from_slice(&self.cookie.to_le_bytes());
        let msg = encode_dbus_method_call(
            self.next_serial,
            DBUS_FLAG_NO_REPLY_EXPECTED,
            self.dest,
            self.path,
            self.iface,
            "ReleaseProfile",
            Some("u"),
            &body,
        );
        self.next_serial = self.next_serial.saturating_add(1);
        let _ = self.stream.write_all(&msg);
        let _ = self.stream.flush();
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct MacosAssertionHandle {
    id: u32,
}

#[cfg(target_os = "macos")]
impl Drop for MacosAssertionHandle {
    fn drop(&mut self) {
        macos_iokit::release_assertion(self.id);
    }
}

/// RAII guard that activates host performance controls and restores them cleanly on `Drop`.
///
/// All sysfs write descriptors and multi-VM coordination lock descriptors are opened
/// during `activate` (prior to Linux Landlock/seccomp confinement) so `Drop` performs
/// zero `openat` or `kill` syscalls and succeeds even under strict VMM sandboxing.
#[derive(Debug)]
pub struct PowerProfileGuard {
    profile: PowerProfile,
    report: ActivationReport,
    cpu_dma_latency_fd: Option<OwnedFd>,
    dbus_hold: Option<DbusHoldHandle>,
    coord: Option<CoordHandles>,
    restore_entries: Vec<SysfsRestoreEntry>,
    #[cfg(target_os = "macos")]
    macos_assertion: Option<MacosAssertionHandle>,
}

impl PowerProfileGuard {
    fn empty(profile: PowerProfile) -> Self {
        Self {
            profile,
            report: ActivationReport::default(),
            cpu_dma_latency_fd: None,
            dbus_hold: None,
            coord: None,
            restore_entries: Vec::new(),
            #[cfg(target_os = "macos")]
            macos_assertion: None,
        }
    }

    /// Returns an inert no-op guard (`PowerProfile::Auto`).
    #[must_use]
    pub fn inactive() -> Self {
        Self::empty(PowerProfile::Auto)
    }

    /// Activates the requested host power profile (best-effort, fail-open).
    ///
    /// For `PowerProfile::Auto`, returns immediately without touching the host or logging.
    /// For `PowerProfile::Performance`, activates platform-appropriate layers and prints
    /// one concise diagnostic line to stderr.
    #[must_use]
    pub fn activate(profile: PowerProfile) -> Self {
        if profile == PowerProfile::Auto {
            return Self::inactive();
        }

        #[cfg(target_os = "linux")]
        let guard = Self::activate_linux_with_config(&LinuxPowerConfig::system_default());

        #[cfg(target_os = "macos")]
        let guard = Self::activate_macos();

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let guard = Self::empty(PowerProfile::Performance);

        eprintln!(
            "[kido-vmm] power-profile={}: {}",
            guard.profile.as_str(),
            guard.report.format_summary()
        );
        guard
    }

    /// Activates Linux power-profile layers against explicit paths (for production and tests).
    #[must_use]
    pub fn activate_linux_with_config(cfg: &LinuxPowerConfig) -> Self {
        let mut guard = Self::empty(PowerProfile::Performance);

        // 1. Activate kernel/daemon auto-released layers FIRST (survive SIGKILL).
        if let Some(ref dma_path) = cfg.dev_cpu_dma_latency {
            match activate_cpu_dma_latency(dma_path) {
                Ok(fd) => {
                    guard.cpu_dma_latency_fd = Some(fd);
                    guard.report.cpu_dma_latency = LayerOutcome::Active;
                }
                Err(outcome) => {
                    guard.report.cpu_dma_latency = outcome;
                }
            }
        }

        if let Some(ref sock_path) = cfg.dbus_socket {
            match activate_dbus_power_profile(sock_path) {
                Ok(handle) => {
                    guard.dbus_hold = Some(handle);
                    guard.report.dbus_hold = LayerOutcome::Active;
                }
                Err(outcome) => {
                    guard.report.dbus_hold = outcome;
                }
            }
        }

        // 2. Activate RAII sysfs DVFS layers under crash-safe two-lock flock coordination.
        activate_sysfs_layers(cfg, &mut guard);
        guard
    }

    #[cfg(target_os = "macos")]
    #[must_use]
    pub fn activate_macos() -> Self {
        let mut guard = Self::empty(PowerProfile::Performance);
        match macos_iokit::create_prevent_idle_sleep_assertion() {
            Ok(id) => {
                guard.macos_assertion = Some(MacosAssertionHandle { id });
                guard.report.macos_assertion = LayerOutcome::Active;
            }
            Err(outcome) => {
                guard.report.macos_assertion = outcome;
            }
        }
        guard
    }

    #[must_use]
    pub const fn profile(&self) -> PowerProfile {
        self.profile
    }

    #[must_use]
    pub const fn report(&self) -> ActivationReport {
        self.report
    }

    /// Returns the ordered `(SysfsKnobKind, PathBuf)` restore plan (for testing/diagnostics).
    #[cfg(test)]
    pub(crate) fn planned_restore_order(&self) -> Vec<(SysfsKnobKind, PathBuf)> {
        let mut ordered: Vec<(u8, SysfsKnobKind, PathBuf)> = self
            .restore_entries
            .iter()
            .map(|e| (e.kind.restore_priority(), e.kind, e.path.clone()))
            .collect();
        ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
        ordered.into_iter().map(|(_, k, p)| (k, p)).collect()
    }

    fn restore_sysfs_now(&mut self) {
        if self.restore_entries.is_empty() && self.coord.is_none() {
            return;
        }
        if let Some(coord) = self.coord.take() {
            if flock_retry(coord.mutex_fd.as_raw_fd(), libc::LOCK_EX).is_ok() {
                let _ = flock_retry(coord.holders_fd.as_raw_fd(), libc::LOCK_UN);
                let is_last_holder =
                    try_flock_ex_nb(coord.holders_fd.as_raw_fd()).unwrap_or(false);
                if is_last_holder {
                    let all_restored = write_restore_entries_ordered(&self.restore_entries);
                    if all_restored {
                        let _ = truncate_and_sync_fd(coord.baseline_fd.as_raw_fd());
                    }
                    let _ = flock_retry(coord.holders_fd.as_raw_fd(), libc::LOCK_UN);
                }
                let _ = flock_retry(coord.mutex_fd.as_raw_fd(), libc::LOCK_UN);
            }
            drop(coord);
        } else {
            let _ = write_restore_entries_ordered(&self.restore_entries);
        }
        self.restore_entries.clear();
    }
}

impl Drop for PowerProfileGuard {
    fn drop(&mut self) {
        if self.profile == PowerProfile::Auto {
            return;
        }
        self.restore_sysfs_now();
        if let Some(mut dbus) = self.dbus_hold.take() {
            dbus.release();
        }
        self.cpu_dma_latency_fd.take();
        #[cfg(target_os = "macos")]
        {
            self.macos_assertion.take();
        }
    }
}

fn write_restore_entries_ordered(entries: &[SysfsRestoreEntry]) -> bool {
    if entries.is_empty() {
        return true;
    }
    let mut idxs: Vec<usize> = (0..entries.len()).collect();
    idxs.sort_by(|&a, &b| {
        entries[a]
            .kind
            .restore_priority()
            .cmp(&entries[b].kind.restore_priority())
            .then_with(|| entries[a].path.cmp(&entries[b].path))
    });
    let mut all_ok = true;
    for idx in idxs {
        let entry = &entries[idx];
        if write_sysfs_fd(entry.write_fd.as_raw_fd(), &entry.original_value).is_err() {
            all_ok = false;
        }
    }
    all_ok
}

// ---------------------------------------------------------------------------
// Low-level POSIX FD helpers (Landlock/seccomp-safe once opened)
// ---------------------------------------------------------------------------

fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))
}

fn open_fd(path: &Path, flags: libc::c_int, mode: libc::mode_t) -> Result<OwnedFd, i32> {
    let c_path = path_to_cstring(path).map_err(|_| libc::EINVAL)?;
    loop {
        let fd = unsafe { libc::open(c_path.as_ptr(), flags, mode as libc::c_uint) };
        if fd >= 0 {
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if errno == libc::EINTR {
            continue;
        }
        return Err(errno);
    }
}

fn fstat_fd(fd: RawFd) -> Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO))
    }
}

fn openat_verified_reg(
    dirfd: RawFd,
    name: &str,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> Result<OwnedFd, i32> {
    let c_name = CString::new(name).map_err(|_| libc::EINVAL)?;
    let fd = loop {
        let raw = unsafe { libc::openat(dirfd, c_name.as_ptr(), flags, mode as libc::c_uint) };
        if raw >= 0 {
            break unsafe { OwnedFd::from_raw_fd(raw) };
        }
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if errno == libc::EINTR {
            continue;
        }
        return Err(errno);
    };
    let st = fstat_fd(fd.as_raw_fd())?;
    let euid = unsafe { libc::geteuid() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(libc::EINVAL);
    }
    if st.st_uid != euid {
        return Err(libc::EACCES);
    }
    Ok(fd)
}

fn open_sysfs_write_fd(path: &Path) -> Result<OwnedFd, i32> {
    let fd = open_fd(path, libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW, 0)?;
    let st = fstat_fd(fd.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(libc::EINVAL);
    }
    Ok(fd)
}

fn flock_retry(fd: RawFd, op: libc::c_int) -> Result<(), i32> {
    loop {
        if unsafe { libc::flock(fd, op) } == 0 {
            return Ok(());
        }
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if errno == libc::EINTR {
            continue;
        }
        return Err(errno);
    }
}

fn try_flock_ex_nb(fd: RawFd) -> Result<bool, i32> {
    loop {
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(true);
        }
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if errno == libc::EINTR {
            continue;
        }
        if errno == libc::EWOULDBLOCK || errno == libc::EAGAIN {
            return Ok(false);
        }
        return Err(errno);
    }
}

fn write_all_fd(fd: RawFd, mut data: &[u8]) -> Result<(), i32> {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr().cast::<libc::c_void>(), data.len()) };
        if n > 0 {
            data = &data[n as usize..];
            continue;
        }
        if n == 0 {
            return Err(libc::EIO);
        }
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if errno == libc::EINTR {
            continue;
        }
        return Err(errno);
    }
    Ok(())
}

fn read_all_fd(fd: RawFd) -> Result<String, i32> {
    unsafe {
        if libc::lseek(fd, 0, libc::SEEK_SET) < 0 {
            return Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO));
        }
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n > 0 {
            out.extend_from_slice(&buf[..n as usize]);
            if out.len() > 256 * 1024 {
                break;
            }
            continue;
        }
        if n == 0 {
            break;
        }
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if errno == libc::EINTR {
            continue;
        }
        return Err(errno);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn truncate_and_sync_fd(fd: RawFd) -> Result<(), i32> {
    unsafe {
        if libc::ftruncate(fd, 0) != 0 {
            return Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO));
        }
        let _ = libc::lseek(fd, 0, libc::SEEK_SET);
        let _ = libc::fsync(fd);
    }
    Ok(())
}

fn write_sysfs_fd(fd: RawFd, value: &str) -> Result<(), i32> {
    // Best-effort truncate handles regular-file unit tests cleanly and is harmless on sysfs.
    unsafe {
        let _ = libc::ftruncate(fd, 0);
        let _ = libc::lseek(fd, 0, libc::SEEK_SET);
    }
    let payload = format!("{value}\n");
    write_all_fd(fd, payload.as_bytes())
}

fn classify_errno(errno: i32) -> LayerOutcome {
    match errno {
        libc::EACCES | libc::EPERM | libc::EROFS => LayerOutcome::PermissionDenied,
        libc::ENOENT | libc::ENODEV | libc::ENXIO | libc::ECONNREFUSED => LayerOutcome::Unavailable,
        _ => LayerOutcome::Failed,
    }
}

fn is_perm_errno(errno: i32) -> bool {
    matches!(errno, libc::EACCES | libc::EPERM | libc::EROFS)
}

fn read_trimmed_file(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

// ---------------------------------------------------------------------------
// Linux /dev/cpu_dma_latency PM QoS
// ---------------------------------------------------------------------------

fn activate_cpu_dma_latency(path: &Path) -> Result<OwnedFd, LayerOutcome> {
    let fd = open_fd(
        path,
        libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        0,
    )
    .map_err(classify_errno)?;
    let zero_us = 0i32.to_ne_bytes();
    write_all_fd(fd.as_raw_fd(), &zero_us).map_err(classify_errno)?;
    Ok(fd)
}

// ---------------------------------------------------------------------------
// Linux power-profiles-daemon D-Bus v1 HoldProfile over Unix domain socket
// ---------------------------------------------------------------------------

fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let rem = buf.len() % align;
    if rem != 0 {
        buf.resize(buf.len() + (align - rem), 0);
    }
}

fn align_up(pos: usize, align: usize) -> usize {
    let rem = pos % align;
    if rem == 0 {
        pos
    } else {
        pos + (align - rem)
    }
}

fn encode_uid_external_hex(uid: u32) -> String {
    let dec = uid.to_string();
    let mut out = String::with_capacity(dec.len() * 2);
    for b in dec.as_bytes() {
        let _ = fmt::Write::write_fmt(&mut out, format_args!("{b:02x}"));
    }
    out
}

fn push_dbus_string(buf: &mut Vec<u8>, s: &str) {
    pad_to(buf, 4);
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

fn push_dbus_header_field(buf: &mut Vec<u8>, code: u8, sig: u8, val: &str) {
    pad_to(buf, 8);
    buf.push(code);
    buf.push(1);
    buf.push(sig);
    buf.push(0);
    if sig == b'g' {
        buf.push(val.len() as u8);
        buf.extend_from_slice(val.as_bytes());
        buf.push(0);
    } else {
        push_dbus_string(buf, val);
    }
}

/// Encodes a little-endian D-Bus v1 `METHOD_CALL` message with exact 8-byte header alignment.
#[allow(clippy::too_many_arguments)]
pub fn encode_dbus_method_call(
    serial: u32,
    flags: u8,
    dest: &str,
    path: &str,
    iface: &str,
    member: &str,
    body_sig: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256 + body.len());
    buf.push(b'l');
    buf.push(DBUS_MSG_METHOD_CALL);
    buf.push(flags);
    buf.push(1); // D-Bus protocol major version 1
    buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
    buf.extend_from_slice(&serial.to_le_bytes());

    let array_len_pos = buf.len();
    buf.extend_from_slice(&0u32.to_le_bytes());
    let array_start = buf.len();

    push_dbus_header_field(&mut buf, DBUS_FIELD_PATH, b'o', path);
    push_dbus_header_field(&mut buf, DBUS_FIELD_INTERFACE, b's', iface);
    push_dbus_header_field(&mut buf, DBUS_FIELD_MEMBER, b's', member);
    push_dbus_header_field(&mut buf, DBUS_FIELD_DESTINATION, b's', dest);
    if let Some(sig) = body_sig {
        push_dbus_header_field(&mut buf, DBUS_FIELD_SIGNATURE, b'g', sig);
    }

    let array_len = (buf.len() - array_start) as u32;
    buf[array_len_pos..array_len_pos + 4].copy_from_slice(&array_len.to_le_bytes());

    pad_to(&mut buf, 8);
    buf.extend_from_slice(body);
    buf
}

/// Encodes three D-Bus strings (`"sss"`) for `HoldProfile(profile, reason, app_id)`.
pub fn encode_dbus_hold_profile_body(profile: &str, reason: &str, app_id: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(profile.len() + reason.len() + app_id.len() + 32);
    push_dbus_string(&mut body, profile);
    push_dbus_string(&mut body, reason);
    push_dbus_string(&mut body, app_id);
    body
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedDbusMessage {
    endian: u8,
    msg_type: u8,
    reply_serial: Option<u32>,
    body: Vec<u8>,
}

fn read_u32_endian(bytes: &[u8], endian: u8) -> Option<u32> {
    let arr: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    match endian {
        b'l' => Some(u32::from_le_bytes(arr)),
        b'B' => Some(u32::from_be_bytes(arr)),
        _ => None,
    }
}

fn parse_reply_serial_from_fields(fields: &[u8], endian: u8) -> Option<u32> {
    let mut pos = 0usize;
    while pos < fields.len() {
        pos = align_up(pos, 8);
        if pos >= fields.len() {
            break;
        }
        let code = fields[pos];
        pos += 1;
        if pos >= fields.len() {
            break;
        }
        let sig_len = fields[pos] as usize;
        pos += 1;
        if pos + sig_len + 1 > fields.len() {
            break;
        }
        let sig = &fields[pos..pos + sig_len];
        pos += sig_len + 1;
        match sig {
            b"u" => {
                pos = align_up(pos, 4);
                let val = read_u32_endian(fields.get(pos..pos + 4)?, endian)?;
                pos += 4;
                if code == DBUS_FIELD_REPLY_SERIAL {
                    return Some(val);
                }
            }
            b"s" | b"o" => {
                pos = align_up(pos, 4);
                let slen = read_u32_endian(fields.get(pos..pos + 4)?, endian)? as usize;
                pos = pos.checked_add(4)?.checked_add(slen)?.checked_add(1)?;
            }
            b"g" => {
                let slen = *fields.get(pos)? as usize;
                pos = pos.checked_add(1)?.checked_add(slen)?.checked_add(1)?;
            }
            b"y" => pos += 1,
            b"n" | b"q" => pos = align_up(pos, 2) + 2,
            b"b" | b"i" | b"h" => pos = align_up(pos, 4) + 4,
            b"x" | b"t" | b"d" => pos = align_up(pos, 8) + 8,
            _ => break,
        }
    }
    None
}

fn read_dbus_message(stream: &mut UnixStream) -> io::Result<ParsedDbusMessage> {
    let mut hdr = [0u8; 16];
    stream.read_exact(&mut hdr)?;
    let endian = hdr[0];
    if endian != b'l' && endian != b'B' {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid D-Bus endian marker",
        ));
    }
    if hdr[3] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported D-Bus protocol version",
        ));
    }
    let body_len = read_u32_endian(&hdr[4..8], endian).unwrap_or(0) as usize;
    let fields_len = read_u32_endian(&hdr[12..16], endian).unwrap_or(0) as usize;
    if body_len > DBUS_MAX_MSG_BYTES || fields_len > DBUS_MAX_MSG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "D-Bus message exceeds size limit",
        ));
    }
    let header_pad = (8 - (fields_len % 8)) % 8;
    let mut fields_and_pad = vec![0u8; fields_len + header_pad];
    stream.read_exact(&mut fields_and_pad)?;
    let mut body = vec![0u8; body_len];
    stream.read_exact(&mut body)?;

    let reply_serial = parse_reply_serial_from_fields(&fields_and_pad[..fields_len], endian);
    Ok(ParsedDbusMessage {
        endian,
        msg_type: hdr[1],
        reply_serial,
        body,
    })
}

fn remaining_dbus_timeout(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline {
        None
    } else {
        Some((deadline - now).min(DBUS_IO_TIMEOUT))
    }
}

fn read_sasl_line(stream: &mut UnixStream, deadline: Instant) -> io::Result<String> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while buf.len() < 512 {
        let Some(rem) = remaining_dbus_timeout(deadline) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "D-Bus SASL handshake deadline exceeded",
            ));
        };
        let _ = stream.set_read_timeout(Some(rem));
        stream.read_exact(&mut byte)?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n") {
            return Ok(String::from_utf8_lossy(&buf[..buf.len() - 2]).into_owned());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "D-Bus SASL response line too long",
    ))
}

fn write_dbus_with_deadline(
    stream: &mut UnixStream,
    data: &[u8],
    deadline: Instant,
) -> Result<(), LayerOutcome> {
    let Some(rem) = remaining_dbus_timeout(deadline) else {
        return Err(LayerOutcome::Failed);
    };
    let _ = stream.set_write_timeout(Some(rem));
    stream.write_all(data).map_err(|_| LayerOutcome::Failed)
}

fn wait_dbus_reply(
    stream: &mut UnixStream,
    expected_serial: u32,
    deadline: Instant,
) -> Result<ParsedDbusMessage, LayerOutcome> {
    for _ in 0..DBUS_MAX_REPLY_FRAMES {
        let Some(rem) = remaining_dbus_timeout(deadline) else {
            return Err(LayerOutcome::Failed);
        };
        let _ = stream.set_read_timeout(Some(rem));
        let msg = read_dbus_message(stream).map_err(|_| LayerOutcome::Failed)?;
        if msg.reply_serial == Some(expected_serial) {
            return Ok(msg);
        }
    }
    Err(LayerOutcome::Failed)
}

fn activate_dbus_power_profile(socket_path: &Path) -> Result<DbusHoldHandle, LayerOutcome> {
    let deadline = Instant::now() + DBUS_HANDSHAKE_BUDGET;
    let mut stream = UnixStream::connect(socket_path).map_err(|e| {
        e.raw_os_error()
            .map(classify_errno)
            .unwrap_or(LayerOutcome::Unavailable)
    })?;
    let _ = stream.set_read_timeout(Some(DBUS_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DBUS_IO_TIMEOUT));

    let uid = unsafe { libc::geteuid() };
    let uid_hex = encode_uid_external_hex(uid);
    let auth_cmd = format!("\0AUTH EXTERNAL {uid_hex}\r\n");
    write_dbus_with_deadline(&mut stream, auth_cmd.as_bytes(), deadline)?;
    let auth_resp = read_sasl_line(&mut stream, deadline).map_err(|_| LayerOutcome::Failed)?;
    if !auth_resp.starts_with("OK ") {
        if auth_resp.starts_with("REJECTED") {
            return Err(LayerOutcome::PermissionDenied);
        }
        return Err(LayerOutcome::Unavailable);
    }
    write_dbus_with_deadline(&mut stream, b"BEGIN\r\n", deadline)?;

    let mut serial = 1u32;
    let hello = encode_dbus_method_call(
        serial,
        0,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "Hello",
        None,
        &[],
    );
    write_dbus_with_deadline(&mut stream, &hello, deadline)?;
    let hello_reply = wait_dbus_reply(&mut stream, serial, deadline)?;
    if hello_reply.msg_type != DBUS_MSG_METHOD_RETURN {
        return Err(LayerOutcome::Failed);
    }
    serial += 1;

    let hold_body = encode_dbus_hold_profile_body("performance", PPD_HOLD_REASON, PPD_HOLD_APP_ID);
    let targets = [
        (PPD_PRIMARY_DEST, PPD_PRIMARY_PATH, PPD_PRIMARY_IFACE),
        (PPD_LEGACY_DEST, PPD_LEGACY_PATH, PPD_LEGACY_IFACE),
    ];

    let mut last_outcome = LayerOutcome::Unavailable;
    for (dest, path, iface) in targets {
        let call = encode_dbus_method_call(
            serial,
            0,
            dest,
            path,
            iface,
            "HoldProfile",
            Some("sss"),
            &hold_body,
        );
        write_dbus_with_deadline(&mut stream, &call, deadline)?;
        let reply = wait_dbus_reply(&mut stream, serial, deadline)?;
        serial += 1;
        if reply.msg_type == DBUS_MSG_METHOD_RETURN {
            if let Some(cookie) = read_u32_endian(&reply.body, reply.endian) {
                return Ok(DbusHoldHandle {
                    stream,
                    dest,
                    path,
                    iface,
                    cookie,
                    next_serial: serial,
                });
            }
            return Err(LayerOutcome::Failed);
        }
        if reply.msg_type == DBUS_MSG_ERROR {
            last_outcome = LayerOutcome::Unavailable;
            continue;
        }
    }

    Err(last_outcome)
}

// ---------------------------------------------------------------------------
// Multi-VM baseline coordination and pre-opened sysfs DVFS
// ---------------------------------------------------------------------------

type BaselineMap = BTreeMap<PathBuf, (SysfsKnobKind, String)>;

fn is_prefixed_uint(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn validate_managed_sysfs_knob(
    sysfs_root: &Path,
    path: &Path,
    kind: SysfsKnobKind,
) -> Option<PathBuf> {
    for comp in path.components() {
        if matches!(
            comp,
            std::path::Component::ParentDir | std::path::Component::CurDir
        ) {
            return None;
        }
    }
    let rel = path.strip_prefix(sysfs_root).ok()?;
    let parts: Vec<&str> = rel
        .components()
        .map(|c| match c {
            std::path::Component::Normal(os) => os.to_str(),
            _ => None,
        })
        .collect::<Option<Vec<&str>>>()?;

    let allow_intermediate_symlinks = match (kind, parts.as_slice()) {
        (
            SysfsKnobKind::CpufreqMinFreq,
            ["devices", "system", "cpu", "cpufreq", pol, "scaling_min_freq"],
        )
        | (
            SysfsKnobKind::CpufreqMaxFreq,
            ["devices", "system", "cpu", "cpufreq", pol, "scaling_max_freq"],
        )
        | (
            SysfsKnobKind::CpufreqGovernor,
            ["devices", "system", "cpu", "cpufreq", pol, "scaling_governor"],
        )
        | (
            SysfsKnobKind::CpufreqEpp,
            [
                "devices",
                "system",
                "cpu",
                "cpufreq",
                pol,
                "energy_performance_preference",
            ],
        ) if is_prefixed_uint(pol, "policy") => false,
        (SysfsKnobKind::CpufreqBoost, ["devices", "system", "cpu", "cpufreq", "boost"])
        | (
            SysfsKnobKind::CpufreqBoost,
            ["devices", "system", "cpu", "intel_pstate", "no_turbo"],
        ) => false,
        (SysfsKnobKind::DevfreqMinFreq, ["class", "devfreq", dev, "min_freq"])
        | (SysfsKnobKind::DevfreqMaxFreq, ["class", "devfreq", dev, "max_freq"])
        | (SysfsKnobKind::DevfreqGovernor, ["class", "devfreq", dev, "governor"])
        | (
            SysfsKnobKind::DevfreqPowerPolicy,
            ["class", "devfreq", dev, "device", "power_policy"],
        )
            if !dev.is_empty()
                && is_gpu_devfreq_device(&sysfs_root.join("class/devfreq").join(dev), dev) =>
        {
            true
        }
        (
            SysfsKnobKind::AmdgpuDpm,
            [
                "class",
                "drm",
                card,
                "device",
                "power_dpm_force_performance_level",
            ],
        ) if is_prefixed_uint(card, "card") => true,
        (
            SysfsKnobKind::ThpShmemEnabled,
            ["kernel", "mm", "transparent_hugepage", "shmem_enabled"],
        ) => false,
        _ => return None,
    };

    let leaf_meta = fs::symlink_metadata(path).ok()?;
    if leaf_meta.file_type().is_symlink() || !leaf_meta.file_type().is_file() {
        return None;
    }

    let canon_root = fs::canonicalize(sysfs_root).ok()?;
    let canon_path = fs::canonicalize(path).ok()?;
    if !canon_path.starts_with(&canon_root) {
        return None;
    }
    if canon_path.file_name() != path.file_name() {
        return None;
    }
    if !allow_intermediate_symlinks && canon_path != canon_root.join(rel) {
        return None;
    }
    Some(canon_path)
}

fn serialize_baseline_with_boot_id(map: &BaselineMap, boot_id: Option<&str>) -> String {
    let mut out = String::new();
    out.push_str(BASELINE_HEADER);
    out.push('\n');
    if let Some(bid) = boot_id
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\t') && !s.contains('\n') && !s.contains('\0'))
    {
        out.push_str(BASELINE_BOOT_ID_PREFIX);
        out.push_str(bid);
        out.push('\n');
    }
    for (path, (kind, val)) in map {
        let path_str = path.to_string_lossy();
        if path_str.contains('\t')
            || path_str.contains('\n')
            || path_str.contains('\0')
            || val.contains('\t')
            || val.contains('\n')
            || val.contains('\0')
        {
            continue;
        }
        out.push_str(kind.as_tag());
        out.push('\t');
        out.push_str(&path_str);
        out.push('\t');
        out.push_str(val);
        out.push('\n');
    }
    out
}

#[cfg(test)]
fn serialize_baseline(map: &BaselineMap) -> String {
    serialize_baseline_with_boot_id(map, None)
}

fn parse_baseline(raw: &str, expected_boot_id: Option<&str>, sysfs_root: &Path) -> BaselineMap {
    let mut map = BaselineMap::new();
    let mut lines = raw.lines().peekable();
    if lines.next().map(str::trim) != Some(BASELINE_HEADER) {
        return map;
    }

    let file_boot_id = if let Some(&next_line) = lines.peek() {
        if let Some(rest) = next_line.strip_prefix(BASELINE_BOOT_ID_PREFIX) {
            lines.next();
            Some(rest.trim())
        } else {
            None
        }
    } else {
        None
    };

    if let Some(cur_boot_id) = expected_boot_id {
        if file_boot_id != Some(cur_boot_id) {
            // Discard stale baseline persisted during a previous host boot.
            return map;
        }
    }

    for line in lines {
        let mut parts = line.splitn(3, '\t');
        let (Some(tag), Some(path_s), Some(val)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Some(kind) = SysfsKnobKind::from_tag(tag) else {
            continue;
        };
        if path_s.is_empty() || path_s.contains('\0') || val.contains('\0') {
            continue;
        }
        let path = PathBuf::from(path_s);
        if validate_managed_sysfs_knob(sysfs_root, &path, kind).is_none() {
            continue;
        }
        map.insert(path, (kind, val.to_string()));
    }
    map
}

fn write_baseline_fd(fd: RawFd, map: &BaselineMap, boot_id: Option<&str>) -> Result<(), i32> {
    let text = serialize_baseline_with_boot_id(map, boot_id);
    unsafe {
        if libc::lseek(fd, 0, libc::SEEK_SET) < 0 {
            return Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO));
        }
    }
    write_all_fd(fd, text.as_bytes())?;
    unsafe {
        if libc::ftruncate(fd, text.len() as libc::off_t) != 0 {
            return Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO));
        }
        if libc::fsync(fd) != 0 {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if errno != libc::EINVAL {
                return Err(errno);
            }
        }
    }
    Ok(())
}

fn open_coord_handles(dir: &Path) -> Option<CoordHandles> {
    let dirfd = open_verified_coord_dir(dir).ok()?;
    let flags = libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let mutex_fd = openat_verified_reg(dirfd.as_raw_fd(), "mutex.lock", flags, 0o600).ok()?;
    let holders_fd = openat_verified_reg(dirfd.as_raw_fd(), "holders.lock", flags, 0o600).ok()?;
    let baseline_fd = openat_verified_reg(dirfd.as_raw_fd(), "baseline.state", flags, 0o600).ok()?;
    Some(CoordHandles {
        mutex_fd,
        holders_fd,
        baseline_fd,
    })
}

fn activate_sysfs_uncoordinated(sysfs_root: &Path, guard: &mut PowerProfileGuard) {
    let mut baseline = BaselineMap::new();
    let plan = plan_all_sysfs_knobs(sysfs_root, &mut baseline);
    let mut restore_map: BTreeMap<PathBuf, SysfsRestoreEntry> = BTreeMap::new();
    execute_sysfs_plan(plan, &mut restore_map, &mut guard.report);
    guard.restore_entries = restore_map.into_values().collect();
}

fn activate_sysfs_with_handles(
    cfg: &LinuxPowerConfig,
    coord: CoordHandles,
    guard: &mut PowerProfileGuard,
) {
    let current_boot_id = cfg
        .boot_id_path
        .as_deref()
        .and_then(read_trimmed_file);

    if flock_retry(coord.mutex_fd.as_raw_fd(), libc::LOCK_EX).is_err() {
        activate_sysfs_uncoordinated(&cfg.sysfs_root, guard);
        return;
    }

    match try_flock_ex_nb(coord.holders_fd.as_raw_fd()) {
        Ok(true) => {
            // Zero other active VMs. Recover any surviving baseline from a prior SIGKILLed
            // VM (matching current host boot_id) so we never capture "performance" as baseline.
            let mut baseline = read_all_fd(coord.baseline_fd.as_raw_fd())
                .map(|raw| parse_baseline(&raw, current_boot_id.as_deref(), &cfg.sysfs_root))
                .unwrap_or_default();

            // Snapshot ALL target sysfs originals BEFORE mutating any sysfs knob.
            let plan = plan_all_sysfs_knobs(&cfg.sysfs_root, &mut baseline);

            // Persist write-ahead baseline BEFORE mutating any sysfs knob. If persistence
            // fails, skip sysfs mutation completely so host state can never become stranded.
            if !baseline.is_empty()
                && write_baseline_fd(
                    coord.baseline_fd.as_raw_fd(),
                    &baseline,
                    current_boot_id.as_deref(),
                )
                .is_err()
            {
                let _ = flock_retry(coord.holders_fd.as_raw_fd(), libc::LOCK_UN);
                let _ = flock_retry(coord.mutex_fd.as_raw_fd(), libc::LOCK_UN);
                return;
            }

            let mut restore_map: BTreeMap<PathBuf, SysfsRestoreEntry> = BTreeMap::new();
            execute_sysfs_plan(plan, &mut restore_map, &mut guard.report);

            // Ensure any pre-existing validated baseline paths from a crashed VM also have
            // open restore FDs so clean exit restores the host completely.
            for (path, (kind, orig_val)) in &baseline {
                if !restore_map.contains_key(path) {
                    if let Some(canon) = validate_managed_sysfs_knob(&cfg.sysfs_root, path, *kind) {
                        if let Ok(fd) = open_sysfs_write_fd(&canon) {
                            restore_map.insert(
                                path.clone(),
                                SysfsRestoreEntry {
                                    kind: *kind,
                                    path: path.clone(),
                                    original_value: orig_val.clone(),
                                    write_fd: fd,
                                },
                            );
                        }
                    }
                }
            }

            if !restore_map.is_empty() {
                let _ = flock_retry(coord.holders_fd.as_raw_fd(), libc::LOCK_SH);
                let _ = flock_retry(coord.mutex_fd.as_raw_fd(), libc::LOCK_UN);
                guard.restore_entries = restore_map.into_values().collect();
                guard.coord = Some(coord);
            } else {
                let _ = truncate_and_sync_fd(coord.baseline_fd.as_raw_fd());
                let _ = flock_retry(coord.holders_fd.as_raw_fd(), libc::LOCK_UN);
                let _ = flock_retry(coord.mutex_fd.as_raw_fd(), libc::LOCK_UN);
            }
        }
        Ok(false) => {
            // Another VM already holds performance mode! Do NOT snapshot current sysfs
            // ("performance") as our baseline; load the validated true baseline from
            // baseline.state and pre-open restore FDs now (before Landlock/seccomp).
            let baseline = read_all_fd(coord.baseline_fd.as_raw_fd())
                .map(|raw| parse_baseline(&raw, current_boot_id.as_deref(), &cfg.sysfs_root))
                .unwrap_or_default();
            let mut restore_entries = Vec::with_capacity(baseline.len());
            for (path, (kind, orig_val)) in &baseline {
                let Some(canon) = validate_managed_sysfs_knob(&cfg.sysfs_root, path, *kind) else {
                    continue;
                };
                match open_sysfs_write_fd(&canon) {
                    Ok(fd) => {
                        bump_shared_summary(&mut guard.report, *kind);
                        restore_entries.push(SysfsRestoreEntry {
                            kind: *kind,
                            path: path.clone(),
                            original_value: orig_val.clone(),
                            write_fd: fd,
                        });
                    }
                    Err(errno) if is_perm_errno(errno) => {
                        bump_denied_summary(&mut guard.report, *kind);
                    }
                    Err(_) => {}
                }
            }
            let _ = flock_retry(coord.holders_fd.as_raw_fd(), libc::LOCK_SH);
            let _ = flock_retry(coord.mutex_fd.as_raw_fd(), libc::LOCK_UN);
            guard.restore_entries = restore_entries;
            guard.coord = Some(coord);
        }
        Err(_) => {
            let _ = flock_retry(coord.mutex_fd.as_raw_fd(), libc::LOCK_UN);
            activate_sysfs_uncoordinated(&cfg.sysfs_root, guard);
        }
    }
}

fn activate_sysfs_layers(cfg: &LinuxPowerConfig, guard: &mut PowerProfileGuard) {
    if let Some(coord) = cfg.coord_dir.as_deref().and_then(open_coord_handles) {
        activate_sysfs_with_handles(cfg, coord, guard);
    } else {
        activate_sysfs_uncoordinated(&cfg.sysfs_root, guard);
    }
}

fn bump_shared_summary(report: &mut ActivationReport, kind: SysfsKnobKind) {
    match kind {
        SysfsKnobKind::CpufreqMinFreq
        | SysfsKnobKind::CpufreqMaxFreq
        | SysfsKnobKind::CpufreqGovernor
        | SysfsKnobKind::CpufreqEpp => report.cpufreq.shared_existing += 1,
        SysfsKnobKind::CpufreqBoost => report.cpufreq_boost.shared_existing += 1,
        SysfsKnobKind::DevfreqMinFreq
        | SysfsKnobKind::DevfreqMaxFreq
        | SysfsKnobKind::DevfreqGovernor
        | SysfsKnobKind::DevfreqPowerPolicy => report.devfreq.shared_existing += 1,
        SysfsKnobKind::AmdgpuDpm => report.amdgpu_dpm.shared_existing += 1,
        SysfsKnobKind::ThpShmemEnabled => report.thp_shmem.shared_existing += 1,
    }
}

fn bump_denied_summary(report: &mut ActivationReport, kind: SysfsKnobKind) {
    match kind {
        SysfsKnobKind::CpufreqMinFreq
        | SysfsKnobKind::CpufreqMaxFreq
        | SysfsKnobKind::CpufreqGovernor
        | SysfsKnobKind::CpufreqEpp => report.cpufreq.permission_denied += 1,
        SysfsKnobKind::CpufreqBoost => report.cpufreq_boost.permission_denied += 1,
        SysfsKnobKind::DevfreqMinFreq
        | SysfsKnobKind::DevfreqMaxFreq
        | SysfsKnobKind::DevfreqGovernor
        | SysfsKnobKind::DevfreqPowerPolicy => report.devfreq.permission_denied += 1,
        SysfsKnobKind::AmdgpuDpm => report.amdgpu_dpm.permission_denied += 1,
        SysfsKnobKind::ThpShmemEnabled => report.thp_shmem.permission_denied += 1,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KnobApplyResult {
    Updated,
    AlreadyOptimal,
    Missing,
    PermissionDenied,
    Failed,
}

#[derive(Debug)]
struct PlannedKnob {
    kind: SysfsKnobKind,
    path: PathBuf,
    original_value: String,
    current_value: String,
    target_value: String,
    write_fd: OwnedFd,
}

#[derive(Debug)]
enum KnobPlan {
    Planned(PlannedKnob),
    AlreadyOptimal,
    Missing,
    PermissionDenied,
    Failed,
}

#[derive(Debug)]
struct PlannedCpufreqPolicy {
    gov: KnobPlan,
    max_freq: KnobPlan,
    min_freq: KnobPlan,
    min_fallback_khz: Option<u64>,
    epp: KnobPlan,
}

#[derive(Debug)]
struct PlannedDevfreqDevice {
    max_freq: KnobPlan,
    governor: KnobPlan,
    min_freq: KnobPlan,
    power_policy: KnobPlan,
}

#[derive(Debug, Default)]
struct SysfsActivationPlan {
    cpufreq_policies: Vec<PlannedCpufreqPolicy>,
    cpufreq_boost: Vec<KnobPlan>,
    devfreq_devices: Vec<PlannedDevfreqDevice>,
    amdgpu_dpm: Vec<KnobPlan>,
    thp_shmem: Vec<KnobPlan>,
}

fn plan_sysfs_knob_with_current(
    sysfs_root: &Path,
    path: &Path,
    kind: SysfsKnobKind,
    current: String,
    target: &str,
    baseline: &mut BaselineMap,
) -> KnobPlan {
    let existing_orig = baseline.get(path).map(|(_, v)| v.clone());
    if current == target && existing_orig.is_none() {
        return KnobPlan::AlreadyOptimal;
    }

    let Some(canon) = validate_managed_sysfs_knob(sysfs_root, path, kind) else {
        return KnobPlan::Failed;
    };

    let fd = match open_sysfs_write_fd(&canon) {
        Ok(fd) => fd,
        Err(errno) if is_perm_errno(errno) => return KnobPlan::PermissionDenied,
        Err(libc::ENOENT | libc::ENODEV) => return KnobPlan::Missing,
        Err(_) => return KnobPlan::Failed,
    };

    let orig_val = existing_orig.unwrap_or_else(|| current.clone());
    baseline
        .entry(path.to_path_buf())
        .or_insert_with(|| (kind, orig_val.clone()));

    KnobPlan::Planned(PlannedKnob {
        kind,
        path: path.to_path_buf(),
        original_value: orig_val,
        current_value: current,
        target_value: target.to_string(),
        write_fd: fd,
    })
}

fn plan_sysfs_knob(
    sysfs_root: &Path,
    path: &Path,
    kind: SysfsKnobKind,
    target: &str,
    baseline: &mut BaselineMap,
) -> KnobPlan {
    let Some(current) = read_trimmed_file(path) else {
        return KnobPlan::Missing;
    };
    plan_sysfs_knob_with_current(sysfs_root, path, kind, current, target, baseline)
}

fn execute_planned_knob(
    plan: KnobPlan,
    override_target: Option<&str>,
    tolerate_kernel_already_target: bool,
    restore_map: &mut BTreeMap<PathBuf, SysfsRestoreEntry>,
) -> KnobApplyResult {
    match plan {
        KnobPlan::AlreadyOptimal => KnobApplyResult::AlreadyOptimal,
        KnobPlan::Missing => KnobApplyResult::Missing,
        KnobPlan::PermissionDenied => KnobApplyResult::PermissionDenied,
        KnobPlan::Failed => KnobApplyResult::Failed,
        KnobPlan::Planned(knob) => {
            let target = override_target.unwrap_or(&knob.target_value);
            if knob.current_value != target {
                if let Err(errno) = write_sysfs_fd(knob.write_fd.as_raw_fd(), target) {
                    let already_at_target = tolerate_kernel_already_target
                        && read_trimmed_file(&knob.path).as_deref() == Some(target);
                    if !already_at_target {
                        return if is_perm_errno(errno) {
                            KnobApplyResult::PermissionDenied
                        } else {
                            KnobApplyResult::Failed
                        };
                    }
                }
            }
            restore_map.insert(
                knob.path.clone(),
                SysfsRestoreEntry {
                    kind: knob.kind,
                    path: knob.path,
                    original_value: knob.original_value,
                    write_fd: knob.write_fd,
                },
            );
            KnobApplyResult::Updated
        }
    }
}

fn plan_all_sysfs_knobs(sysfs_root: &Path, baseline: &mut BaselineMap) -> SysfsActivationPlan {
    SysfsActivationPlan {
        cpufreq_policies: plan_cpufreq_policies(sysfs_root, baseline),
        cpufreq_boost: plan_cpufreq_boost(sysfs_root, baseline),
        devfreq_devices: plan_gpu_devfreq(sysfs_root, baseline),
        amdgpu_dpm: plan_amdgpu_dpm(sysfs_root, baseline),
        thp_shmem: plan_thp_shmem_enabled(
            sysfs_root,
            baseline,
            crate::thp_policy::probe_host_kernel_version(),
            crate::thp_policy::probe_host_page_size(),
        ),
    }
}

fn execute_sysfs_plan(
    plan: SysfsActivationPlan,
    restore_map: &mut BTreeMap<PathBuf, SysfsRestoreEntry>,
    report: &mut ActivationReport,
) {
    execute_cpufreq_policies(plan.cpufreq_policies, restore_map, &mut report.cpufreq);
    for knob in plan.cpufreq_boost {
        let r = execute_planned_knob(knob, None, false, restore_map);
        record_knob_summary(&mut report.cpufreq_boost, r);
    }
    execute_gpu_devfreq(plan.devfreq_devices, restore_map, &mut report.devfreq);
    for knob in plan.amdgpu_dpm {
        let r = execute_planned_knob(knob, None, false, restore_map);
        record_knob_summary(&mut report.amdgpu_dpm, r);
    }
    for knob in plan.thp_shmem {
        let r = execute_planned_knob(knob, None, false, restore_map);
        record_knob_summary(&mut report.thp_shmem, r);
    }
}

fn record_knob_summary(summary: &mut SysfsLayerSummary, res: KnobApplyResult) {
    match res {
        KnobApplyResult::Updated => summary.updated += 1,
        KnobApplyResult::AlreadyOptimal => summary.already_optimal += 1,
        KnobApplyResult::PermissionDenied => summary.permission_denied += 1,
        KnobApplyResult::Failed => summary.failed += 1,
        KnobApplyResult::Missing => {}
    }
}

fn list_contains_token(raw: Option<&str>, needle: &str) -> bool {
    raw.is_some_and(|s| s.split_whitespace().any(|tok| tok == needle))
}

fn parse_highest_freq_hz(raw: &str) -> Option<u64> {
    raw.split_whitespace()
        .filter_map(|tok| tok.parse::<u64>().ok())
        .filter(|&hz| hz > 0)
        .max()
}

/// Parses Arm Mali `device/power_policy` content (for example `"[coarse_demand] always_on"`),
/// returning `(active_policy, has_always_on)`.
fn parse_devfreq_power_policy(raw: &str) -> Option<(String, bool)> {
    let mut active: Option<&str> = None;
    let mut has_always_on = false;
    for tok in raw.split_whitespace() {
        let name = if let Some(inner) = tok.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if inner.is_empty()
                || active.is_some()
                || !inner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return None;
            }
            active = Some(inner);
            inner
        } else {
            tok
        };
        if name == "always_on" {
            has_always_on = true;
        }
    }
    active.map(|a| (a.to_string(), has_always_on))
}

// ---------------------------------------------------------------------------
// Linux cpufreq policies, boost, and intel_pstate no_turbo
// ---------------------------------------------------------------------------

fn plan_cpufreq_policies(
    sysfs_root: &Path,
    baseline: &mut BaselineMap,
) -> Vec<PlannedCpufreqPolicy> {
    let cpufreq_dir = sysfs_root.join("devices/system/cpu/cpufreq");
    let Ok(entries) = fs::read_dir(&cpufreq_dir) else {
        return Vec::new();
    };

    let mut policies: Vec<(u32, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix("policy") else {
            continue;
        };
        let Ok(idx) = suffix.parse::<u32>() else {
            continue;
        };
        let path = entry.path();
        if path.is_dir() {
            policies.push((idx, path));
        }
    }
    policies.sort_by_key(|(idx, _)| *idx);

    let mut out = Vec::with_capacity(policies.len());
    for (_, policy_dir) in policies {
        // Snapshot all original policy knobs (governor, max_freq, min_freq, EPP) BEFORE
        // writing any sysfs attribute so intel_pstate/amd-pstate active mode never clobbers
        // original EPP when scaling_governor transitions to "performance".
        let avail_govs = read_trimmed_file(&policy_dir.join("scaling_available_governors"));
        let gov = if list_contains_token(avail_govs.as_deref(), "performance") {
            plan_sysfs_knob(
                sysfs_root,
                &policy_dir.join("scaling_governor"),
                SysfsKnobKind::CpufreqGovernor,
                "performance",
                baseline,
            )
        } else {
            KnobPlan::Missing
        };

        let mut max_freq = KnobPlan::Missing;
        let mut min_freq = KnobPlan::Missing;
        let mut min_fallback_khz = None;
        if let Some(max_khz_str) = read_trimmed_file(&policy_dir.join("cpuinfo_max_freq")) {
            if let Ok(max_khz) = max_khz_str.parse::<u64>() {
                if max_khz > 0 {
                    let max_freq_path = policy_dir.join("scaling_max_freq");
                    let cur_max_khz = read_trimmed_file(&max_freq_path)
                        .and_then(|s| s.parse::<u64>().ok())
                        .filter(|&cur| cur > 0);
                    max_freq = plan_sysfs_knob(
                        sysfs_root,
                        &max_freq_path,
                        SysfsKnobKind::CpufreqMaxFreq,
                        &max_khz_str,
                        baseline,
                    );
                    let fallback_khz = cur_max_khz.map_or(max_khz, |cur| cur.min(max_khz));
                    min_fallback_khz = Some(fallback_khz);
                    let min_target_khz = match &max_freq {
                        KnobPlan::Planned(_) | KnobPlan::AlreadyOptimal | KnobPlan::Missing => {
                            max_khz
                        }
                        KnobPlan::PermissionDenied | KnobPlan::Failed => fallback_khz,
                    };
                    min_freq = plan_sysfs_knob(
                        sysfs_root,
                        &policy_dir.join("scaling_min_freq"),
                        SysfsKnobKind::CpufreqMinFreq,
                        &min_target_khz.to_string(),
                        baseline,
                    );
                }
            }
        }

        let avail_epp =
            read_trimmed_file(&policy_dir.join("energy_performance_available_preferences"));
        let epp = if list_contains_token(avail_epp.as_deref(), "performance") {
            plan_sysfs_knob(
                sysfs_root,
                &policy_dir.join("energy_performance_preference"),
                SysfsKnobKind::CpufreqEpp,
                "performance",
                baseline,
            )
        } else {
            KnobPlan::Missing
        };

        out.push(PlannedCpufreqPolicy {
            gov,
            max_freq,
            min_freq,
            min_fallback_khz,
            epp,
        });
    }
    out
}

fn execute_cpufreq_policies(
    policies: Vec<PlannedCpufreqPolicy>,
    restore_map: &mut BTreeMap<PathBuf, SysfsRestoreEntry>,
    summary: &mut SysfsLayerSummary,
) {
    for policy in policies {
        let mut policy_updated = false;
        let mut policy_optimal = false;
        let mut policy_denied = false;
        let mut policy_failed = false;

        let mut note = |r: KnobApplyResult| match r {
            KnobApplyResult::Updated => policy_updated = true,
            KnobApplyResult::AlreadyOptimal => policy_optimal = true,
            KnobApplyResult::PermissionDenied => policy_denied = true,
            KnobApplyResult::Failed => policy_failed = true,
            KnobApplyResult::Missing => {}
        };

        // 1. Set scaling_governor to "performance".
        let r_gov = execute_planned_knob(policy.gov, None, false, restore_map);
        note(r_gov);

        // 2. Raise scaling_max_freq BEFORE scaling_min_freq to avoid EINVAL when min > max.
        let r_max = execute_planned_knob(policy.max_freq, None, false, restore_map);
        note(r_max);

        let fallback_str = match r_max {
            KnobApplyResult::PermissionDenied | KnobApplyResult::Failed => {
                policy.min_fallback_khz.map(|khz| khz.to_string())
            }
            _ => None,
        };
        let r_min = execute_planned_knob(
            policy.min_freq,
            fallback_str.as_deref(),
            false,
            restore_map,
        );
        note(r_min);

        // 3. Set energy_performance_preference to "performance" (tolerating drivers that
        //    already forced EPP to "performance" when scaling_governor changed).
        let r_epp = execute_planned_knob(
            policy.epp,
            None,
            r_gov == KnobApplyResult::Updated,
            restore_map,
        );
        note(r_epp);

        if policy_updated {
            summary.updated += 1;
        } else if policy_optimal && !policy_denied && !policy_failed {
            summary.already_optimal += 1;
        } else if policy_denied {
            summary.permission_denied += 1;
        } else if policy_failed {
            summary.failed += 1;
        }
    }
}

fn plan_cpufreq_boost(sysfs_root: &Path, baseline: &mut BaselineMap) -> Vec<KnobPlan> {
    let boost_path = sysfs_root.join("devices/system/cpu/cpufreq/boost");
    let no_turbo_path = sysfs_root.join("devices/system/cpu/intel_pstate/no_turbo");
    vec![
        plan_sysfs_knob(
            sysfs_root,
            &boost_path,
            SysfsKnobKind::CpufreqBoost,
            "1",
            baseline,
        ),
        plan_sysfs_knob(
            sysfs_root,
            &no_turbo_path,
            SysfsKnobKind::CpufreqBoost,
            "0",
            baseline,
        ),
    ]
}

// ---------------------------------------------------------------------------
// Linux GPU devfreq (/sys/class/devfreq/*)
// ---------------------------------------------------------------------------

fn read_text_lossy_nul_split(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let mut s = String::with_capacity(bytes.len());
    for &b in &bytes {
        if b == 0 {
            s.push(' ');
        } else {
            s.push(b as char);
        }
    }
    Some(s)
}

fn has_drm_device_link(dev_dir: &Path) -> bool {
    let drm_dir = dev_dir.join("device/drm");
    let Ok(entries) = fs::read_dir(&drm_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if name.starts_with("card") || name.starts_with("renderD") {
                return true;
            }
        }
    }
    false
}

/// Identifies GPU devfreq nodes while avoiding unrelated thermal/DDR/bus/NPU devices.
pub fn is_gpu_devfreq_device(dev_dir: &Path, entry_name: &str) -> bool {
    if has_drm_device_link(dev_dir) {
        return true;
    }

    let name_lc = entry_name.to_ascii_lowercase();
    const NON_GPU_HINTS: &[&str] = &[
        "thermal", "cooling", "sensor", "dmc", "ddr", "emif", "noc", "cci", "npu", "rknpu",
        "isp", "vpu", "vdec", "venc", "hantro", "rga", "jpeg", "audio", "dsp",
    ];
    if NON_GPU_HINTS.iter().any(|h| name_lc.contains(h)) {
        return false;
    }

    if name_lc.ends_with(".gpu")
        || name_lc.starts_with("kgsl-3d")
        || name_lc.contains("mali")
        || name_lc.contains("panthor")
        || name_lc.contains("panfrost")
        || name_lc.contains("adreno")
        || name_lc.contains("v3d")
        || name_lc.contains("powervr")
    {
        return true;
    }

    let mut haystack = String::new();
    for rel in ["name", "device/of_node/compatible", "device/uevent"] {
        if let Some(text) = read_text_lossy_nul_split(&dev_dir.join(rel)) {
            haystack.push(' ');
            haystack.push_str(&text.to_ascii_lowercase());
        }
    }

    const GPU_MATCHES: &[&str] = &[
        "arm,mali",
        "panthor",
        "panfrost",
        "mali",
        "qcom,adreno",
        "qcom,kgsl-3d",
        "adreno",
        "kgsl-3d",
        "brcm,2712-v3d",
        "brcm,2711-v3d",
        "v3d",
        "img,img-axe",
        "img,gpu",
        "powervr",
        "pvrsrv",
        "vivante",
        "etnaviv",
        "lima",
    ];
    GPU_MATCHES.iter().any(|pat| haystack.contains(pat))
}

fn plan_gpu_devfreq(sysfs_root: &Path, baseline: &mut BaselineMap) -> Vec<PlannedDevfreqDevice> {
    let devfreq_root = sysfs_root.join("class/devfreq");
    let Ok(entries) = fs::read_dir(&devfreq_root) else {
        return Vec::new();
    };

    let mut devices: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let path = entry.path();
        if path.is_dir() && is_gpu_devfreq_device(&path, &name) {
            devices.push((name, path));
        }
    }
    devices.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::with_capacity(devices.len());
    for (_, dev_dir) in devices {
        let highest_freq = read_trimmed_file(&dev_dir.join("available_frequencies"))
            .as_deref()
            .and_then(parse_highest_freq_hz);
        let avail_govs = read_trimmed_file(&dev_dir.join("available_governors"));

        let mut max_freq = KnobPlan::Missing;
        if let Some(max_hz) = highest_freq {
            let max_freq_path = dev_dir.join("max_freq");
            if let Some(cur_max) =
                read_trimmed_file(&max_freq_path).and_then(|s| s.parse::<u64>().ok())
            {
                if cur_max > 0 && cur_max < max_hz {
                    max_freq = plan_sysfs_knob(
                        sysfs_root,
                        &max_freq_path,
                        SysfsKnobKind::DevfreqMaxFreq,
                        &max_hz.to_string(),
                        baseline,
                    );
                }
            }
        }

        let governor = if list_contains_token(avail_govs.as_deref(), "performance") {
            plan_sysfs_knob(
                sysfs_root,
                &dev_dir.join("governor"),
                SysfsKnobKind::DevfreqGovernor,
                "performance",
                baseline,
            )
        } else {
            KnobPlan::Missing
        };

        let governor_planned_ok =
            matches!(governor, KnobPlan::Planned(_) | KnobPlan::AlreadyOptimal);
        let min_freq = if !governor_planned_ok {
            if let Some(max_hz) = highest_freq {
                plan_sysfs_knob(
                    sysfs_root,
                    &dev_dir.join("min_freq"),
                    SysfsKnobKind::DevfreqMinFreq,
                    &max_hz.to_string(),
                    baseline,
                )
            } else {
                KnobPlan::Missing
            }
        } else {
            KnobPlan::Missing
        };

        let power_policy_path = dev_dir.join("device/power_policy");
        let power_policy = match read_trimmed_file(&power_policy_path)
            .as_deref()
            .and_then(parse_devfreq_power_policy)
        {
            Some((active, true)) => plan_sysfs_knob_with_current(
                sysfs_root,
                &power_policy_path,
                SysfsKnobKind::DevfreqPowerPolicy,
                active,
                "always_on",
                baseline,
            ),
            _ => KnobPlan::Missing,
        };

        out.push(PlannedDevfreqDevice {
            max_freq,
            governor,
            min_freq,
            power_policy,
        });
    }
    out
}

fn execute_gpu_devfreq(
    devices: Vec<PlannedDevfreqDevice>,
    restore_map: &mut BTreeMap<PathBuf, SysfsRestoreEntry>,
    summary: &mut SysfsLayerSummary,
) {
    for dev in devices {
        let mut dev_updated = false;
        let mut dev_optimal = false;
        let mut dev_denied = false;
        let mut dev_failed = false;

        let mut note = |r: KnobApplyResult| match r {
            KnobApplyResult::Updated => dev_updated = true,
            KnobApplyResult::AlreadyOptimal => dev_optimal = true,
            KnobApplyResult::PermissionDenied => dev_denied = true,
            KnobApplyResult::Failed => dev_failed = true,
            KnobApplyResult::Missing => {}
        };

        note(execute_planned_knob(dev.max_freq, None, false, restore_map));
        note(execute_planned_knob(dev.governor, None, false, restore_map));
        note(execute_planned_knob(dev.min_freq, None, false, restore_map));
        note(execute_planned_knob(
            dev.power_policy,
            None,
            false,
            restore_map,
        ));

        if dev_updated {
            summary.updated += 1;
        } else if dev_optimal && !dev_denied && !dev_failed {
            summary.already_optimal += 1;
        } else if dev_denied {
            summary.permission_denied += 1;
        } else if dev_failed {
            summary.failed += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Linux DRM amdgpu DPM (/sys/class/drm/card*/device/power_dpm_force_performance_level)
// ---------------------------------------------------------------------------

fn plan_amdgpu_dpm(sysfs_root: &Path, baseline: &mut BaselineMap) -> Vec<KnobPlan> {
    let drm_dir = sysfs_root.join("class/drm");
    let Ok(entries) = fs::read_dir(&drm_dir) else {
        return Vec::new();
    };

    let mut cards: Vec<(u32, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix("card") else {
            continue;
        };
        let Ok(idx) = suffix.parse::<u32>() else {
            continue;
        };
        let dpm_path = entry.path().join("device/power_dpm_force_performance_level");
        if dpm_path.exists() {
            cards.push((idx, dpm_path));
        }
    }
    cards.sort_by_key(|(idx, _)| *idx);

    cards
        .into_iter()
        .map(|(_, dpm_path)| {
            plan_sysfs_knob(
                sysfs_root,
                &dpm_path,
                SysfsKnobKind::AmdgpuDpm,
                "high",
                baseline,
            )
        })
        .collect()
}

/// Plans promoting `/sys/kernel/mm/transparent_hugepage/shmem_enabled` from `never` to `advise`
/// when running on a Linux kernel safe for shmem THP + `udmabuf` (4 KiB pages, >= 6.6, excluding
/// buggy 6.11..=7.1), restoring `never` cleanly on `Drop`.
fn plan_thp_shmem_enabled(
    sysfs_root: &Path,
    baseline: &mut BaselineMap,
    kernel_version: Option<(u32, u32)>,
    host_page_size: usize,
) -> Vec<KnobPlan> {
    use crate::thp_policy::{
        is_udmabuf_shmem_thp_bug_kernel, parse_shmem_enabled_sysfs, ShmemThpMode,
        MIN_HOST_PAGE_SIZE, MIN_UDMABUF_SHMEM_THP_KERNEL,
    };
    if host_page_size != MIN_HOST_PAGE_SIZE {
        return Vec::new();
    }
    let Some(ver) = kernel_version else {
        return Vec::new();
    };
    if ver < MIN_UDMABUF_SHMEM_THP_KERNEL || is_udmabuf_shmem_thp_bug_kernel(ver) {
        return Vec::new();
    }
    let path = sysfs_root.join("kernel/mm/transparent_hugepage/shmem_enabled");
    let Some(raw) = read_trimmed_file(&path) else {
        return Vec::new();
    };
    match parse_shmem_enabled_sysfs(&raw) {
        ShmemThpMode::Always
        | ShmemThpMode::WithinSize
        | ShmemThpMode::Advise
        | ShmemThpMode::Force => vec![KnobPlan::AlreadyOptimal],
        ShmemThpMode::Never => {
            if !raw.split_whitespace().any(|tok| tok == "advise") {
                return Vec::new();
            }
            vec![plan_sysfs_knob_with_current(
                sysfs_root,
                &path,
                SysfsKnobKind::ThpShmemEnabled,
                "never".to_string(),
                "advise",
                baseline,
            )]
        }
        ShmemThpMode::Deny | ShmemThpMode::Unavailable => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// macOS IOKit power assertion (dynamic lookup, zero extra link flags)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod macos_iokit {
    use std::ffi::c_void;
    use std::sync::OnceLock;

    use super::LayerOutcome;

    type CFAllocatorRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFTypeRef = *const c_void;
    type CFIndex = isize;
    type CFStringEncoding = u32;
    type IOPMAssertionLevel = u32;
    type IOPMAssertionID = u32;
    type IOReturn = i32;

    const CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
    const IOPM_ASSERTION_LEVEL_ON: IOPMAssertionLevel = 255;
    const ASSERTION_TYPE: &str = "PreventUserIdleSystemSleep";
    const ASSERTION_NAME: &str = "kido-vmm performance profile";

    type FnCfStringCreateWithBytes = unsafe extern "C" fn(
        CFAllocatorRef,
        *const u8,
        CFIndex,
        CFStringEncoding,
        u8,
    ) -> CFStringRef;
    type FnCfRelease = unsafe extern "C" fn(CFTypeRef);
    type FnIopmCreate = unsafe extern "C" fn(
        CFStringRef,
        IOPMAssertionLevel,
        CFStringRef,
        *mut IOPMAssertionID,
    ) -> IOReturn;
    type FnIopmRelease = unsafe extern "C" fn(IOPMAssertionID) -> IOReturn;

    struct IokitSymbols {
        cf_string_create: FnCfStringCreateWithBytes,
        cf_release: FnCfRelease,
        iopm_create: FnIopmCreate,
        iopm_release: FnIopmRelease,
    }

    static SYMBOLS: OnceLock<Option<IokitSymbols>> = OnceLock::new();

    fn load_symbols() -> Option<&'static IokitSymbols> {
        SYMBOLS
            .get_or_init(|| unsafe {
                let cf_handle = libc::dlopen(
                    c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                );
                let io_handle = libc::dlopen(
                    c"/System/Library/Frameworks/IOKit.framework/IOKit".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                );
                if cf_handle.is_null() || io_handle.is_null() {
                    return None;
                }
                let p_cf_str = libc::dlsym(cf_handle, c"CFStringCreateWithBytes".as_ptr());
                let p_cf_rel = libc::dlsym(cf_handle, c"CFRelease".as_ptr());
                let p_io_create =
                    libc::dlsym(io_handle, c"IOPMAssertionCreateWithName".as_ptr());
                let p_io_rel = libc::dlsym(io_handle, c"IOPMAssertionRelease".as_ptr());
                if p_cf_str.is_null()
                    || p_cf_rel.is_null()
                    || p_io_create.is_null()
                    || p_io_rel.is_null()
                {
                    return None;
                }
                Some(IokitSymbols {
                    cf_string_create: std::mem::transmute::<*mut c_void, FnCfStringCreateWithBytes>(
                        p_cf_str,
                    ),
                    cf_release: std::mem::transmute::<*mut c_void, FnCfRelease>(p_cf_rel),
                    iopm_create: std::mem::transmute::<*mut c_void, FnIopmCreate>(p_io_create),
                    iopm_release: std::mem::transmute::<*mut c_void, FnIopmRelease>(p_io_rel),
                })
            })
            .as_ref()
    }

    pub(super) fn create_prevent_idle_sleep_assertion() -> Result<u32, LayerOutcome> {
        let Some(syms) = load_symbols() else {
            return Err(LayerOutcome::Unavailable);
        };
        unsafe {
            let cf_type = (syms.cf_string_create)(
                std::ptr::null(),
                ASSERTION_TYPE.as_ptr(),
                ASSERTION_TYPE.len() as CFIndex,
                CF_STRING_ENCODING_UTF8,
                0,
            );
            if cf_type.is_null() {
                return Err(LayerOutcome::Failed);
            }
            let cf_name = (syms.cf_string_create)(
                std::ptr::null(),
                ASSERTION_NAME.as_ptr(),
                ASSERTION_NAME.len() as CFIndex,
                CF_STRING_ENCODING_UTF8,
                0,
            );
            if cf_name.is_null() {
                (syms.cf_release)(cf_type);
                return Err(LayerOutcome::Failed);
            }
            let mut assertion_id: IOPMAssertionID = 0;
            let rc = (syms.iopm_create)(
                cf_type,
                IOPM_ASSERTION_LEVEL_ON,
                cf_name,
                &mut assertion_id,
            );
            (syms.cf_release)(cf_name);
            (syms.cf_release)(cf_type);
            if rc == 0 {
                Ok(assertion_id)
            } else {
                Err(LayerOutcome::Failed)
            }
        }
    }

    pub(super) fn release_assertion(assertion_id: u32) {
        if let Some(syms) = load_symbols() {
            unsafe {
                let _ = (syms.iopm_release)(assertion_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "kido-power-test-{}-{}-{label}",
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            // Restore write permissions recursively so tempdir cleanup never fails on RO fixtures.
            fn make_writable(p: &Path) {
                if let Ok(entries) = fs::read_dir(p) {
                    for e in entries.flatten() {
                        let ep = e.path();
                        let _ = fs::set_permissions(&ep, fs::Permissions::from_mode(0o700));
                        if ep.is_dir() {
                            make_writable(&ep);
                        }
                    }
                }
            }
            make_writable(&self.0);
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_fixture(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn read_fixture(path: &Path) -> String {
        fs::read_to_string(path).unwrap().trim().to_string()
    }

    #[test]
    fn power_profile_parsing_and_env_precedence() {
        assert_eq!(PowerProfile::parse("auto").unwrap(), PowerProfile::Auto);
        assert_eq!(PowerProfile::parse("AUTO").unwrap(), PowerProfile::Auto);
        assert_eq!(
            PowerProfile::parse("performance").unwrap(),
            PowerProfile::Performance
        );
        assert_eq!(
            PowerProfile::parse("  Performance ").unwrap(),
            PowerProfile::Performance
        );
        assert!(PowerProfile::parse("powersave").is_err());
        assert!(PowerProfile::parse("").is_err());

        // CLI wins over env var (even if env var is invalid or opposite).
        assert_eq!(
            PowerProfile::resolve(Some("auto"), Some("performance")).unwrap(),
            PowerProfile::Auto
        );
        assert_eq!(
            PowerProfile::resolve(Some("performance"), Some("bogus")).unwrap(),
            PowerProfile::Performance
        );
        // Env var applies when CLI is omitted.
        assert_eq!(
            PowerProfile::resolve(None, Some("performance")).unwrap(),
            PowerProfile::Performance
        );
        assert_eq!(
            PowerProfile::resolve(None, Some("")).unwrap(),
            PowerProfile::Auto
        );
        assert!(PowerProfile::resolve(None, Some("invalid")).is_err());
        assert_eq!(PowerProfile::resolve(None, None).unwrap(), PowerProfile::Auto);
    }

    #[test]
    fn cpufreq_multi_policy_boost_and_restore_ordering() {
        let tmp = TestDir::new("cpufreq");
        let sys = tmp.path().join("sys");
        let coord = tmp.path().join("coord");

        // Policy 0: schedutil + EPP + lowered scaling_max_freq.
        let p0 = sys.join("devices/system/cpu/cpufreq/policy0");
        write_fixture(&p0.join("scaling_available_governors"), "powersave performance schedutil\n");
        write_fixture(&p0.join("scaling_governor"), "schedutil\n");
        write_fixture(&p0.join("cpuinfo_max_freq"), "2600000\n");
        write_fixture(&p0.join("scaling_max_freq"), "2200000\n");
        write_fixture(&p0.join("scaling_min_freq"), "800000\n");
        write_fixture(
            &p0.join("energy_performance_available_preferences"),
            "default performance balance_performance power\n",
        );
        write_fixture(&p0.join("energy_performance_preference"), "balance_performance\n");

        // Policy 1: no "performance" governor available (e.g. cppc/scmi quirk), still raises min_freq.
        let p1 = sys.join("devices/system/cpu/cpufreq/policy1");
        write_fixture(&p1.join("scaling_available_governors"), "schedutil powersave\n");
        write_fixture(&p1.join("scaling_governor"), "schedutil\n");
        write_fixture(&p1.join("cpuinfo_max_freq"), "1800000\n");
        write_fixture(&p1.join("scaling_max_freq"), "1800000\n");
        write_fixture(&p1.join("scaling_min_freq"), "600000\n");

        // Global boost + intel_pstate no_turbo.
        let boost = sys.join("devices/system/cpu/cpufreq/boost");
        let no_turbo = sys.join("devices/system/cpu/intel_pstate/no_turbo");
        write_fixture(&boost, "0\n");
        write_fixture(&no_turbo, "1\n");

        // Simulated /dev/cpu_dma_latency file.
        let dma = tmp.path().join("cpu_dma_latency");
        write_fixture(&dma, "");

        let cfg = LinuxPowerConfig {
            sysfs_root: sys.clone(),
            dev_cpu_dma_latency: Some(dma.clone()),
            dbus_socket: None,
            coord_dir: Some(coord),
            boot_id_path: None,
        };

        {
            let guard = PowerProfileGuard::activate_linux_with_config(&cfg);
            assert_eq!(guard.report().cpu_dma_latency, LayerOutcome::Active);
            assert_eq!(guard.report().cpufreq.updated, 2);
            assert_eq!(guard.report().cpufreq_boost.updated, 2);
            assert_eq!(fs::read(&dma).unwrap(), 0i32.to_ne_bytes());

            assert_eq!(read_fixture(&p0.join("scaling_governor")), "performance");
            assert_eq!(read_fixture(&p0.join("scaling_max_freq")), "2600000");
            assert_eq!(read_fixture(&p0.join("scaling_min_freq")), "2600000");
            assert_eq!(
                read_fixture(&p0.join("energy_performance_preference")),
                "performance"
            );

            assert_eq!(read_fixture(&p1.join("scaling_governor")), "schedutil");
            assert_eq!(read_fixture(&p1.join("scaling_max_freq")), "1800000");
            assert_eq!(read_fixture(&p1.join("scaling_min_freq")), "1800000");

            assert_eq!(read_fixture(&boost), "1");
            assert_eq!(read_fixture(&no_turbo), "0");

            // Verify strict restore ordering: min < max < governor < epp < boost.
            let order = guard.planned_restore_order();
            let pos = |k: SysfsKnobKind, p: PathBuf| {
                order
                    .iter()
                    .position(|(ok, op)| *ok == k && *op == p)
                    .unwrap()
            };
            assert!(
                pos(SysfsKnobKind::CpufreqMinFreq, p0.join("scaling_min_freq"))
                    < pos(SysfsKnobKind::CpufreqMaxFreq, p0.join("scaling_max_freq"))
            );
            assert!(
                pos(SysfsKnobKind::CpufreqMaxFreq, p0.join("scaling_max_freq"))
                    < pos(SysfsKnobKind::CpufreqGovernor, p0.join("scaling_governor"))
            );
            assert!(
                pos(SysfsKnobKind::CpufreqGovernor, p0.join("scaling_governor"))
                    < pos(
                        SysfsKnobKind::CpufreqEpp,
                        p0.join("energy_performance_preference")
                    )
            );
        }

        // Everything restored cleanly on Drop.
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "schedutil");
        assert_eq!(read_fixture(&p0.join("scaling_max_freq")), "2200000");
        assert_eq!(read_fixture(&p0.join("scaling_min_freq")), "800000");
        assert_eq!(
            read_fixture(&p0.join("energy_performance_preference")),
            "balance_performance"
        );
        assert_eq!(read_fixture(&p1.join("scaling_min_freq")), "600000");
        assert_eq!(read_fixture(&boost), "0");
        assert_eq!(read_fixture(&no_turbo), "1");
    }

    #[test]
    fn devfreq_gpu_discovery_zero_bounds_unsorted_freqs_and_restore() {
        let tmp = TestDir::new("devfreq");
        let sys = tmp.path().join("sys");
        let coord = tmp.path().join("coord");

        // 1. Mali GPU (coarse_demand -> performance) behind a Linux-style class symlink,
        //    with min_freq=0, max_freq=0, and descending available_frequencies.
        let mali_real = sys.join("devices/platform/15000000.gpu/devfreq/15000000.gpu");
        write_fixture(
            &mali_real.join("device/of_node/compatible"),
            "arm,mali-valhall-csf\0",
        );
        write_fixture(
            &mali_real.join("available_governors"),
            "coarse_demand simple_ondemand performance powersave\n",
        );
        write_fixture(
            &mali_real.join("available_frequencies"),
            "1000000000 800000000 600000000 300000000\n",
        );
        write_fixture(&mali_real.join("governor"), "coarse_demand\n");
        write_fixture(&mali_real.join("min_freq"), "0\n");
        write_fixture(&mali_real.join("max_freq"), "0\n");
        let mali = sys.join("class/devfreq/15000000.gpu");
        fs::create_dir_all(mali.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&mali_real, &mali).unwrap();

        // 1b. DRM-linked devfreq node with generic name (matched via device/drm/card0).
        let drm_df = sys.join("class/devfreq/1002000000.core");
        fs::create_dir_all(drm_df.join("device/drm/card0")).unwrap();
        write_fixture(&drm_df.join("available_governors"), "simple_ondemand performance\n");
        write_fixture(&drm_df.join("governor"), "simple_ondemand\n");
        write_fixture(&drm_df.join("min_freq"), "0\n");
        write_fixture(&drm_df.join("max_freq"), "0\n");

        // 2. Adreno GPU without "performance" governor (pins min_freq after uncapping max_freq).
        let adreno = sys.join("class/devfreq/kgsl-3d0");
        write_fixture(&adreno.join("available_governors"), "msm-adreno-tz\n");
        write_fixture(
            &adreno.join("available_frequencies"),
            "315000000 650000000 500000000\n",
        );
        write_fixture(&adreno.join("governor"), "msm-adreno-tz\n");
        write_fixture(&adreno.join("min_freq"), "0\n");
        write_fixture(&adreno.join("max_freq"), "500000000\n");

        // 3. Unrelated DDR/DMC devfreq node MUST NOT be touched.
        let dmc = sys.join("class/devfreq/dmc");
        write_fixture(&dmc.join("available_governors"), "dmc_ondemand performance\n");
        write_fixture(&dmc.join("governor"), "dmc_ondemand\n");
        write_fixture(&dmc.join("min_freq"), "0\n");
        write_fixture(&dmc.join("max_freq"), "0\n");

        // 4. Unrelated thermal node mentioning gpu-thermal MUST NOT be touched.
        let thermal = sys.join("class/devfreq/gpu-thermal");
        write_fixture(&thermal.join("available_governors"), "performance\n");
        write_fixture(&thermal.join("governor"), "simple_ondemand\n");

        let cfg = LinuxPowerConfig {
            sysfs_root: sys.clone(),
            dev_cpu_dma_latency: None,
            dbus_socket: None,
            coord_dir: Some(coord),
            boot_id_path: None,
        };

        {
            let guard = PowerProfileGuard::activate_linux_with_config(&cfg);
            assert_eq!(guard.report().devfreq.updated, 3);

            assert_eq!(read_fixture(&mali.join("governor")), "performance");
            assert_eq!(read_fixture(&mali.join("min_freq")), "0");
            assert_eq!(read_fixture(&mali.join("max_freq")), "0");
            assert_eq!(read_fixture(&drm_df.join("governor")), "performance");

            assert_eq!(read_fixture(&adreno.join("governor")), "msm-adreno-tz");
            assert_eq!(read_fixture(&adreno.join("max_freq")), "650000000");
            assert_eq!(read_fixture(&adreno.join("min_freq")), "650000000");

            // Non-GPU nodes untouched.
            assert_eq!(read_fixture(&dmc.join("governor")), "dmc_ondemand");
            assert_eq!(read_fixture(&thermal.join("governor")), "simple_ondemand");

            // Restore order: devfreq min_freq < max_freq < governor.
            let order = guard.planned_restore_order();
            let p_min = order
                .iter()
                .position(|(k, p)| *k == SysfsKnobKind::DevfreqMinFreq && *p == adreno.join("min_freq"))
                .unwrap();
            let p_max = order
                .iter()
                .position(|(k, p)| *k == SysfsKnobKind::DevfreqMaxFreq && *p == adreno.join("max_freq"))
                .unwrap();
            let p_gov = order
                .iter()
                .position(|(k, p)| *k == SysfsKnobKind::DevfreqGovernor && *p == mali.join("governor"))
                .unwrap();
            assert!(p_min < p_max);
            assert!(p_max < p_gov);
        }

        assert_eq!(read_fixture(&mali.join("governor")), "coarse_demand");
        assert_eq!(read_fixture(&drm_df.join("governor")), "simple_ondemand");
        assert_eq!(read_fixture(&adreno.join("min_freq")), "0");
        assert_eq!(read_fixture(&adreno.join("max_freq")), "500000000");
    }

    #[test]
    fn amdgpu_dpm_auto_to_high_and_restore() {
        let tmp = TestDir::new("amdgpu");
        let sys = tmp.path().join("sys");
        let coord = tmp.path().join("coord");

        let dpm = sys.join("class/drm/card0/device/power_dpm_force_performance_level");
        write_fixture(&dpm, "auto\n");
        // Connector symlink-like directory name must be ignored.
        let conn = sys.join("class/drm/card0-DP-1/device/power_dpm_force_performance_level");
        write_fixture(&conn, "auto\n");

        let cfg = LinuxPowerConfig {
            sysfs_root: sys.clone(),
            dev_cpu_dma_latency: None,
            dbus_socket: None,
            coord_dir: Some(coord),
            boot_id_path: None,
        };

        {
            let guard = PowerProfileGuard::activate_linux_with_config(&cfg);
            assert_eq!(guard.report().amdgpu_dpm.updated, 1);
            assert_eq!(read_fixture(&dpm), "high");
            assert_eq!(read_fixture(&conn), "auto");
        }
        assert_eq!(read_fixture(&dpm), "auto");
    }

    #[test]
    fn concurrent_multi_vm_refcount_and_crash_baseline_recovery() {
        let tmp = TestDir::new("multi-vm");
        let sys = tmp.path().join("sys");
        let coord = tmp.path().join("coord");

        let p0 = sys.join("devices/system/cpu/cpufreq/policy0");
        write_fixture(&p0.join("scaling_available_governors"), "schedutil performance\n");
        write_fixture(&p0.join("scaling_governor"), "schedutil\n");
        write_fixture(&p0.join("cpuinfo_max_freq"), "2600000\n");
        write_fixture(&p0.join("scaling_max_freq"), "2600000\n");
        write_fixture(&p0.join("scaling_min_freq"), "800000\n");

        let cfg = LinuxPowerConfig {
            sysfs_root: sys.clone(),
            dev_cpu_dma_latency: None,
            dbus_socket: None,
            coord_dir: Some(coord.clone()),
            boot_id_path: None,
        };

        // Case 1: VM 1 starts, then VM 2 starts, then VM 1 exits FIRST.
        // Host MUST stay in performance until VM 2 exits, then restore to schedutil/800000.
        let guard1 = PowerProfileGuard::activate_linux_with_config(&cfg);
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "performance");
        assert_eq!(read_fixture(&p0.join("scaling_min_freq")), "2600000");

        let guard2 = PowerProfileGuard::activate_linux_with_config(&cfg);
        assert!(guard2.report().cpufreq.shared_existing >= 2);
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "performance");

        drop(guard1);
        // VM 2 is still running: host MUST NOT have been reverted by VM 1!
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "performance");
        assert_eq!(read_fixture(&p0.join("scaling_min_freq")), "2600000");

        drop(guard2);
        // VM 2 was last holder: host MUST now be restored to true original baseline!
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "schedutil");
        assert_eq!(read_fixture(&p0.join("scaling_min_freq")), "800000");

        // Case 2: Simulate SIGKILL crash (sysfs stuck at "performance", baseline.state intact,
        // holders.lock unlocked because kernel closed crashed process FDs).
        let mut stale_baseline = BaselineMap::new();
        stale_baseline.insert(
            p0.join("scaling_governor"),
            (SysfsKnobKind::CpufreqGovernor, "schedutil".to_string()),
        );
        stale_baseline.insert(
            p0.join("scaling_min_freq"),
            (SysfsKnobKind::CpufreqMinFreq, "800000".to_string()),
        );
        fs::write(coord.join("baseline.state"), serialize_baseline(&stale_baseline)).unwrap();
        write_fixture(&p0.join("scaling_governor"), "performance\n");
        write_fixture(&p0.join("scaling_min_freq"), "2600000\n");

        {
            let guard3 = PowerProfileGuard::activate_linux_with_config(&cfg);
            assert_eq!(read_fixture(&p0.join("scaling_governor")), "performance");
            assert_eq!(read_fixture(&p0.join("scaling_min_freq")), "2600000");
            drop(guard3);
        }
        // Clean exit of guard3 recovers and restores the pre-crash host baseline!
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "schedutil");
        assert_eq!(read_fixture(&p0.join("scaling_min_freq")), "800000");
        assert!(fs::read_to_string(coord.join("baseline.state"))
            .unwrap()
            .trim()
            .is_empty());
    }

    #[test]
    fn read_only_and_missing_paths_fail_open_gracefully() {
        let tmp = TestDir::new("readonly");
        let sys = tmp.path().join("sys");
        let coord = tmp.path().join("coord");

        let p0 = sys.join("devices/system/cpu/cpufreq/policy0");
        write_fixture(&p0.join("scaling_available_governors"), "schedutil performance\n");
        write_fixture(&p0.join("scaling_governor"), "schedutil\n");
        write_fixture(&p0.join("cpuinfo_max_freq"), "2400000\n");
        write_fixture(&p0.join("scaling_max_freq"), "2400000\n");
        write_fixture(&p0.join("scaling_min_freq"), "800000\n");

        // Make governor and min_freq read-only (non-root simulation).
        let is_root = unsafe { libc::geteuid() } == 0;
        if !is_root {
            fs::set_permissions(p0.join("scaling_governor"), fs::Permissions::from_mode(0o444))
                .unwrap();
            fs::set_permissions(p0.join("scaling_min_freq"), fs::Permissions::from_mode(0o444))
                .unwrap();
        }

        let cfg = LinuxPowerConfig {
            sysfs_root: sys.clone(),
            dev_cpu_dma_latency: Some(tmp.path().join("missing_dma_latency")),
            dbus_socket: Some(tmp.path().join("missing_dbus.sock")),
            coord_dir: Some(coord),
            boot_id_path: None,
        };

        let guard = PowerProfileGuard::activate_linux_with_config(&cfg);
        assert_eq!(guard.report().cpu_dma_latency, LayerOutcome::Unavailable);
        assert_eq!(guard.report().dbus_hold, LayerOutcome::Unavailable);
        if !is_root {
            assert_eq!(guard.report().cpufreq.permission_denied, 1);
            assert_eq!(read_fixture(&p0.join("scaling_governor")), "schedutil");
        }
        drop(guard);
    }

    #[test]
    fn dbus_v1_method_call_framing_alignment_and_roundtrip_with_fallback() {
        // 1. Verify exact D-Bus v1 binary framing and 8-byte header alignment.
        let body = encode_dbus_hold_profile_body("performance", PPD_HOLD_REASON, PPD_HOLD_APP_ID);
        let msg = encode_dbus_method_call(
            2,
            0,
            PPD_PRIMARY_DEST,
            PPD_PRIMARY_PATH,
            PPD_PRIMARY_IFACE,
            "HoldProfile",
            Some("sss"),
            &body,
        );
        assert_eq!(msg[0], b'l');
        assert_eq!(msg[1], DBUS_MSG_METHOD_CALL);
        assert_eq!(msg[2], 0);
        assert_eq!(msg[3], 1);
        let body_len = u32::from_le_bytes(msg[4..8].try_into().unwrap()) as usize;
        let serial = u32::from_le_bytes(msg[8..12].try_into().unwrap());
        let array_len = u32::from_le_bytes(msg[12..16].try_into().unwrap()) as usize;
        assert_eq!(body_len, body.len());
        assert_eq!(serial, 2);
        let header_total = align_up(16 + array_len, 8);
        assert_eq!(header_total % 8, 0);
        assert_eq!(msg.len(), header_total + body_len);
        assert_eq!(&msg[header_total..], body.as_slice());

        // Verify UID EXTERNAL hex encoding matches D-Bus spec (ASCII digits hex-encoded).
        assert_eq!(encode_uid_external_hex(0), "30");
        assert_eq!(encode_uid_external_hex(1000), "31303030");

        // 2. End-to-end live Unix socket mock D-Bus server testing:
        //    AUTH EXTERNAL -> BEGIN -> Hello (+ unsolicited NameAcquired signal) ->
        //    primary UPower ERROR -> legacy net.hadess HoldProfile -> cookie -> ReleaseProfile on Drop.
        let tmp = TestDir::new("dbus-mock");
        let sock_path = tmp.path().join("system_bus_socket");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            conn.set_write_timeout(Some(Duration::from_secs(2))).unwrap();

            // Read NUL + AUTH EXTERNAL <hex>\r\n
            let srv_deadline = Instant::now() + Duration::from_secs(2);
            let mut nul = [0u8; 1];
            conn.read_exact(&mut nul).unwrap();
            assert_eq!(nul[0], 0);
            let auth_line = read_sasl_line(&mut conn, srv_deadline).unwrap();
            assert!(auth_line.starts_with("AUTH EXTERNAL "));
            conn.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .unwrap();

            let begin_line = read_sasl_line(&mut conn, srv_deadline).unwrap();
            assert_eq!(begin_line, "BEGIN");

            // Expect Hello (serial 1).
            let m1 = read_dbus_message(&mut conn).unwrap();
            assert_eq!(m1.msg_type, DBUS_MSG_METHOD_CALL);

            // Send unsolicited SIGNAL first (serial 99, no reply_serial), then METHOD_RETURN for serial 1.
            let sig = build_mock_reply(4, 99, None, &[]);
            conn.write_all(&sig).unwrap();
            let hello_ret = build_mock_reply(DBUS_MSG_METHOD_RETURN, 100, Some(1), &[]);
            conn.write_all(&hello_ret).unwrap();

            // Expect primary HoldProfile (serial 2) -> return ERROR to trigger legacy fallback.
            let m2 = read_dbus_message(&mut conn).unwrap();
            assert_eq!(m2.msg_type, DBUS_MSG_METHOD_CALL);
            let err_reply = build_mock_reply(DBUS_MSG_ERROR, 101, Some(2), &[]);
            conn.write_all(&err_reply).unwrap();

            // Expect legacy net.hadess HoldProfile (serial 3) -> return cookie 42u32.
            let m3 = read_dbus_message(&mut conn).unwrap();
            assert_eq!(m3.msg_type, DBUS_MSG_METHOD_CALL);
            let cookie_body = 42u32.to_le_bytes();
            let ok_reply = build_mock_reply(DBUS_MSG_METHOD_RETURN, 102, Some(3), &cookie_body);
            conn.write_all(&ok_reply).unwrap();

            // Expect ReleaseProfile(42u32) on Drop.
            let m4 = read_dbus_message(&mut conn).unwrap();
            assert_eq!(m4.msg_type, DBUS_MSG_METHOD_CALL);
            assert_eq!(m4.body, 42u32.to_le_bytes());
        });

        let cfg = LinuxPowerConfig {
            sysfs_root: tmp.path().join("empty_sys"),
            dev_cpu_dma_latency: None,
            dbus_socket: Some(sock_path),
            coord_dir: None,
            boot_id_path: None,
        };
        {
            let guard = PowerProfileGuard::activate_linux_with_config(&cfg);
            assert_eq!(guard.report().dbus_hold, LayerOutcome::Active);
            let handle = guard.dbus_hold.as_ref().unwrap();
            assert_eq!(handle.dest, PPD_LEGACY_DEST);
            assert_eq!(handle.cookie, 42);
        }
        server.join().unwrap();
    }

    fn build_mock_reply(
        msg_type: u8,
        serial: u32,
        reply_serial: Option<u32>,
        body: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![b'l', msg_type, 0, 1];
        buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
        buf.extend_from_slice(&serial.to_le_bytes());
        let len_pos = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes());
        let start = buf.len();
        if let Some(rs) = reply_serial {
            pad_to(&mut buf, 8);
            buf.push(DBUS_FIELD_REPLY_SERIAL);
            buf.push(1);
            buf.push(b'u');
            buf.push(0);
            buf.extend_from_slice(&rs.to_le_bytes());
        }
        let arr_len = (buf.len() - start) as u32;
        buf[len_pos..len_pos + 4].copy_from_slice(&arr_len.to_le_bytes());
        pad_to(&mut buf, 8);
        buf.extend_from_slice(body);
        buf
    }

    #[test]
    fn auto_profile_is_complete_noop() {
        let guard = PowerProfileGuard::activate(PowerProfile::Auto);
        assert_eq!(guard.profile(), PowerProfile::Auto);
        assert_eq!(guard.report(), ActivationReport::default());
        assert!(guard.cpu_dma_latency_fd.is_none());
        assert!(guard.dbus_hold.is_none());
        assert!(guard.coord.is_none());
        assert!(guard.restore_entries.is_empty());
        drop(guard);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_iokit_power_assertion_activate_and_drop() {
        let guard = PowerProfileGuard::activate_macos();
        assert_eq!(guard.profile(), PowerProfile::Performance);
        assert_eq!(guard.report().macos_assertion, LayerOutcome::Active);
        assert!(guard.macos_assertion.is_some());
        drop(guard);
    }

    #[test]
    fn coord_dir_rejects_symlink_and_permissive_modes_and_untrusted_baseline_paths() {
        let tmp = TestDir::new("coord-security");
        let sys = tmp.path().join("sys");
        let p0 = sys.join("devices/system/cpu/cpufreq/policy0");
        write_fixture(&p0.join("scaling_available_governors"), "schedutil performance\n");
        write_fixture(&p0.join("scaling_governor"), "schedutil\n");

        // 1. Symlink coordination directory MUST be rejected.
        let real_target = tmp.path().join("real_coord");
        fs::create_dir_all(&real_target).unwrap();
        fs::set_permissions(&real_target, fs::Permissions::from_mode(0o700)).unwrap();
        let sym_coord = tmp.path().join("sym_coord");
        std::os::unix::fs::symlink(&real_target, &sym_coord).unwrap();
        assert!(open_coord_handles(&sym_coord).is_none());

        // 2. Permissive (0o755 / 0o777) pre-created directory MUST be rejected.
        let perm_coord = tmp.path().join("perm_coord");
        fs::create_dir_all(&perm_coord).unwrap();
        fs::set_permissions(&perm_coord, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_coord_handles(&perm_coord).is_none());

        // 3. Valid 0o700 directory with poisoned baseline.state pointing outside sysfs_root,
        //    via "..", or via a symlink escaping sysfs_root MUST NEVER touch victim files.
        let coord = tmp.path().join("valid_coord");
        fs::create_dir_all(&coord).unwrap();
        fs::set_permissions(&coord, fs::Permissions::from_mode(0o700)).unwrap();

        let victim = tmp.path().join("victim.txt");
        write_fixture(&victim, "DO_NOT_OVERWRITE\n");

        // Symlink inside sysfs/class/devfreq escaping to tmp (outside sysfs_root).
        let escape_dev = sys.join("class/devfreq/escape.gpu");
        fs::create_dir_all(escape_dev.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(tmp.path(), &escape_dev).unwrap();
        let escaped_knob = escape_dev.join("governor");
        write_fixture(&tmp.path().join("governor"), "OUTSIDE_TARGET\n");

        let traversal_path = sys.join("devices/system/cpu/cpufreq/policy0/../../../../../victim.txt");
        let poisoned_state = format!(
            "{BASELINE_HEADER}\ncf_gov\t{}\tEVIL\ncf_gov\t{}\tEVIL\ndf_gov\t{}\tEVIL\n",
            victim.display(),
            traversal_path.display(),
            escaped_knob.display(),
        );
        fs::write(coord.join("baseline.state"), poisoned_state).unwrap();

        let cfg = LinuxPowerConfig {
            sysfs_root: sys.clone(),
            dev_cpu_dma_latency: None,
            dbus_socket: None,
            coord_dir: Some(coord),
            boot_id_path: None,
        };
        {
            let guard = PowerProfileGuard::activate_linux_with_config(&cfg);
            assert!(guard.coord.is_some());
            assert_eq!(read_fixture(&p0.join("scaling_governor")), "performance");
        }
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "schedutil");
        assert_eq!(read_fixture(&victim), "DO_NOT_OVERWRITE");
        assert_eq!(read_fixture(&tmp.path().join("governor")), "OUTSIDE_TARGET");
    }

    #[test]
    fn write_ahead_baseline_failure_prevents_sysfs_mutation() {
        let tmp = TestDir::new("write-ahead-fail");
        let sys = tmp.path().join("sys");
        let coord_dir = tmp.path().join("coord");
        fs::create_dir_all(&coord_dir).unwrap();
        fs::set_permissions(&coord_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let p0 = sys.join("devices/system/cpu/cpufreq/policy0");
        write_fixture(&p0.join("scaling_available_governors"), "schedutil performance\n");
        write_fixture(&p0.join("scaling_governor"), "schedutil\n");
        write_fixture(&p0.join("cpuinfo_max_freq"), "2600000\n");
        write_fixture(&p0.join("scaling_max_freq"), "2600000\n");
        write_fixture(&p0.join("scaling_min_freq"), "800000\n");

        // Pre-populate baseline.state and open baseline_fd O_RDONLY so write_baseline_fd fails
        // with EBADF while locks remain valid.
        let existing_content = format!(
            "{BASELINE_HEADER}\ncf_gov\t{}\tschedutil\n",
            p0.join("scaling_governor").display()
        );
        fs::write(coord_dir.join("baseline.state"), &existing_content).unwrap();

        let mutex_fd = open_fd(
            &coord_dir.join("mutex.lock"),
            libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
        .unwrap();
        let holders_fd = open_fd(
            &coord_dir.join("holders.lock"),
            libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
        .unwrap();
        let readonly_baseline_fd = open_fd(
            &coord_dir.join("baseline.state"),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0,
        )
        .unwrap();

        let cfg = LinuxPowerConfig {
            sysfs_root: sys.clone(),
            dev_cpu_dma_latency: None,
            dbus_socket: None,
            coord_dir: Some(coord_dir.clone()),
            boot_id_path: None,
        };
        let mut guard = PowerProfileGuard::empty(PowerProfile::Performance);
        activate_sysfs_with_handles(
            &cfg,
            CoordHandles {
                mutex_fd,
                holders_fd,
                baseline_fd: readonly_baseline_fd,
            },
            &mut guard,
        );

        // Zero sysfs knobs were mutated and pre-existing baseline.state was preserved intact.
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "schedutil");
        assert_eq!(read_fixture(&p0.join("scaling_min_freq")), "800000");
        assert_eq!(
            fs::read_to_string(coord_dir.join("baseline.state")).unwrap(),
            existing_content
        );
        assert!(guard.coord.is_none());
        assert!(guard.restore_entries.is_empty());
    }

    #[test]
    fn epp_snapshotted_before_governor_change_and_stale_boot_id_discarded() {
        let tmp = TestDir::new("epp-and-boot-id");
        let sys = tmp.path().join("sys");
        let coord = tmp.path().join("coord");
        let boot_id_file = tmp.path().join("boot_id");

        let p0 = sys.join("devices/system/cpu/cpufreq/policy0");
        write_fixture(&p0.join("scaling_available_governors"), "powersave performance\n");
        write_fixture(&p0.join("scaling_governor"), "powersave\n");
        write_fixture(
            &p0.join("energy_performance_available_preferences"),
            "default performance balance_performance power\n",
        );
        write_fixture(&p0.join("energy_performance_preference"), "balance_performance\n");

        // 1. Verify planning snapshots EPP BEFORE any sysfs write happens.
        let mut baseline = BaselineMap::new();
        let plan = plan_all_sysfs_knobs(&sys, &mut baseline);
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "powersave");
        assert_eq!(
            read_fixture(&p0.join("energy_performance_preference")),
            "balance_performance"
        );
        assert_eq!(
            baseline.get(&p0.join("energy_performance_preference")),
            Some(&(SysfsKnobKind::CpufreqEpp, "balance_performance".to_string()))
        );
        // Simulate intel_pstate active mode forcing EPP="performance" immediately upon governor
        // write before executing the planned writes: restore entry still retains balance_performance.
        write_fixture(&p0.join("energy_performance_preference"), "performance\n");
        let mut restore_map = BTreeMap::new();
        let mut report = ActivationReport::default();
        execute_sysfs_plan(plan, &mut restore_map, &mut report);
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "performance");
        assert_eq!(
            restore_map
                .get(&p0.join("energy_performance_preference"))
                .unwrap()
                .original_value,
            "balance_performance"
        );
        let entries: Vec<SysfsRestoreEntry> = restore_map.into_values().collect();
        assert!(write_restore_entries_ordered(&entries));
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "powersave");
        assert_eq!(
            read_fixture(&p0.join("energy_performance_preference")),
            "balance_performance"
        );

        // 2. Verify boot_id mismatch discards stale baseline from a previous boot.
        fs::create_dir_all(&coord).unwrap();
        fs::set_permissions(&coord, fs::Permissions::from_mode(0o700)).unwrap();
        write_fixture(&boot_id_file, "boot-new-uuid\n");

        let mut old_boot_baseline = BaselineMap::new();
        old_boot_baseline.insert(
            p0.join("scaling_governor"),
            (SysfsKnobKind::CpufreqGovernor, "ondemand".to_string()),
        );
        fs::write(
            coord.join("baseline.state"),
            serialize_baseline_with_boot_id(&old_boot_baseline, Some("boot-old-uuid")),
        )
        .unwrap();

        let cfg = LinuxPowerConfig {
            sysfs_root: sys.clone(),
            dev_cpu_dma_latency: None,
            dbus_socket: None,
            coord_dir: Some(coord.clone()),
            boot_id_path: Some(boot_id_file),
        };
        {
            let guard = PowerProfileGuard::activate_linux_with_config(&cfg);
            assert_eq!(read_fixture(&p0.join("scaling_governor")), "performance");
            let persisted = fs::read_to_string(coord.join("baseline.state")).unwrap();
            assert!(persisted.contains("boot_id\tboot-new-uuid\n"));
            assert!(!persisted.contains("ondemand"));
            drop(guard);
        }
        // Restored to current-boot "powersave", NOT stale pre-reboot "ondemand".
        assert_eq!(read_fixture(&p0.join("scaling_governor")), "powersave");
    }

    #[test]
    fn dbus_sasl_enforces_handshake_budget_deadline() {
        let tmp = TestDir::new("sasl");
        let sock_path = tmp.path().join("s.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            // Trickle 1 byte every 80 ms without terminating \r\n so a per-read-only timeout
            // would hang for 40+ seconds, while the overall 400 ms budget aborts promptly.
            for _ in 0..12 {
                thread::sleep(Duration::from_millis(80));
                if conn.write_all(b"O").is_err() {
                    break;
                }
            }
        });

        let started = Instant::now();
        let res = activate_dbus_power_profile(&sock_path);
        let elapsed = started.elapsed();
        assert_eq!(res.unwrap_err(), LayerOutcome::Failed);
        assert!(
            elapsed < Duration::from_millis(900),
            "SASL handshake exceeded total budget: {elapsed:?}"
        );
        let _ = server.join();
    }

    #[test]
    fn devfreq_mali_power_policy_parse_activate_restore_and_validation() {
        // 1. Bracketed Mali power_policy token parser coverage.
        assert_eq!(
            parse_devfreq_power_policy("[coarse_demand] always_on"),
            Some(("coarse_demand".to_string(), true))
        );
        assert_eq!(
            parse_devfreq_power_policy("coarse_demand [always_on]"),
            Some(("always_on".to_string(), true))
        );
        assert_eq!(
            parse_devfreq_power_policy("[always_on]"),
            Some(("always_on".to_string(), true))
        );
        assert_eq!(
            parse_devfreq_power_policy("demand [coarse_demand] always_on"),
            Some(("coarse_demand".to_string(), true))
        );
        assert_eq!(
            parse_devfreq_power_policy("[coarse_demand] demand"),
            Some(("coarse_demand".to_string(), false))
        );
        assert_eq!(parse_devfreq_power_policy("coarse_demand always_on"), None);
        assert_eq!(parse_devfreq_power_policy("[a] [b] always_on"), None);
        assert_eq!(parse_devfreq_power_policy("[] always_on"), None);

        // 2. Realistic Mali sysfs layout:
        //    /sys/class/devfreq/CIXH5000:00 -> ../../devices/platform/CIXH5000:00/devfreq/CIXH5000:00
        //    .../devfreq/CIXH5000:00/device -> ../..
        //    /sys/devices/platform/CIXH5000:00/power_policy = "[coarse_demand] always_on\n"
        let tmp = TestDir::new("mali-power-policy");
        let sys = tmp.path().join("sys");
        let coord = tmp.path().join("coord");

        let mali_dev = sys.join("devices/platform/CIXH5000:00");
        let mali_df = mali_dev.join("devfreq/CIXH5000:00");
        write_fixture(&mali_dev.join("uevent"), "DRIVER=mali\nMODALIAS=acpi:CIXH5000:0\n");
        write_fixture(&mali_dev.join("power_policy"), "[coarse_demand] always_on\n");
        write_fixture(
            &mali_df.join("available_governors"),
            "simple_ondemand performance\n",
        );
        write_fixture(&mali_df.join("governor"), "simple_ondemand\n");
        write_fixture(&mali_df.join("min_freq"), "72000000\n");
        write_fixture(&mali_df.join("max_freq"), "1000000000\n");
        std::os::unix::fs::symlink("../..", mali_df.join("device")).unwrap();

        let mali_class = sys.join("class/devfreq/CIXH5000:00");
        fs::create_dir_all(mali_class.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(
            "../../devices/platform/CIXH5000:00/devfreq/CIXH5000:00",
            &mali_class,
        )
        .unwrap();

        // Already-optimal Mali device (active=[always_on]) must remain untouched.
        let mali_opt = sys.join("class/devfreq/15000000.gpu");
        write_fixture(&mali_opt.join("device/power_policy"), "coarse_demand [always_on]\n");

        // Mali device lacking "always_on" policy must remain untouched.
        let mali_no_ao = sys.join("class/devfreq/16000000.gpu");
        write_fixture(&mali_no_ao.join("device/power_policy"), "[coarse_demand] demand\n");

        // Non-GPU devfreq device with power_policy must be ignored and rejected by validator.
        let non_gpu = sys.join("class/devfreq/CIXH3010:00");
        write_fixture(&non_gpu.join("device/uevent"), "DRIVER=amvx_dev\n");
        write_fixture(
            &non_gpu.join("device/power_policy"),
            "[coarse_demand] always_on\n",
        );

        let pp_path = mali_class.join("device/power_policy");
        let cfg = LinuxPowerConfig {
            sysfs_root: sys.clone(),
            dev_cpu_dma_latency: None,
            dbus_socket: None,
            coord_dir: Some(coord.clone()),
            boot_id_path: None,
        };

        {
            let guard = PowerProfileGuard::activate_linux_with_config(&cfg);
            assert_eq!(guard.report().devfreq.updated, 1);
            assert_eq!(guard.report().devfreq.already_optimal, 1);
            assert_eq!(read_fixture(&mali_class.join("governor")), "performance");
            assert_eq!(read_fixture(&pp_path), "always_on");
            assert_eq!(
                read_fixture(&mali_opt.join("device/power_policy")),
                "coarse_demand [always_on]"
            );
            assert_eq!(
                read_fixture(&mali_no_ao.join("device/power_policy")),
                "[coarse_demand] demand"
            );
            assert_eq!(
                read_fixture(&non_gpu.join("device/power_policy")),
                "[coarse_demand] always_on"
            );

            // Verify baseline.state persisted the unbracketed active token "coarse_demand".
            let baseline_raw = fs::read_to_string(coord.join("baseline.state")).unwrap();
            let expected_line = format!("df_pp\t{}\tcoarse_demand\n", pp_path.display());
            assert!(
                baseline_raw.contains(&expected_line),
                "baseline.state missing expected df_pp entry:\n{baseline_raw}"
            );

            // Verify restore ordering places DevfreqGovernor before DevfreqPowerPolicy.
            let order = guard.planned_restore_order();
            let p_gov = order
                .iter()
                .position(|(k, p)| {
                    *k == SysfsKnobKind::DevfreqGovernor && *p == mali_class.join("governor")
                })
                .unwrap();
            let p_pp = order
                .iter()
                .position(|(k, p)| *k == SysfsKnobKind::DevfreqPowerPolicy && *p == pp_path)
                .unwrap();
            assert!(p_gov < p_pp);
        }

        // Restored cleanly via pre-opened FD on Drop.
        assert_eq!(read_fixture(&mali_class.join("governor")), "simple_ondemand");
        assert_eq!(read_fixture(&pp_path), "coarse_demand");
        assert!(fs::read_to_string(coord.join("baseline.state"))
            .unwrap()
            .trim()
            .is_empty());

        // 3. validate_managed_sysfs_knob security checks for DevfreqPowerPolicy.
        let valid_canon =
            validate_managed_sysfs_knob(&sys, &pp_path, SysfsKnobKind::DevfreqPowerPolicy);
        assert_eq!(
            valid_canon,
            Some(fs::canonicalize(mali_dev.join("power_policy")).unwrap())
        );

        // Wrong kind on power_policy or governor must be rejected.
        assert!(
            validate_managed_sysfs_knob(&sys, &pp_path, SysfsKnobKind::DevfreqGovernor).is_none()
        );
        assert!(validate_managed_sysfs_knob(
            &sys,
            &mali_class.join("governor"),
            SysfsKnobKind::DevfreqPowerPolicy
        )
        .is_none());

        // Non-GPU devfreq device must be rejected.
        assert!(validate_managed_sysfs_knob(
            &sys,
            &non_gpu.join("device/power_policy"),
            SysfsKnobKind::DevfreqPowerPolicy
        )
        .is_none());

        // Traversal via ".." must be rejected.
        let traversal = sys.join("class/devfreq/CIXH5000:00/device/../device/power_policy");
        assert!(
            validate_managed_sysfs_knob(&sys, &traversal, SysfsKnobKind::DevfreqPowerPolicy)
                .is_none()
        );

        // Intermediate "device" symlink escaping outside sysfs_root must be rejected.
        let outside_dir = tmp.path().join("outside_dev");
        write_fixture(&outside_dir.join("power_policy"), "[coarse_demand] always_on\n");
        let escape_gpu = sys.join("class/devfreq/escape.gpu");
        fs::create_dir_all(&escape_gpu).unwrap();
        std::os::unix::fs::symlink(&outside_dir, escape_gpu.join("device")).unwrap();
        assert!(validate_managed_sysfs_knob(
            &sys,
            &escape_gpu.join("device/power_policy"),
            SysfsKnobKind::DevfreqPowerPolicy
        )
        .is_none());

        // Leaf "power_policy" symlink (even pointing inside sysfs_root) must be rejected.
        let leaf_sym_gpu = sys.join("class/devfreq/leafsym.gpu");
        fs::create_dir_all(leaf_sym_gpu.join("device")).unwrap();
        std::os::unix::fs::symlink(
            mali_dev.join("power_policy"),
            leaf_sym_gpu.join("device/power_policy"),
        )
        .unwrap();
        assert!(validate_managed_sysfs_knob(
            &sys,
            &leaf_sym_gpu.join("device/power_policy"),
            SysfsKnobKind::DevfreqPowerPolicy
        )
        .is_none());
    }

    #[test]
    fn thp_shmem_enabled_plans_advise_only_on_safe_kernels_and_validates_path() {
        let tmp = TestDir::new("thp-shmem");
        let sys = tmp.path().join("sys");
        let shmem_path = sys.join("kernel/mm/transparent_hugepage/shmem_enabled");
        write_fixture(
            &shmem_path,
            "always within_size advise [never] deny force\n",
        );

        let mut baseline = BaselineMap::new();
        // Non-4 KiB hosts (16 KiB / 64 KiB) must never mutate host-wide shmem_enabled.
        assert!(plan_thp_shmem_enabled(&sys, &mut baseline, Some((6, 6)), 16384).is_empty());
        assert!(plan_thp_shmem_enabled(&sys, &mut baseline, Some((7, 2)), 65536).is_empty());
        // Buggy 6.12 kernel must never promote shmem_enabled.
        assert!(plan_thp_shmem_enabled(&sys, &mut baseline, Some((6, 12)), 4096).is_empty());
        // Old 6.1 kernel must never promote shmem_enabled.
        assert!(plan_thp_shmem_enabled(&sys, &mut baseline, Some((6, 1)), 4096).is_empty());
        // Safe 6.6 4 KiB kernel plans never -> advise and records original "never" in baseline.
        let planned = plan_thp_shmem_enabled(&sys, &mut baseline, Some((6, 6)), 4096);
        assert_eq!(planned.len(), 1);
        assert!(matches!(planned[0], KnobPlan::Planned(_)));
        assert_eq!(
            baseline.get(&shmem_path),
            Some(&(SysfsKnobKind::ThpShmemEnabled, "never".to_string()))
        );

        let mut restore_map = BTreeMap::new();
        let mut summary = SysfsLayerSummary::default();
        for k in planned {
            let r = execute_planned_knob(k, None, false, &mut restore_map);
            record_knob_summary(&mut summary, r);
        }
        assert_eq!(summary.updated, 1);
        assert_eq!(read_fixture(&shmem_path), "advise");

        let entries: Vec<SysfsRestoreEntry> = restore_map.into_values().collect();
        assert!(write_restore_entries_ordered(&entries));
        assert_eq!(read_fixture(&shmem_path), "never");
    }
}
