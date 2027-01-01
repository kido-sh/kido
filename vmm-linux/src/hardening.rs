//! Process, filesystem, and CPU microarchitectural hardening for `kido-vmm`.
//!
//! Baseline process hardening (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`)
//! and Linux Landlock filesystem confinement apply across all isolation profiles. Additional
//! SMT core-scheduling and CPU speculation mitigations apply under `--isolation=tenant` and
//! `--isolation=strict`. Optional kernel capabilities degrade gracefully when absent.

use std::fmt;
#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;

use crate::virtio::cow::IsolationProfile;

#[cfg(target_os = "linux")]
const PR_SCHED_CORE: libc::c_int = 62;
#[cfg(target_os = "linux")]
const SCHED_CORE_GET: libc::c_ulong = 0;
#[cfg(target_os = "linux")]
const SCHED_CORE_CREATE: libc::c_ulong = 1;
#[cfg(target_os = "linux")]
const SCHED_CORE_SHARE_FROM: libc::c_ulong = 3;
#[cfg(target_os = "linux")]
const SCHED_CORE_PID: libc::c_ulong = 0;
#[cfg(target_os = "linux")]
const SCHED_CORE_TGID: libc::c_ulong = 1;

#[cfg(target_os = "linux")]
const PR_SET_SPEC_CTRL: libc::c_int = 53;
#[cfg(target_os = "linux")]
const SPEC_STORE_BYPASS: libc::c_ulong = 0;
#[cfg(target_os = "linux")]
const SPEC_INDIRECT_BR: libc::c_ulong = 1;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SPEC_L1D_FLUSH: libc::c_ulong = 2;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SPEC_ENABLE: libc::c_ulong = 1 << 1;
#[cfg(target_os = "linux")]
const SPEC_DISABLE: libc::c_ulong = 1 << 2;
#[cfg(target_os = "linux")]
const SPEC_FORCE_DISABLE: libc::c_ulong = 1 << 3;

#[cfg(target_os = "macos")]
const MAC_PT_DENY_ATTACH: libc::c_int = 31;

// Linux Landlock ABI v1..v11 constants (<linux/landlock.h>).
// Syscall numbers are identical on x86_64 and aarch64 Linux (<asm-generic/unistd.h>).
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

pub const LANDLOCK_MAX_SUPPORTED_ABI: u32 = 11;

pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;
pub const LANDLOCK_ACCESS_FS_RESOLVE_UNIX: u64 = 1 << 16;

// Linux Landlock network access bits (ABI v4 TCP, ABI v10 UDP; <linux/landlock.h>).
pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_NET_BIND_UDP: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP: u64 = 1 << 3;

// Linux Landlock ABI v6 scope bits (<linux/landlock.h>).
pub const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

/// Linux `struct landlock_ruleset_attr` (ABI v1..v11 layout, 24 bytes).
/// Callers pass `landlock_ruleset_attr_size_for_abi(abi)` to `landlock_create_ruleset`.
#[repr(C)]
#[allow(dead_code)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// Linux `struct landlock_path_beneath_attr` (`__attribute__((packed))`, 12 bytes).
#[repr(C, packed)]
#[allow(dead_code)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

const _: () = assert!(std::mem::size_of::<LandlockRulesetAttr>() == 24);
const _: () = assert!(std::mem::size_of::<LandlockPathBeneathAttr>() == 12);

/// Returns the Landlock filesystem access bitmask handled for kernel ABI versions 1..=11.
#[must_use]
pub const fn landlock_handled_fs_for_abi(abi: u32) -> u64 {
    let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    if abi >= 9 {
        mask |= LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
    }
    mask
}

/// Returns the Landlock network access bitmask handled for kernel ABI versions 1..=11.
///
/// When `no_host_net` is enabled, handles TCP bind/connect (ABI >= 4) and UDP bind/connect/send
/// (ABI >= 10) without adding any port allowlist rules so all host IPv4/IPv6 network socket
/// operations are denied by Landlock as defense-in-depth alongside seccomp.
#[must_use]
pub const fn landlock_handled_net_for_abi(abi: u32, no_host_net: bool) -> u64 {
    if !no_host_net {
        return 0;
    }
    let mut mask = 0u64;
    if abi >= 4 {
        mask |= LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
    }
    if abi >= 10 {
        mask |= LANDLOCK_ACCESS_NET_BIND_UDP | LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP;
    }
    mask
}

/// Returns the next lower distinct Landlock capability ABI for graceful downgrade when a
/// kernel rejects a probed ruleset attribute set with `EINVAL`/`E2BIG`.
#[must_use]
pub const fn landlock_next_fallback_abi(abi: u32) -> Option<u32> {
    if abi >= 10 {
        Some(9)
    } else if abi >= 9 {
        Some(6)
    } else if abi >= 6 {
        Some(5)
    } else if abi >= 5 {
        Some(4)
    } else if abi >= 4 {
        Some(3)
    } else if abi >= 3 {
        Some(2)
    } else if abi >= 2 {
        Some(1)
    } else {
        None
    }
}

/// Returns the Landlock IPC/signal scope bitmask handled for kernel ABI versions 1..=11.
#[must_use]
pub const fn landlock_scoped_for_abi(abi: u32) -> u64 {
    if abi >= 6 {
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
    } else {
        0
    }
}

/// Returns the `struct landlock_ruleset_attr` byte size accepted by `abi`.
#[must_use]
pub const fn landlock_ruleset_attr_size_for_abi(abi: u32) -> usize {
    if abi >= 6 {
        24
    } else if abi >= 4 {
        16
    } else {
        8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum LandlockAccessKind {
    ReadOnly,
    ReadWrite,
    ShareReadOnly,
    ShareReadWrite,
    DeviceIoctl,
    ResolveUnix,
    ResolveUnixSocket,
}

#[allow(dead_code)]
const fn landlock_rule_access_mask(
    kind: LandlockAccessKind,
    is_dir: bool,
    handled: u64,
) -> u64 {
    landlock_rule_access_mask_for_entry(kind, is_dir, false, handled)
}

#[allow(dead_code)]
const fn landlock_rule_access_mask_for_entry(
    kind: LandlockAccessKind,
    is_dir: bool,
    is_sock: bool,
    handled: u64,
) -> u64 {
    if is_sock && !is_dir {
        let raw = match kind {
            LandlockAccessKind::ReadWrite
            | LandlockAccessKind::ResolveUnix
            | LandlockAccessKind::ResolveUnixSocket => LANDLOCK_ACCESS_FS_RESOLVE_UNIX,
            _ => 0,
        };
        return raw & handled;
    }
    let raw = match (kind, is_dir) {
        (LandlockAccessKind::ReadOnly, false) => LANDLOCK_ACCESS_FS_READ_FILE,
        (LandlockAccessKind::ReadOnly, true) => {
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR
        }
        (LandlockAccessKind::ReadWrite, false) => {
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_TRUNCATE
        }
        (LandlockAccessKind::ReadWrite, true) => {
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_READ_DIR
                | LANDLOCK_ACCESS_FS_REMOVE_DIR
                | LANDLOCK_ACCESS_FS_REMOVE_FILE
                | LANDLOCK_ACCESS_FS_MAKE_DIR
                | LANDLOCK_ACCESS_FS_MAKE_REG
                | LANDLOCK_ACCESS_FS_MAKE_SOCK
                | LANDLOCK_ACCESS_FS_REFER
                | LANDLOCK_ACCESS_FS_TRUNCATE
                | LANDLOCK_ACCESS_FS_RESOLVE_UNIX
        }
        (LandlockAccessKind::ShareReadOnly, false) => {
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE
        }
        (LandlockAccessKind::ShareReadOnly, true) => {
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_READ_DIR
                | LANDLOCK_ACCESS_FS_EXECUTE
        }
        (LandlockAccessKind::ShareReadWrite, false) => {
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_EXECUTE
                | LANDLOCK_ACCESS_FS_TRUNCATE
        }
        (LandlockAccessKind::ShareReadWrite, true) => {
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_READ_DIR
                | LANDLOCK_ACCESS_FS_REMOVE_DIR
                | LANDLOCK_ACCESS_FS_REMOVE_FILE
                | LANDLOCK_ACCESS_FS_MAKE_DIR
                | LANDLOCK_ACCESS_FS_MAKE_REG
                | LANDLOCK_ACCESS_FS_MAKE_SOCK
                | LANDLOCK_ACCESS_FS_MAKE_FIFO
                | LANDLOCK_ACCESS_FS_MAKE_SYM
                | LANDLOCK_ACCESS_FS_EXECUTE
                | LANDLOCK_ACCESS_FS_REFER
                | LANDLOCK_ACCESS_FS_TRUNCATE
        }
        (LandlockAccessKind::DeviceIoctl, false) => {
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_IOCTL_DEV
        }
        (LandlockAccessKind::DeviceIoctl, true) => {
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_READ_DIR
                | LANDLOCK_ACCESS_FS_IOCTL_DEV
        }
        (LandlockAccessKind::ResolveUnix, true) => LANDLOCK_ACCESS_FS_RESOLVE_UNIX,
        (LandlockAccessKind::ResolveUnix, false) => 0,
        (LandlockAccessKind::ResolveUnixSocket, _) => 0,
    };
    raw & handled
}

/// Filesystem and network allowlist for per-VM Linux Landlock confinement after devices are opened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LandlockPolicy {
    pub rw_paths: Vec<PathBuf>,
    pub ro_paths: Vec<PathBuf>,
    pub share_ro_paths: Vec<PathBuf>,
    pub share_rw_paths: Vec<PathBuf>,
    pub device_ioctl_paths: Vec<PathBuf>,
    pub unix_connect_paths: Vec<PathBuf>,
    pub unix_connect_sockets: Vec<PathBuf>,
    pub no_host_net: bool,
}

impl LandlockPolicy {
    pub fn push_rw(&mut self, path: PathBuf) {
        if !self.rw_paths.contains(&path) {
            self.rw_paths.push(path);
        }
    }

    pub fn push_ro(&mut self, path: PathBuf) {
        if !self.ro_paths.contains(&path) && !self.rw_paths.contains(&path) {
            self.ro_paths.push(path);
        }
    }

    pub fn push_share_ro(&mut self, path: PathBuf) {
        if !self.share_ro_paths.contains(&path) {
            self.share_ro_paths.push(path);
        }
    }

    pub fn push_share_rw(&mut self, path: PathBuf) {
        if !self.share_rw_paths.contains(&path) {
            self.share_rw_paths.push(path);
        }
    }

    #[allow(dead_code)]
    pub fn push_device_ioctl(&mut self, path: PathBuf) {
        if !self.device_ioctl_paths.contains(&path) {
            self.device_ioctl_paths.push(path);
        }
    }

    #[allow(dead_code)]
    pub fn push_unix_connect(&mut self, path: PathBuf) {
        if !self.unix_connect_paths.contains(&path) {
            self.unix_connect_paths.push(path);
        }
    }

    #[allow(dead_code)]
    pub fn push_unix_connect_socket(&mut self, path: PathBuf) {
        if !self.unix_connect_sockets.contains(&path) {
            self.unix_connect_sockets.push(path);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum LandlockStatus {
    Applied { abi: u32, rules: usize },
    Unsupported(i32),
    NotApplicable,
}

impl fmt::Display for LandlockStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Applied { abi, rules } => write!(f, "applied(abi=v{abi},rules={rules})"),
            Self::Unsupported(errno) => write!(f, "unsupported(errno={errno})"),
            Self::NotApplicable => f.write_str("n/a"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaselineHardeningReport {
    pub rlimit_core: ControlStatus,
    pub dumpable: ControlStatus,
    pub no_new_privs: ControlStatus,
}

impl fmt::Display for BaselineHardeningReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rlimit_core={} dumpable={} no_new_privs={}",
            self.rlimit_core, self.dumpable, self.no_new_privs
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ControlStatus {
    Applied,
    Unsupported(i32),
    NotApplicable,
}

impl fmt::Display for ControlStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Applied => f.write_str("applied"),
            Self::Unsupported(errno) => write!(f, "unsupported(errno={errno})"),
            Self::NotApplicable => f.write_str("n/a"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum CoreSchedStatus {
    Created(u64),
    Shared { cookie: u64, from_pid: u32 },
    ReadbackError(i32),
    Unsupported(i32),
    NotApplicable,
}

impl fmt::Display for CoreSchedStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Created(cookie) => write!(f, "cookie={cookie:#018x}"),
            Self::Shared { cookie, from_pid } => {
                write!(f, "shared(pid={from_pid},cookie={cookie:#018x})")
            }
            Self::ReadbackError(errno) => write!(f, "created(get-errno={errno})"),
            Self::Unsupported(errno) => write!(f, "unsupported(errno={errno})"),
            Self::NotApplicable => f.write_str("n/a(no-smt)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardeningReport {
    pub rlimit_core: ControlStatus,
    pub dumpable: ControlStatus,
    pub no_new_privs: ControlStatus,
    pub core_sched: CoreSchedStatus,
    pub spec_store_bypass: ControlStatus,
    pub spec_indirect_br: ControlStatus,
    pub spec_l1d_flush: ControlStatus,
}

impl fmt::Display for HardeningReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rlimit_core={} dumpable={} no_new_privs={} core_sched={} ssbd={} ibpb={} l1d_flush={}",
            self.rlimit_core,
            self.dumpable,
            self.no_new_privs,
            self.core_sched,
            self.spec_store_bypass,
            self.spec_indirect_br,
            self.spec_l1d_flush,
        )
    }
}

fn disable_core_dumps() -> Result<ControlStatus, String> {
    let rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rl) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("setrlimit(RLIMIT_CORE, 0) failed: {err}"));
    }
    Ok(ControlStatus::Applied)
}

#[cfg(target_os = "linux")]
fn set_non_dumpable() -> Result<ControlStatus, String> {
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("prctl(PR_SET_DUMPABLE, 0) failed: {err}"));
    }
    Ok(ControlStatus::Applied)
}

#[cfg(target_os = "macos")]
fn set_non_dumpable() -> Result<ControlStatus, String> {
    extern "C" {
        fn ptrace(request: libc::c_int, pid: libc::pid_t, addr: *mut libc::c_char, data: libc::c_int) -> libc::c_int;
    }
    let rc = unsafe { ptrace(MAC_PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
    if rc != 0 {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EPERM);
        return Ok(ControlStatus::Unsupported(errno));
    }
    Ok(ControlStatus::Applied)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn set_non_dumpable() -> Result<ControlStatus, String> {
    Ok(ControlStatus::NotApplicable)
}

#[cfg(target_os = "linux")]
pub fn current_core_sched_cookie() -> Result<u64, i32> {
    let mut cookie: u64 = 0;
    // Linux sched_core_share_pid() strictly requires PIDTYPE_PID (0) for PR_SCHED_CORE_GET.
    let rc = unsafe {
        libc::prctl(
            PR_SCHED_CORE,
            SCHED_CORE_GET,
            0 as libc::c_ulong,
            SCHED_CORE_PID,
            (&mut cookie as *mut u64) as libc::c_ulong,
        )
    };
    if rc == 0 {
        Ok(cookie)
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL))
    }
}

#[cfg(target_os = "linux")]
#[cfg(test)]
pub fn current_dumpable() -> Result<i32, i32> {
    let rc = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
    if rc >= 0 {
        Ok(rc)
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL))
    }
}

#[cfg(target_os = "linux")]
fn create_unique_core_sched_cookie() -> CoreSchedStatus {
    let rc = unsafe {
        libc::prctl(
            PR_SCHED_CORE,
            SCHED_CORE_CREATE,
            0 as libc::c_ulong,
            SCHED_CORE_TGID,
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL);
        if errno == libc::ENODEV {
            return CoreSchedStatus::NotApplicable;
        }
        return CoreSchedStatus::Unsupported(errno);
    }
    match current_core_sched_cookie() {
        Ok(cookie) => CoreSchedStatus::Created(cookie),
        Err(errno) => CoreSchedStatus::ReadbackError(errno),
    }
}

#[cfg(target_os = "linux")]
fn share_or_create_core_sched_cookie(share_pid: u32) -> CoreSchedStatus {
    if share_pid == 0 {
        return create_unique_core_sched_cookie();
    }
    let rc = unsafe {
        libc::prctl(
            PR_SCHED_CORE,
            SCHED_CORE_SHARE_FROM,
            share_pid as libc::c_ulong,
            SCHED_CORE_TGID,
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL);
        if errno == libc::ENODEV {
            return CoreSchedStatus::NotApplicable;
        }
        // If the tenant anchor exited (ESRCH) or is non-dumpable without CAP_SYS_PTRACE
        // (EPERM), fail safe by creating a fresh unique non-zero cookie rather than
        // running with host cookie 0.
        return create_unique_core_sched_cookie();
    }
    match current_core_sched_cookie() {
        Ok(0) => {
            // Never allow PID reuse of an unhardened host process (cookie 0) to
            // drop this tenant VM into the host SMT scheduling domain.
            create_unique_core_sched_cookie()
        }
        Ok(cookie) => CoreSchedStatus::Shared {
            cookie,
            from_pid: share_pid,
        },
        Err(errno) => CoreSchedStatus::ReadbackError(errno),
    }
}

#[cfg(target_os = "linux")]
fn set_speculation_disable(which: libc::c_ulong) -> ControlStatus {
    let rc = unsafe { libc::prctl(PR_SET_SPEC_CTRL, which, SPEC_FORCE_DISABLE, 0, 0) };
    if rc == 0 {
        return ControlStatus::Applied;
    }
    let rc2 = unsafe { libc::prctl(PR_SET_SPEC_CTRL, which, SPEC_DISABLE, 0, 0) };
    if rc2 == 0 {
        return ControlStatus::Applied;
    }
    let errno = std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EINVAL);
    ControlStatus::Unsupported(errno)
}

#[cfg(target_os = "linux")]
fn set_no_new_privs() -> ControlStatus {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0 {
        ControlStatus::Applied
    } else {
        ControlStatus::Unsupported(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL),
        )
    }
}

#[cfg(not(target_os = "linux"))]
fn set_no_new_privs() -> ControlStatus {
    ControlStatus::NotApplicable
}

#[cfg(target_os = "linux")]
#[cfg(test)]
pub fn current_no_new_privs() -> Result<i32, i32> {
    let rc = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    if rc >= 0 {
        Ok(rc)
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL))
    }
}

/// Applies baseline process hardening (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`,
/// `PR_SET_NO_NEW_PRIVS=1`) unconditionally across all isolation profiles (including `standard`).
pub fn apply_baseline_process_hardening_quiet() -> Result<BaselineHardeningReport, String> {
    let rlimit_core = disable_core_dumps()?;
    let dumpable = set_non_dumpable()?;
    let no_new_privs = set_no_new_privs();
    Ok(BaselineHardeningReport {
        rlimit_core,
        dumpable,
        no_new_privs,
    })
}

/// Applies baseline process hardening unconditionally across all isolation profiles.
pub fn apply_baseline_process_hardening() -> Result<BaselineHardeningReport, String> {
    let report = apply_baseline_process_hardening_quiet()?;
    eprintln!("kido-vmm: baseline process hardening active ({report})");
    Ok(report)
}

/// Applies early baseline process hardening when an idle `--slot-wait` worker starts.
#[allow(dead_code)]
pub fn apply_early_slot_strict_hardening() -> Result<(), String> {
    let _ = apply_baseline_process_hardening_quiet()?;
    Ok(())
}

/// Restricts the calling thread (and all subsequently spawned threads) to the directories/files
/// listed in `policy` (and denies host TCP/UDP sockets when `policy.no_host_net` is true) via
/// Linux Landlock ABI v1..v11 syscalls.
///
/// Degrades gracefully (`LandlockStatus::Unsupported`) ONLY when the host kernel does not
/// implement or enable Landlock (`ENOSYS` / `EOPNOTSUPP`). If a probed ABI ruleset attr is
/// rejected with `EINVAL`/`E2BIG`, steps down cleanly to earlier ABI versions.
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn apply_landlock_filesystem_confinement_quiet(
    policy: &LandlockPolicy,
) -> Result<LandlockStatus, String> {
    let abi_rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0 as libc::size_t,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi_rc < 0 {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOSYS);
        if errno == libc::ENOSYS || errno == libc::EOPNOTSUPP {
            return Ok(LandlockStatus::Unsupported(errno));
        }
        return Err(format!(
            "landlock_create_ruleset(VERSION) failed: errno={errno}"
        ));
    }
    let mut abi = u32::try_from(abi_rc)
        .unwrap_or(1)
        .clamp(1, LANDLOCK_MAX_SUPPORTED_ABI);
    let (ruleset_fd, handled) = loop {
        let handled = landlock_handled_fs_for_abi(abi);
        let handled_net = landlock_handled_net_for_abi(abi, policy.no_host_net);
        let scoped = landlock_scoped_for_abi(abi);
        let attr_size = landlock_ruleset_attr_size_for_abi(abi);

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled,
            handled_access_net: handled_net,
            scoped,
        };
        let ruleset_raw = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                (&attr as *const LandlockRulesetAttr).cast::<libc::c_void>(),
                attr_size as libc::size_t,
                0u32,
            )
        };
        if ruleset_raw >= 0 {
            break (unsafe { OwnedFd::from_raw_fd(ruleset_raw as RawFd) }, handled);
        }
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL);
        if errno == libc::ENOSYS || errno == libc::EOPNOTSUPP {
            return Ok(LandlockStatus::Unsupported(errno));
        }
        if errno == libc::EINVAL || errno == libc::E2BIG {
            if let Some(lower_abi) = landlock_next_fallback_abi(abi) {
                abi = lower_abi;
                continue;
            }
        }
        return Err(format!(
            "landlock_create_ruleset(abi=v{abi}) failed: errno={errno}"
        ));
    };

    let mut rules_added = 0usize;
    let groups: [(&[PathBuf], LandlockAccessKind); 7] = [
        (&policy.rw_paths, LandlockAccessKind::ReadWrite),
        (&policy.ro_paths, LandlockAccessKind::ReadOnly),
        (&policy.share_rw_paths, LandlockAccessKind::ShareReadWrite),
        (&policy.share_ro_paths, LandlockAccessKind::ShareReadOnly),
        (&policy.device_ioctl_paths, LandlockAccessKind::DeviceIoctl),
        (&policy.unix_connect_paths, LandlockAccessKind::ResolveUnix),
        (
            &policy.unix_connect_sockets,
            LandlockAccessKind::ResolveUnixSocket,
        ),
    ];
    for (paths, kind) in groups {
        for path in paths {
            let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
                continue;
            };
            let raw_fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                )
            };
            if raw_fd < 0 {
                let errno = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::ENOENT);
                if errno == libc::ENOENT || errno == libc::ENOTDIR {
                    continue;
                }
                return Err(format!(
                    "landlock open '{}' failed: errno={errno}",
                    path.display()
                ));
            }
            let path_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(path_fd.as_raw_fd(), &mut st) } != 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!("landlock fstat '{}' failed: {err}", path.display()));
            }
            let file_type = st.st_mode & libc::S_IFMT;
            if file_type == libc::S_IFLNK {
                return Err(format!(
                    "landlock path '{}' must not be a symbolic link",
                    path.display()
                ));
            }
            let is_dir = file_type == libc::S_IFDIR;
            let is_sock = file_type == libc::S_IFSOCK;
            if kind == LandlockAccessKind::ResolveUnixSocket && !is_sock {
                return Err(format!(
                    "landlock unix socket path '{}' must be a unix socket",
                    path.display()
                ));
            }
            let allowed_access =
                landlock_rule_access_mask_for_entry(kind, is_dir, is_sock, handled);
            if allowed_access == 0 {
                continue;
            }
            let rule_attr = LandlockPathBeneathAttr {
                allowed_access,
                parent_fd: path_fd.as_raw_fd(),
            };
            let rc = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd.as_raw_fd(),
                    LANDLOCK_RULE_PATH_BENEATH,
                    (&rule_attr as *const LandlockPathBeneathAttr).cast::<libc::c_void>(),
                    0u32,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!(
                    "landlock_add_rule('{}') failed: {err}",
                    path.display()
                ));
            }
            rules_added += 1;
        }
    }

    // PR_SET_NO_NEW_PRIVS is mandatory before unprivileged landlock_restrict_self(2).
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("prctl(PR_SET_NO_NEW_PRIVS, 1) failed before landlock: {err}"));
    }

    let restrict_rc = unsafe {
        libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd.as_raw_fd(), 0u32)
    };
    if restrict_rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("landlock_restrict_self failed: {err}"));
    }

    Ok(LandlockStatus::Applied {
        abi,
        rules: rules_added,
    })
}

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
#[allow(dead_code)]
pub fn apply_landlock_filesystem_confinement_quiet(
    _policy: &LandlockPolicy,
) -> Result<LandlockStatus, String> {
    Ok(LandlockStatus::NotApplicable)
}

/// Enforces fail-closed Landlock semantics under hardened isolation (`tenant` and `strict`).
///
/// Under `--isolation=tenant` and `--isolation=strict`, an unsupported Linux Landlock ABI
/// (`ENOSYS`/`EOPNOTSUPP`) returns a hard error instead of silently degrading. Under `standard`,
/// `Unsupported` degrades gracefully while enforcement errors still fail closed.
pub fn enforce_landlock_status(
    profile: IsolationProfile,
    status: LandlockStatus,
) -> Result<LandlockStatus, String> {
    match status {
        LandlockStatus::Unsupported(errno) if profile.is_hardened() => Err(format!(
            "--isolation={} requires Linux Landlock LSM support (landlock_create_ruleset unsupported: errno={errno})",
            profile.as_str()
        )),
        other => Ok(other),
    }
}

#[allow(dead_code)]
pub fn apply_landlock_filesystem_confinement_for_profile(
    profile: IsolationProfile,
    policy: &LandlockPolicy,
) -> Result<LandlockStatus, String> {
    let raw = apply_landlock_filesystem_confinement_quiet(policy)?;
    let status = enforce_landlock_status(profile, raw)?;
    if !matches!(status, LandlockStatus::NotApplicable) {
        eprintln!("kido-vmm: landlock filesystem confinement {status}");
    }
    Ok(status)
}

/// Validates isolation hardening arguments before touching process state.
pub fn validate_isolation_hardening_args(
    profile: IsolationProfile,
    core_sched_share_pid: Option<u32>,
) -> Result<(), String> {
    let share_pid = core_sched_share_pid.unwrap_or(0);
    if share_pid > i32::MAX as u32 {
        return Err(format!(
            "--core-sched-share-pid {share_pid} exceeds pid_t range"
        ));
    }
    match profile {
        IsolationProfile::Standard => {
            if share_pid > 0 {
                return Err(
                    "--core-sched-share-pid requires --isolation=tenant".to_string(),
                );
            }
        }
        IsolationProfile::Strict => {
            if share_pid > 0 {
                return Err(
                    "--core-sched-share-pid is forbidden under --isolation=strict".to_string(),
                );
            }
        }
        IsolationProfile::Tenant => {}
    }
    Ok(())
}

/// Applies the full `--isolation=tenant` or `--isolation=strict` hardening controls
/// using only raw syscalls (no logging or locking).
fn apply_isolation_hardening_quiet(
    profile: IsolationProfile,
    core_sched_share_pid: Option<u32>,
) -> Result<HardeningReport, String> {
    if !profile.is_hardened() {
        return Err("isolation hardening requires --isolation=tenant or --isolation=strict".to_string());
    }
    validate_isolation_hardening_args(profile, core_sched_share_pid)?;

    #[cfg(target_os = "linux")]
    let core_sched = match (profile, core_sched_share_pid.filter(|&p| p > 0)) {
        (IsolationProfile::Tenant, Some(pid)) => share_or_create_core_sched_cookie(pid),
        _ => create_unique_core_sched_cookie(),
    };
    #[cfg(not(target_os = "linux"))]
    let core_sched = CoreSchedStatus::NotApplicable;

    let rlimit_core = disable_core_dumps()?;
    let dumpable = set_non_dumpable()?;

    #[cfg(target_os = "linux")]
    let (no_new_privs, spec_store_bypass, spec_indirect_br, spec_l1d_flush) = {
        let nnp = set_no_new_privs();
        let ssbd = set_speculation_disable(SPEC_STORE_BYPASS);
        let ibpb = set_speculation_disable(SPEC_INDIRECT_BR);
        #[cfg(target_arch = "x86_64")]
        let l1d = if unsafe { libc::prctl(PR_SET_SPEC_CTRL, SPEC_L1D_FLUSH, SPEC_ENABLE, 0, 0) }
            == 0
        {
            ControlStatus::Applied
        } else {
            ControlStatus::Unsupported(
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL),
            )
        };
        #[cfg(not(target_arch = "x86_64"))]
        let l1d = ControlStatus::NotApplicable;
        (nnp, ssbd, ibpb, l1d)
    };

    #[cfg(not(target_os = "linux"))]
    let (no_new_privs, spec_store_bypass, spec_indirect_br, spec_l1d_flush) = (
        ControlStatus::NotApplicable,
        ControlStatus::NotApplicable,
        ControlStatus::NotApplicable,
        ControlStatus::NotApplicable,
    );

    Ok(HardeningReport {
        rlimit_core,
        dumpable,
        no_new_privs,
        core_sched,
        spec_store_bypass,
        spec_indirect_br,
        spec_l1d_flush,
    })
}

/// Applies the full `--isolation=tenant` or `--isolation=strict` process and CPU
/// microarchitectural hardening suite before guest RAM population and vCPU thread creation.
///
/// In `strict` mode, always assigns a brand-new per-VM `PR_SCHED_CORE` cookie and rejects
/// any non-zero `core_sched_share_pid`. In `tenant` mode, shares the SMT cookie from
/// `core_sched_share_pid` when `pid > 0` (falling back to `PR_SCHED_CORE_CREATE` if the
/// anchor is gone, inaccessible, or carries cookie 0).
pub fn apply_isolation_hardening(
    profile: IsolationProfile,
    core_sched_share_pid: Option<u32>,
) -> Result<HardeningReport, String> {
    let report = apply_isolation_hardening_quiet(profile, core_sched_share_pid)?;
    eprintln!("kido-vmm: {} isolation active ({report})", profile.as_str());
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_hardening_report_formats_plain_ascii() {
        let rep = HardeningReport {
            rlimit_core: ControlStatus::Applied,
            dumpable: ControlStatus::Applied,
            no_new_privs: ControlStatus::Applied,
            core_sched: CoreSchedStatus::Created(0x1234_5678),
            spec_store_bypass: ControlStatus::Applied,
            spec_indirect_br: ControlStatus::Unsupported(libc::EINVAL),
            spec_l1d_flush: ControlStatus::NotApplicable,
        };
        let s = rep.to_string();
        assert!(s.is_ascii());
        assert!(s.contains("rlimit_core=applied"));
        assert!(s.contains("dumpable=applied"));
        assert!(s.contains("cookie=0x0000000012345678"));

        let shared = CoreSchedStatus::Shared {
            cookie: 0xfeed_beef,
            from_pid: 4242,
        };
        let ss = shared.to_string();
        assert!(ss.is_ascii());
        assert_eq!(ss, "shared(pid=4242,cookie=0x00000000feedbeef)");
    }

    #[test]
    fn hardening_rejects_core_sched_share_pid_in_strict_and_standard() {
        assert!(validate_isolation_hardening_args(IsolationProfile::Strict, None).is_ok());
        assert!(validate_isolation_hardening_args(IsolationProfile::Strict, Some(0)).is_ok());
        let err = validate_isolation_hardening_args(IsolationProfile::Strict, Some(1234))
            .unwrap_err();
        assert!(err.contains("strict"), "unexpected error: {err}");

        let err2 = validate_isolation_hardening_args(IsolationProfile::Standard, Some(1234))
            .unwrap_err();
        assert!(err2.contains("tenant"), "unexpected error: {err2}");

        assert!(validate_isolation_hardening_args(IsolationProfile::Tenant, None).is_ok());
        assert!(validate_isolation_hardening_args(IsolationProfile::Tenant, Some(0)).is_ok());
        assert!(validate_isolation_hardening_args(IsolationProfile::Tenant, Some(1234)).is_ok());
        assert!(
            validate_isolation_hardening_args(IsolationProfile::Tenant, Some(u32::MAX)).is_err()
        );
        assert!(apply_isolation_hardening_quiet(IsolationProfile::Standard, None).is_err());
        assert!(apply_isolation_hardening_quiet(IsolationProfile::Strict, Some(1234)).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn strict_hardening_child_process_dumpable_zero_and_distinct_core_cookies() {
        fn spawn_and_probe(
            profile: IsolationProfile,
            share_pid: Option<u32>,
        ) -> (i32, Result<u64, i32>) {
            let mut pipe_fds = [-1i32; 2];
            assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                unsafe { libc::close(pipe_fds[0]) };
                let Ok(rep) = apply_isolation_hardening_quiet(profile, share_pid) else {
                    unsafe { libc::_exit(1) };
                };
                let dumpable = current_dumpable().unwrap_or(-1);
                let (supported, cookie_or_err) = match rep.core_sched {
                    CoreSchedStatus::Created(c) | CoreSchedStatus::Shared { cookie: c, .. } => {
                        (1i32, c)
                    }
                    CoreSchedStatus::ReadbackError(e) => (2i32, e as u64),
                    CoreSchedStatus::Unsupported(e) => (0i32, e as u64),
                    CoreSchedStatus::NotApplicable => (-1i32, 0),
                };
                let mut buf = [0u8; 16];
                buf[0..4].copy_from_slice(&dumpable.to_le_bytes());
                buf[4..8].copy_from_slice(&supported.to_le_bytes());
                buf[8..16].copy_from_slice(&cookie_or_err.to_le_bytes());
                unsafe {
                    libc::write(pipe_fds[1], buf.as_ptr().cast(), buf.len());
                    libc::close(pipe_fds[1]);
                    libc::_exit(0);
                }
            }
            unsafe { libc::close(pipe_fds[1]) };
            let mut buf = [0u8; 16];
            let mut read = 0usize;
            while read < buf.len() {
                let n = unsafe {
                    libc::read(
                        pipe_fds[0],
                        buf.as_mut_ptr().add(read).cast(),
                        buf.len() - read,
                    )
                };
                assert!(n > 0);
                read += n as usize;
            }
            unsafe { libc::close(pipe_fds[0]) };
            let mut status = 0i32;
            unsafe { libc::waitpid(pid, &mut status, 0) };
            assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
            let dumpable = i32::from_le_bytes(buf[0..4].try_into().unwrap());
            let supported = i32::from_le_bytes(buf[4..8].try_into().unwrap());
            let val = u64::from_le_bytes(buf[8..16].try_into().unwrap());
            assert_ne!(
                supported, 2,
                "PR_SCHED_CORE_CREATE succeeded but PR_SCHED_CORE_GET failed with errno={val}"
            );
            let cs = if supported == 1 {
                Ok(val)
            } else {
                Err(val as i32)
            };
            (dumpable, cs)
        }

        let (d1, c1) = spawn_and_probe(IsolationProfile::Strict, None);
        let (d2, c2) = spawn_and_probe(IsolationProfile::Strict, None);
        assert_eq!(d1, 0, "strict VM 1 must have PR_GET_DUMPABLE == 0");
        assert_eq!(d2, 0, "strict VM 2 must have PR_GET_DUMPABLE == 0");
        if let (Ok(k1), Ok(k2)) = (c1, c2) {
            assert_ne!(k1, 0, "core_sched cookie 1 must be non-zero");
            assert_ne!(k2, 0, "core_sched cookie 2 must be non-zero");
            assert_ne!(k1, k2, "two strict VMs must receive distinct core_sched cookies");
        }
        // Tenant mode with no anchor (pid 0) or dead/host anchor (pid 1) must still get dumpable=0
        // and a non-zero core_sched cookie (never host cookie 0).
        let (dt1, ct1) = spawn_and_probe(IsolationProfile::Tenant, Some(0));
        let (dt2, ct2) = spawn_and_probe(IsolationProfile::Tenant, Some(1));
        assert_eq!(dt1, 0, "tenant VM 1 must have PR_GET_DUMPABLE == 0");
        assert_eq!(dt2, 0, "tenant VM 2 must have PR_GET_DUMPABLE == 0");
        if let (Ok(kt1), Ok(kt2)) = (ct1, ct2) {
            assert_ne!(kt1, 0, "tenant core_sched cookie 1 must be non-zero");
            assert_ne!(kt2, 0, "tenant core_sched cookie 2 must be non-zero");
            assert_ne!(kt1, kt2, "distinct tenant cookies when anchor unavailable");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn strict_hardening_child_process_macos_core_limit_zero() {
        for profile in [IsolationProfile::Strict, IsolationProfile::Tenant] {
            let mut pipe_fds = [-1i32; 2];
            assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                unsafe { libc::close(pipe_fds[0]) };
                let Ok(rep) = apply_isolation_hardening_quiet(profile, None) else {
                    unsafe { libc::_exit(1) };
                };
                let mut rl = libc::rlimit {
                    rlim_cur: 1,
                    rlim_max: 1,
                };
                let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut rl) };
                let ok: u8 = u8::from(
                    rc == 0
                        && rl.rlim_cur == 0
                        && rl.rlim_max == 0
                        && rep.rlimit_core == ControlStatus::Applied,
                );
                unsafe {
                    libc::write(pipe_fds[1], (&ok as *const u8).cast(), 1);
                    libc::close(pipe_fds[1]);
                    libc::_exit(0);
                }
            }
            unsafe { libc::close(pipe_fds[1]) };
            let mut ok = 0u8;
            let n = unsafe { libc::read(pipe_fds[0], (&mut ok as *mut u8).cast(), 1) };
            unsafe { libc::close(pipe_fds[0]) };
            let mut status = 0i32;
            unsafe { libc::waitpid(pid, &mut status, 0) };
            assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
            assert_eq!(n, 1);
            assert_eq!(
                ok, 1,
                "{} child must enforce RLIMIT_CORE == 0",
                profile.as_str()
            );
        }
    }

    #[test]
    fn landlock_abi_masks_and_policy_dedup_are_well_formed() {
        let m1 = landlock_handled_fs_for_abi(1);
        let m2 = landlock_handled_fs_for_abi(2);
        let m3 = landlock_handled_fs_for_abi(3);
        let m4 = landlock_handled_fs_for_abi(4);
        let m5 = landlock_handled_fs_for_abi(5);
        let m6 = landlock_handled_fs_for_abi(6);
        let m8 = landlock_handled_fs_for_abi(8);
        let m9 = landlock_handled_fs_for_abi(9);
        let m10 = landlock_handled_fs_for_abi(10);
        let m11 = landlock_handled_fs_for_abi(11);
        assert_eq!(LANDLOCK_MAX_SUPPORTED_ABI, 11);
        assert_eq!(m1, (1u64 << 13) - 1);
        assert_eq!(m2, m1 | LANDLOCK_ACCESS_FS_REFER);
        assert_eq!(m3, m2 | LANDLOCK_ACCESS_FS_TRUNCATE);
        assert_eq!(m4, m3);
        assert_eq!(m5, m4 | LANDLOCK_ACCESS_FS_IOCTL_DEV);
        assert_eq!(m6, m5);
        assert_eq!(m8, m6);
        assert_eq!(m9, m8 | LANDLOCK_ACCESS_FS_RESOLVE_UNIX);
        assert_eq!(m10, m9);
        assert_eq!(m11, m10);
        assert_eq!(landlock_scoped_for_abi(5), 0);
        for abi in 6..=11 {
            assert_eq!(
                landlock_scoped_for_abi(abi),
                LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
            );
            assert_eq!(landlock_ruleset_attr_size_for_abi(abi), 24);
        }
        assert_eq!(landlock_ruleset_attr_size_for_abi(1), 8);
        assert_eq!(landlock_ruleset_attr_size_for_abi(3), 8);
        assert_eq!(landlock_ruleset_attr_size_for_abi(4), 16);
        assert_eq!(landlock_ruleset_attr_size_for_abi(5), 16);

        // Network access masks stay 0 unless --no-host-net is active.
        for abi in 1..=11 {
            assert_eq!(landlock_handled_net_for_abi(abi, false), 0);
        }
        for abi in 1..=3 {
            assert_eq!(landlock_handled_net_for_abi(abi, true), 0);
        }
        let tcp_only = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
        let tcp_and_udp =
            tcp_only | LANDLOCK_ACCESS_NET_BIND_UDP | LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP;
        for abi in 4..=9 {
            assert_eq!(landlock_handled_net_for_abi(abi, true), tcp_only);
        }
        for abi in 10..=11 {
            assert_eq!(landlock_handled_net_for_abi(abi, true), tcp_and_udp);
        }

        // Graceful ABI fallback ladder steps cleanly from v11 down to v1.
        let mut ladder = Vec::new();
        let mut cur = LANDLOCK_MAX_SUPPORTED_ABI;
        while let Some(prev) = landlock_next_fallback_abi(cur) {
            ladder.push(prev);
            cur = prev;
        }
        assert_eq!(ladder, vec![9, 6, 5, 4, 3, 2, 1]);

        // Regular-file rule masks never include directory-only or RESOLVE_UNIX bits (prevents EINVAL).
        let file_rw_v10 = landlock_rule_access_mask(LandlockAccessKind::ReadWrite, false, m10);
        assert_eq!(
            file_rw_v10
                & (LANDLOCK_ACCESS_FS_READ_DIR
                    | LANDLOCK_ACCESS_FS_MAKE_REG
                    | LANDLOCK_ACCESS_FS_REMOVE_FILE
                    | LANDLOCK_ACCESS_FS_REFER
                    | LANDLOCK_ACCESS_FS_RESOLVE_UNIX),
            0
        );
        assert_ne!(file_rw_v10 & LANDLOCK_ACCESS_FS_READ_FILE, 0);
        assert_ne!(file_rw_v10 & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
        assert_ne!(file_rw_v10 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);

        // ABI v9+ allows RESOLVE_UNIX on ReadWrite directories and Unix socket entries,
        // never on ReadOnly or virtio-fs share rules.
        let dir_rw_v8 = landlock_rule_access_mask(LandlockAccessKind::ReadWrite, true, m8);
        let dir_rw_v9 = landlock_rule_access_mask(LandlockAccessKind::ReadWrite, true, m9);
        assert_eq!(dir_rw_v8 & LANDLOCK_ACCESS_FS_RESOLVE_UNIX, 0);
        assert_ne!(dir_rw_v9 & LANDLOCK_ACCESS_FS_RESOLVE_UNIX, 0);
        assert_eq!(
            landlock_rule_access_mask(LandlockAccessKind::ReadOnly, true, m9)
                & LANDLOCK_ACCESS_FS_RESOLVE_UNIX,
            0
        );
        assert_eq!(
            landlock_rule_access_mask(LandlockAccessKind::ShareReadWrite, true, m9)
                & LANDLOCK_ACCESS_FS_RESOLVE_UNIX,
            0
        );
        assert_eq!(
            landlock_rule_access_mask_for_entry(LandlockAccessKind::ReadWrite, false, true, m9),
            LANDLOCK_ACCESS_FS_RESOLVE_UNIX
        );
        assert_eq!(
            landlock_rule_access_mask_for_entry(LandlockAccessKind::ReadWrite, false, true, m8),
            0
        );
        assert_eq!(
            landlock_rule_access_mask_for_entry(LandlockAccessKind::ReadOnly, false, true, m9),
            0
        );

        let dir_rw_v1 = landlock_rule_access_mask(LandlockAccessKind::ReadWrite, true, m1);
        assert_eq!(dir_rw_v1 & LANDLOCK_ACCESS_FS_REFER, 0);
        assert_eq!(dir_rw_v1 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
        assert_eq!(dir_rw_v1 & LANDLOCK_ACCESS_FS_EXECUTE, 0);

        // DeviceIoctl grants strictly READ_FILE | WRITE_FILE | IOCTL_DEV (+ READ_DIR on dirs),
        // never TRUNCATE/REMOVE/MAKE/EXECUTE/RESOLVE_UNIX.
        let m4 = landlock_handled_fs_for_abi(4);
        let m5 = landlock_handled_fs_for_abi(5);
        let dev_dir_v4 = landlock_rule_access_mask(LandlockAccessKind::DeviceIoctl, true, m4);
        let dev_dir_v5 = landlock_rule_access_mask(LandlockAccessKind::DeviceIoctl, true, m5);
        let dev_file_v5 = landlock_rule_access_mask(LandlockAccessKind::DeviceIoctl, false, m5);
        assert_eq!(
            dev_dir_v4,
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_READ_DIR
        );
        assert_eq!(
            dev_dir_v5,
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_READ_DIR
                | LANDLOCK_ACCESS_FS_IOCTL_DEV
        );
        assert_eq!(
            dev_file_v5,
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_IOCTL_DEV
        );
        assert_eq!(
            dev_dir_v5
                & (LANDLOCK_ACCESS_FS_TRUNCATE
                    | LANDLOCK_ACCESS_FS_REMOVE_FILE
                    | LANDLOCK_ACCESS_FS_REMOVE_DIR
                    | LANDLOCK_ACCESS_FS_MAKE_REG
                    | LANDLOCK_ACCESS_FS_EXECUTE
                    | LANDLOCK_ACCESS_FS_RESOLVE_UNIX),
            0
        );
        assert_eq!(
            landlock_rule_access_mask(LandlockAccessKind::ReadWrite, true, m5)
                & LANDLOCK_ACCESS_FS_IOCTL_DEV,
            0
        );

        let mut pol = LandlockPolicy::default();
        pol.push_rw(PathBuf::from("/tmp/sb1"));
        pol.push_rw(PathBuf::from("/tmp/sb1"));
        pol.push_ro(PathBuf::from("/tmp/sb1"));
        pol.push_ro(PathBuf::from("/tmp/snap1"));
        pol.push_device_ioctl(PathBuf::from("/dev/snd"));
        pol.push_device_ioctl(PathBuf::from("/dev/snd"));
        assert_eq!(pol.rw_paths, vec![PathBuf::from("/tmp/sb1")]);
        assert_eq!(pol.ro_paths, vec![PathBuf::from("/tmp/snap1")]);
        assert_eq!(pol.device_ioctl_paths, vec![PathBuf::from("/dev/snd")]);

        let rep = BaselineHardeningReport {
            rlimit_core: ControlStatus::Applied,
            dumpable: ControlStatus::Applied,
            no_new_privs: ControlStatus::Applied,
        };
        assert_eq!(
            rep.to_string(),
            "rlimit_core=applied dumpable=applied no_new_privs=applied"
        );
        assert_eq!(
            LandlockStatus::Applied { abi: 3, rules: 2 }.to_string(),
            "applied(abi=v3,rules=2)"
        );
    }

    #[test]
    fn landlock_strict_isolation_fails_closed_when_unsupported() {
        let err = enforce_landlock_status(
            IsolationProfile::Strict,
            LandlockStatus::Unsupported(libc::ENOSYS),
        )
        .unwrap_err();
        assert!(err.contains("strict"), "unexpected err: {err}");
        assert!(err.contains("Landlock"), "unexpected err: {err}");

        let err2 = enforce_landlock_status(
            IsolationProfile::Strict,
            LandlockStatus::Unsupported(libc::EOPNOTSUPP),
        )
        .unwrap_err();
        assert!(err2.contains("strict"), "unexpected err: {err2}");

        assert_eq!(
            enforce_landlock_status(
                IsolationProfile::Standard,
                LandlockStatus::Unsupported(libc::ENOSYS),
            )
            .unwrap(),
            LandlockStatus::Unsupported(libc::ENOSYS)
        );
        let err_tenant = enforce_landlock_status(
            IsolationProfile::Tenant,
            LandlockStatus::Unsupported(libc::EOPNOTSUPP),
        )
        .unwrap_err();
        assert!(err_tenant.contains("tenant"), "unexpected err: {err_tenant}");
        assert!(err_tenant.contains("Landlock"), "unexpected err: {err_tenant}");
        let err_tenant_enosys = enforce_landlock_status(
            IsolationProfile::Tenant,
            LandlockStatus::Unsupported(libc::ENOSYS),
        )
        .unwrap_err();
        assert!(
            err_tenant_enosys.contains("tenant"),
            "unexpected err: {err_tenant_enosys}"
        );
        assert_eq!(
            enforce_landlock_status(
                IsolationProfile::Strict,
                LandlockStatus::Applied { abi: 4, rules: 3 },
            )
            .unwrap(),
            LandlockStatus::Applied { abi: 4, rules: 3 }
        );
        assert_eq!(
            enforce_landlock_status(IsolationProfile::Strict, LandlockStatus::NotApplicable)
                .unwrap(),
            LandlockStatus::NotApplicable
        );
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn baseline_hardening_and_landlock_confine_child_process_to_sandbox_and_snapshot_dirs() {
        let base = std::env::temp_dir().join(format!(
            "kido-vmm-landlock-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let sandbox_dir = base.join("tenants/t1/sandboxes/sb1");
        let snap_dir = base.join("tenants/t1/snapshots");
        let sibling_dir = base.join("tenants/t2/arenas/a1");
        std::fs::create_dir_all(&sandbox_dir).unwrap();
        std::fs::create_dir_all(&snap_dir).unwrap();
        std::fs::create_dir_all(&sibling_dir).unwrap();
        let sibling_key = sibling_dir.join("master.key");
        std::fs::write(&sibling_key, [0x42u8; 32]).unwrap();

        let mut policy = LandlockPolicy::default();
        policy.push_rw(sandbox_dir.clone());
        policy.push_rw(snap_dir.clone());

        let mut pipe_fds = [-1i32; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::close(pipe_fds[0]) };
            let Ok(_base_rep) = apply_baseline_process_hardening_quiet() else {
                unsafe { libc::_exit(10) };
            };
            let dumpable = current_dumpable().unwrap_or(-1);
            let nnp = current_no_new_privs().unwrap_or(-1);
            let ll = match apply_landlock_filesystem_confinement_quiet(&policy) {
                Ok(status) => status,
                Err(_) => unsafe { libc::_exit(11) },
            };
            // Allowed sandbox and snapshot dirs remain readable and writable.
            if std::fs::write(sandbox_dir.join("vmm.state"), "running\n").is_err() {
                unsafe { libc::_exit(12) };
            }
            if std::fs::write(snap_dir.join("ram.bin"), b"snap-data").is_err() {
                unsafe { libc::_exit(13) };
            }
            let sibling_blocked: u8 = match ll {
                LandlockStatus::Applied { .. } => match std::fs::read(&sibling_key) {
                    Err(e) if e.raw_os_error() == Some(libc::EACCES) => 1,
                    _ => 0,
                },
                LandlockStatus::Unsupported(_) | LandlockStatus::NotApplicable => 2,
            };
            let out = [dumpable as u8, nnp as u8, sibling_blocked];
            unsafe {
                libc::write(pipe_fds[1], out.as_ptr().cast(), out.len());
                libc::close(pipe_fds[1]);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(pipe_fds[1]) };
        let mut out = [0u8; 3];
        let n = unsafe { libc::read(pipe_fds[0], out.as_mut_ptr().cast(), out.len()) };
        unsafe { libc::close(pipe_fds[0]) };
        let mut status = 0i32;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "child exited abnormally: status={status}"
        );
        assert_eq!(n, 3);
        assert_eq!(out[0], 0, "baseline hardening must set PR_GET_DUMPABLE == 0");
        assert_eq!(out[1], 1, "baseline hardening must set PR_GET_NO_NEW_PRIVS == 1");
        assert!(
            out[2] == 1 || out[2] == 2,
            "when Landlock is active, opening sibling tenant master.key must fail with EACCES (got {})",
            out[2]
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn landlock_containers_layout_allows_snapshot_dir_and_blocks_sibling_or_host_paths() {
        let base = std::env::temp_dir().join(format!(
            "kido-vmm-landlock-ctr-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let ctr_dir = base.join("containers/c1");
        let sibling_ctr = base.join("containers/c2");
        let snap_dir = base.join("snapshots");
        let snap_tmp = snap_dir.join(".snap-s0-test");
        std::fs::create_dir_all(&ctr_dir).unwrap();
        std::fs::create_dir_all(&sibling_ctr).unwrap();
        std::fs::create_dir_all(&snap_tmp).unwrap();
        let sibling_secret = sibling_ctr.join("key");
        std::fs::write(&sibling_secret, b"sibling-key").unwrap();

        let mut policy = LandlockPolicy::default();
        policy.push_rw(ctr_dir.clone());
        policy.push_rw(snap_dir.clone());

        let mut pipe_fds = [-1i32; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::close(pipe_fds[0]) };
            let ll = match apply_landlock_filesystem_confinement_quiet(&policy) {
                Ok(status) => status,
                Err(_) => unsafe { libc::_exit(11) },
            };
            if std::fs::write(ctr_dir.join("vmm.state"), "running\n").is_err() {
                unsafe { libc::_exit(12) };
            }
            if std::fs::write(snap_tmp.join("state.bin"), b"snap-state").is_err() {
                unsafe { libc::_exit(13) };
            }
            let blocked: u8 = match ll {
                LandlockStatus::Applied { .. } => {
                    let sib = matches!(
                        std::fs::read(&sibling_secret),
                        Err(e) if e.raw_os_error() == Some(libc::EACCES)
                    );
                    let host = matches!(
                        std::fs::read("/etc/hostname"),
                        Err(e) if e.raw_os_error() == Some(libc::EACCES)
                    );
                    let root_wr = matches!(
                        std::fs::write(base.join("escape"), b"x"),
                        Err(e) if e.raw_os_error() == Some(libc::EACCES)
                    );
                    if sib && host && root_wr { 1 } else { 0 }
                }
                LandlockStatus::Unsupported(_) | LandlockStatus::NotApplicable => 2,
            };
            let out = [blocked];
            unsafe {
                libc::write(pipe_fds[1], out.as_ptr().cast(), out.len());
                libc::close(pipe_fds[1]);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(pipe_fds[1]) };
        let mut out = [0u8; 1];
        let n = unsafe { libc::read(pipe_fds[0], out.as_mut_ptr().cast(), out.len()) };
        unsafe { libc::close(pipe_fds[0]) };
        let mut status = 0i32;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "child exited abnormally: status={status}"
        );
        assert_eq!(n, 1);
        assert!(
            out[0] == 1 || out[0] == 2,
            "Landlock must block sibling container, parent root write, and /etc/hostname (got {})",
            out[0]
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn landlock_resolve_unix_rule_grants_only_unix_resolve_bit() {
        let handled_v9 = landlock_handled_fs_for_abi(9);
        assert_eq!(
            landlock_rule_access_mask_for_entry(
                LandlockAccessKind::ResolveUnix,
                true,
                false,
                handled_v9,
            ),
            LANDLOCK_ACCESS_FS_RESOLVE_UNIX
        );
        assert_eq!(
            landlock_rule_access_mask_for_entry(
                LandlockAccessKind::ResolveUnix,
                false,
                true,
                handled_v9,
            ),
            LANDLOCK_ACCESS_FS_RESOLVE_UNIX
        );
        assert_eq!(
            landlock_rule_access_mask_for_entry(
                LandlockAccessKind::ResolveUnix,
                false,
                false,
                handled_v9,
            ),
            0
        );
        // ResolveUnixSocket MUST authorize only an actual socket inode, never a directory.
        assert_eq!(
            landlock_rule_access_mask_for_entry(
                LandlockAccessKind::ResolveUnixSocket,
                false,
                true,
                handled_v9,
            ),
            LANDLOCK_ACCESS_FS_RESOLVE_UNIX
        );
        assert_eq!(
            landlock_rule_access_mask_for_entry(
                LandlockAccessKind::ResolveUnixSocket,
                true,
                false,
                handled_v9,
            ),
            0
        );
        assert_eq!(
            landlock_rule_access_mask_for_entry(
                LandlockAccessKind::ResolveUnixSocket,
                false,
                false,
                handled_v9,
            ),
            0
        );
        // On kernels older than ABI v9 (no RESOLVE_UNIX bit), ResolveUnix adds no FS rights.
        let handled_v6 = landlock_handled_fs_for_abi(6);
        assert_eq!(
            landlock_rule_access_mask_for_entry(
                LandlockAccessKind::ResolveUnix,
                true,
                false,
                handled_v6,
            ),
            0
        );
    }
}
