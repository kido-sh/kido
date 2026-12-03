//! Process and CPU microarchitectural hardening for `--isolation=tenant` and `--isolation=strict`.
//!
//! All kernel features are queried dynamically with graceful fallbacks when an
//! optional kernel capability (for example `CONFIG_SCHED_CORE` or
//! `PR_SET_SPECULATION_CTRL`) is absent on older or minimal kernels.

use std::fmt;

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

/// Applies early process hardening when an idle `--slot-wait` worker is launched
/// explicitly with `--isolation=tenant` or `--isolation=strict`.
pub fn apply_early_slot_strict_hardening() -> Result<(), String> {
    let _ = disable_core_dumps()?;
    let _ = set_non_dumpable()?;
    Ok(())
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
        let nnp = if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0 {
            ControlStatus::Applied
        } else {
            ControlStatus::Unsupported(
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL),
            )
        };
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

/// Applies the full `--isolation=strict` process and CPU microarchitectural
/// hardening suite before guest RAM population and vCPU thread creation.
#[allow(dead_code)]
pub fn apply_strict_hardening() -> Result<HardeningReport, String> {
    apply_isolation_hardening(IsolationProfile::Strict, None)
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
}
