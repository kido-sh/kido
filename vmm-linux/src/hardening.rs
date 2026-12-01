//! Process and CPU microarchitectural hardening for `--isolation=strict`.
//!
//! All kernel features are queried dynamically with graceful fallbacks when an
//! optional kernel capability (for example `CONFIG_SCHED_CORE` or
//! `PR_SET_SPECULATION_CTRL`) is absent on older or minimal kernels.

use std::fmt;

#[cfg(target_os = "linux")]
const PR_SCHED_CORE: libc::c_int = 62;
#[cfg(target_os = "linux")]
const SCHED_CORE_GET: libc::c_ulong = 0;
#[cfg(target_os = "linux")]
const SCHED_CORE_CREATE: libc::c_ulong = 1;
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
    ReadbackError(i32),
    Unsupported(i32),
    NotApplicable,
}

impl fmt::Display for CoreSchedStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Created(cookie) => write!(f, "cookie={cookie:#018x}"),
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
/// explicitly with `--isolation=strict`.
pub fn apply_early_slot_strict_hardening() -> Result<(), String> {
    let _ = disable_core_dumps()?;
    let _ = set_non_dumpable()?;
    Ok(())
}

/// Applies the full `--isolation=strict` hardening controls using only raw
/// syscalls (no logging or locking).
fn apply_strict_hardening_quiet() -> Result<HardeningReport, String> {
    let rlimit_core = disable_core_dumps()?;
    let dumpable = set_non_dumpable()?;

    #[cfg(target_os = "linux")]
    let (no_new_privs, core_sched, spec_store_bypass, spec_indirect_br, spec_l1d_flush) = {
        let nnp = if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0 {
            ControlStatus::Applied
        } else {
            ControlStatus::Unsupported(
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL),
            )
        };
        let cs = create_unique_core_sched_cookie();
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
        (nnp, cs, ssbd, ibpb, l1d)
    };

    #[cfg(not(target_os = "linux"))]
    let (no_new_privs, core_sched, spec_store_bypass, spec_indirect_br, spec_l1d_flush) = (
        ControlStatus::NotApplicable,
        CoreSchedStatus::NotApplicable,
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

/// Applies the full `--isolation=strict` process and CPU microarchitectural
/// hardening suite before guest RAM population and vCPU thread creation.
///
/// Always assigns a brand-new per-VM `PR_SCHED_CORE` cookie on Linux kernels
/// with `CONFIG_SCHED_CORE` so sibling strict VMs cannot co-schedule on SMT
/// hyperthreads of the same physical core.
pub fn apply_strict_hardening() -> Result<HardeningReport, String> {
    let report = apply_strict_hardening_quiet()?;
    eprintln!("kido-vmm: strict isolation active ({report})");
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
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn strict_hardening_child_process_dumpable_zero_and_distinct_core_cookies() {
        fn spawn_and_probe() -> (i32, Result<u64, i32>) {
            let mut pipe_fds = [-1i32; 2];
            assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                unsafe { libc::close(pipe_fds[0]) };
                let Ok(rep) = apply_strict_hardening_quiet() else {
                    unsafe { libc::_exit(1) };
                };
                let dumpable = current_dumpable().unwrap_or(-1);
                let (supported, cookie_or_err) = match rep.core_sched {
                    CoreSchedStatus::Created(c) => (1i32, c),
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

        let (d1, c1) = spawn_and_probe();
        let (d2, c2) = spawn_and_probe();
        assert_eq!(d1, 0, "strict VM 1 must have PR_GET_DUMPABLE == 0");
        assert_eq!(d2, 0, "strict VM 2 must have PR_GET_DUMPABLE == 0");
        if let (Ok(k1), Ok(k2)) = (c1, c2) {
            assert_ne!(k1, 0, "core_sched cookie 1 must be non-zero");
            assert_ne!(k2, 0, "core_sched cookie 2 must be non-zero");
            assert_ne!(k1, k2, "two strict VMs must receive distinct core_sched cookies");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn strict_hardening_child_process_macos_core_limit_zero() {
        let mut pipe_fds = [-1i32; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::close(pipe_fds[0]) };
            let Ok(rep) = apply_strict_hardening_quiet() else {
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
        assert_eq!(ok, 1, "strict child must enforce RLIMIT_CORE == 0");
    }
}
