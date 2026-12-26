//! Pure-Rust Linux `seccomp-bpf` syscall allowlist filter for `kido-vmm`.
//!
//! Compiles a balanced binary-search classic BPF (`sock_filter`) program covering
//! both `x86_64` and `aarch64` Linux ABIs with zero external crate dependencies.
//! Applied after VMM device/socket/Landlock initialization and before spawning
//! device worker threads and entering the KVM vCPU run loop.

use std::fmt;

use crate::virtio::cow::IsolationProfile;

/// Linux `struct sock_filter` (`<linux/filter.h>`, 8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Linux `struct sock_fprog` (`<linux/filter.h>`).
#[repr(C)]
#[allow(dead_code)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const _: () = assert!(std::mem::size_of::<SockFilter>() == 8);

/// Maximum BPF instructions accepted by Linux `SECCOMP_SET_MODE_FILTER`.
pub const BPF_MAXINSNS: usize = 4096;

// Classic BPF instruction classes, modes, and jump ops (<linux/bpf_common.h>).
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JA: u16 = 0x00;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const BPF_LD_W_ABS: u16 = BPF_LD | BPF_W | BPF_ABS;
const BPF_JMP_JA: u16 = BPF_JMP | BPF_JA;
const BPF_JMP_JEQ_K: u16 = BPF_JMP | BPF_JEQ | BPF_K;
const BPF_JMP_JGE_K: u16 = BPF_JMP | BPF_JGE | BPF_K;
const BPF_JMP_JSET_K: u16 = BPF_JMP | BPF_JSET | BPF_K;
const BPF_RET_K: u16 = BPF_RET | BPF_K;

// Offsets inside Linux `struct seccomp_data` (<linux/seccomp.h>).
// Both AUDIT_ARCH_X86_64 and AUDIT_ARCH_AARCH64 are strictly little-endian (__AUDIT_ARCH_LE),
// so for each 64-bit args[i] at byte 16 + 8*i, the low 32 bits sit at +0 and high 32 bits at +4.
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
const SECCOMP_DATA_ARGS0_LO_OFFSET: u32 = 16;
const SECCOMP_DATA_ARGS0_HI_OFFSET: u32 = 20;
const SECCOMP_DATA_ARGS2_LO_OFFSET: u32 = 32;
const SECCOMP_DATA_ARGS2_HI_OFFSET: u32 = 36;

// Linux audit architecture identifiers (<linux/audit.h>).
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

/// x32 ABI bit set in `seccomp_data.nr` for x32 syscalls on x86_64 kernels.
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

// Linux seccomp return actions (<linux/seccomp.h>).
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO_MASK: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
pub const SECCOMP_ERRNO_EPERM: u32 = 1;
#[allow(dead_code)]
pub const SECCOMP_RET_EPERM: u32 = SECCOMP_RET_ERRNO_MASK | SECCOMP_ERRNO_EPERM;
// Linux ENOSYS is 38 on both x86_64 and aarch64 (<asm-generic/errno.h>).
pub const SECCOMP_ERRNO_ENOSYS: u32 = 38;
pub const SECCOMP_RET_ENOSYS: u32 = SECCOMP_RET_ERRNO_MASK | SECCOMP_ERRNO_ENOSYS;

// Linux clone(2) flag constants (<linux/sched.h>) inspected in args[0] on x86_64 and aarch64.
pub const CLONE_THREAD: u32 = 0x0001_0000;
pub const CLONE_NEWNS: u32 = 0x0002_0000;
pub const CLONE_NEWCGROUP: u32 = 0x0200_0000;
pub const CLONE_NEWUTS: u32 = 0x0400_0000;
pub const CLONE_NEWIPC: u32 = 0x0800_0000;
pub const CLONE_NEWUSER: u32 = 0x1000_0000;
pub const CLONE_NEWPID: u32 = 0x2000_0000;
pub const CLONE_NEWNET: u32 = 0x4000_0000;
pub const CLONE_FORBIDDEN_NAMESPACE_FLAGS: u32 = CLONE_NEWNS
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET;

// Linux socket(2) address families (<linux/socket.h>) permitted post-seccomp on x86_64 and aarch64.
pub const AF_UNIX: u32 = 1;
pub const AF_INET: u32 = 2;

// Linux mmap(2)/mprotect(2) memory protection flags (<asm-generic/mman-common.h>).
pub const PROT_WRITE: u32 = 0x2;
pub const PROT_EXEC: u32 = 0x4;

// Linux prctl(2) safe post-seccomp operations (<linux/prctl.h>).
pub const PR_GET_PDEATHSIG: u32 = 2;
pub const PR_GET_DUMPABLE: u32 = 3;
pub const PR_SET_NAME: u32 = 15;
pub const PR_GET_NAME: u32 = 16;
pub const PR_GET_SECCOMP: u32 = 21;
pub const PR_SET_TIMERSLACK: u32 = 29;
pub const PR_GET_TIMERSLACK: u32 = 30;
pub const PR_GET_NO_NEW_PRIVS: u32 = 39;
pub const PR_GET_SPECULATION_CTRL: u32 = 52;

const PRCTL_ALLOWED_OPTIONS: &[u32] = &[
    PR_GET_PDEATHSIG,
    PR_GET_DUMPABLE,
    PR_SET_NAME,
    PR_GET_NAME,
    PR_GET_SECCOMP,
    PR_SET_TIMERSLACK,
    PR_GET_TIMERSLACK,
    PR_GET_NO_NEW_PRIVS,
    PR_GET_SPECULATION_CTRL,
];

#[cfg(target_os = "linux")]
const _: () = {
    assert!(SECCOMP_ERRNO_EPERM == libc::EPERM as u32);
    assert!(SECCOMP_ERRNO_ENOSYS == libc::ENOSYS as u32);
    assert!(CLONE_THREAD == libc::CLONE_THREAD as u32);
    assert!(CLONE_NEWNS == libc::CLONE_NEWNS as u32);
    assert!(CLONE_NEWCGROUP == libc::CLONE_NEWCGROUP as u32);
    assert!(CLONE_NEWUTS == libc::CLONE_NEWUTS as u32);
    assert!(CLONE_NEWIPC == libc::CLONE_NEWIPC as u32);
    assert!(CLONE_NEWUSER == libc::CLONE_NEWUSER as u32);
    assert!(CLONE_NEWPID == libc::CLONE_NEWPID as u32);
    assert!(CLONE_NEWNET == libc::CLONE_NEWNET as u32);
    assert!(AF_UNIX == libc::AF_UNIX as u32);
    assert!(AF_INET == libc::AF_INET as u32);
    assert!(PROT_WRITE == libc::PROT_WRITE as u32);
    assert!(PROT_EXEC == libc::PROT_EXEC as u32);
    assert!(PR_GET_PDEATHSIG == libc::PR_GET_PDEATHSIG as u32);
    assert!(PR_GET_DUMPABLE == libc::PR_GET_DUMPABLE as u32);
    assert!(PR_SET_NAME == libc::PR_SET_NAME as u32);
    assert!(PR_GET_NAME == libc::PR_GET_NAME as u32);
    assert!(PR_GET_SECCOMP == libc::PR_GET_SECCOMP as u32);
    assert!(PR_SET_TIMERSLACK == libc::PR_SET_TIMERSLACK as u32);
    assert!(PR_GET_TIMERSLACK == libc::PR_GET_TIMERSLACK as u32);
    assert!(PR_GET_NO_NEW_PRIVS == libc::PR_GET_NO_NEW_PRIVS as u32);
};

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1 << 0;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

/// Target Linux CPU architecture for seccomp-bpf program generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SeccompArch {
    X86_64,
    Aarch64,
}

impl SeccompArch {
    #[must_use]
    pub const fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[must_use]
    pub const fn current() -> Self {
        Self::X86_64
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    #[must_use]
    pub const fn current() -> Self {
        Self::Aarch64
    }
}

/// Optional VMM subsystem toggles that widen or narrow the syscall allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompConfig {
    pub allow_virtio_fs: bool,
    pub allow_notify: bool,
    /// When `false` (`--no-host-net`), blocks `socket(AF_INET)` post-seccomp so only `AF_UNIX`
    /// sockets may be created (for externalized network namespace / proxy deployments).
    pub allow_host_net: bool,
    /// Process TGID/PID allowed in `tgkill`, `prlimit64`, `sched_setaffinity`, and
    /// `sched_getaffinity`. When `0`, resolved to the current process PID at filter build time.
    pub self_pid: u32,
}

impl Default for SeccompConfig {
    fn default() -> Self {
        Self {
            allow_virtio_fs: false,
            allow_notify: false,
            allow_host_net: true,
            self_pid: 0,
        }
    }
}

impl SeccompConfig {
    fn resolve_self_pid(self) -> Result<u32, String> {
        let pid = if self.self_pid > 0 {
            self.self_pid
        } else {
            std::process::id()
        };
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(format!("invalid seccomp self_pid {pid}"));
        }
        Ok(pid)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SeccompStatus {
    Applied { insns: usize, tsync: bool },
    Unsupported(i32),
    NotApplicable,
}

impl fmt::Display for SeccompStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Applied { insns, tsync } => {
                write!(f, "applied(insns={insns},tsync={tsync})")
            }
            Self::Unsupported(errno) => write!(f, "unsupported(errno={errno})"),
            Self::NotApplicable => f.write_str("n/a"),
        }
    }
}

/// Classified return outcome of `seccomp(SECCOMP_SET_MODE_FILTER, TSYNC, &prog)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsyncSyscallOutcome {
    /// Filter installed and synchronized across every thread (`rc == 0`).
    Synced,
    /// Positive TID (`rc > 0`) of the first thread that failed to synchronize.
    /// Per Linux `seccomp(2)`, `errno` is NOT updated on this return path.
    TsyncThreadConflict(i64),
    /// Negative return (`-1`) with a valid kernel `errno`.
    OsError(i32),
}

/// Classifies the raw return value of `syscall(SYS_seccomp, ..., TSYNC, ...)`.
///
/// Only interprets `last_errno` when `rc < 0` so a positive thread ID (`rc > 0`)
/// is never confused with a stale `errno` value.
#[must_use]
pub const fn classify_seccomp_tsync_result(rc: i64, last_errno: i32) -> TsyncSyscallOutcome {
    if rc == 0 {
        TsyncSyscallOutcome::Synced
    } else if rc > 0 {
        TsyncSyscallOutcome::TsyncThreadConflict(rc)
    } else {
        TsyncSyscallOutcome::OsError(last_errno)
    }
}

/// Decides whether Linux Landlock and seccomp-bpf confinement should be applied.
///
/// Attached accelerator devices (`VirtioMetal` via `--gpu`/`--gpu-worker` or snapshot
/// PCI slot 3 restore, and `VirtioNPU` via `--npu`/`--npu-worker`) rely on external
/// worker management (`execve`, `memfd_create`, `kill`). Under hardened isolation
/// (`tenant` and `strict`), bypassing confinement is unconditionally rejected fail-closed.
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64")),
    allow(dead_code)
)]
pub fn should_apply_linux_confinement(
    profile: IsolationProfile,
    has_metal_device: bool,
    gpu: bool,
    has_gpu_worker: bool,
    has_npu: bool,
) -> Result<bool, String> {
    if !has_metal_device && !gpu && !has_gpu_worker && !has_npu {
        Ok(true)
    } else if profile.is_hardened() {
        let what = if has_npu && !has_metal_device && !gpu && !has_gpu_worker {
            "VirtioNPU (--npu/--npu-worker)"
        } else {
            "VirtioMetal (--gpu/--gpu-worker or GPU snapshot restore)"
        };
        Err(format!(
            "--isolation={} does not permit bypassing Landlock/seccomp confinement with {what}",
            profile.as_str()
        ))
    } else {
        Ok(false)
    }
}

/// Enforces fail-closed seccomp semantics under hardened isolation (`tenant` and `strict`).
pub fn enforce_seccomp_status(
    profile: IsolationProfile,
    status: SeccompStatus,
) -> Result<SeccompStatus, String> {
    match status {
        SeccompStatus::Unsupported(errno) if profile.is_hardened() => Err(format!(
            "--isolation={} requires Linux seccomp-bpf filter support (errno={errno})",
            profile.as_str()
        )),
        SeccompStatus::Applied { tsync: false, .. } if profile.is_hardened() => Err(format!(
            "--isolation={} requires Linux seccomp-bpf TSYNC thread synchronization support",
            profile.as_str()
        )),
        other => Ok(other),
    }
}

/// Canonical Linux `x86_64` syscall numbers (`arch/x86/entry/syscalls/syscall_64.tbl`).
#[allow(dead_code)]
pub mod nr_x86_64 {
    // Allowed base syscalls
    pub const READ: u32 = 0;
    pub const WRITE: u32 = 1;
    pub const OPEN: u32 = 2;
    pub const CLOSE: u32 = 3;
    pub const STAT: u32 = 4;
    pub const FSTAT: u32 = 5;
    pub const LSTAT: u32 = 6;
    pub const POLL: u32 = 7;
    pub const LSEEK: u32 = 8;
    pub const MMAP: u32 = 9;
    pub const MPROTECT: u32 = 10;
    pub const MUNMAP: u32 = 11;
    pub const BRK: u32 = 12;
    pub const RT_SIGACTION: u32 = 13;
    pub const RT_SIGPROCMASK: u32 = 14;
    pub const RT_SIGRETURN: u32 = 15;
    pub const IOCTL: u32 = 16;
    pub const PREAD64: u32 = 17;
    pub const PWRITE64: u32 = 18;
    pub const READV: u32 = 19;
    pub const WRITEV: u32 = 20;
    pub const ACCESS: u32 = 21;
    pub const PIPE: u32 = 22;
    pub const SELECT: u32 = 23;
    pub const SCHED_YIELD: u32 = 24;
    pub const MREMAP: u32 = 25;
    pub const MSYNC: u32 = 26;
    pub const MINCORE: u32 = 27;
    pub const MADVISE: u32 = 28;
    pub const DUP: u32 = 32;
    pub const DUP2: u32 = 33;
    pub const NANOSLEEP: u32 = 35;
    pub const GETPID: u32 = 39;
    pub const SENDFILE: u32 = 40;
    pub const SOCKET: u32 = 41;
    pub const CONNECT: u32 = 42;
    pub const ACCEPT: u32 = 43;
    pub const SENDTO: u32 = 44;
    pub const RECVFROM: u32 = 45;
    pub const SENDMSG: u32 = 46;
    pub const RECVMSG: u32 = 47;
    pub const SHUTDOWN: u32 = 48;
    pub const BIND: u32 = 49;
    pub const LISTEN: u32 = 50;
    pub const GETSOCKNAME: u32 = 51;
    pub const GETPEERNAME: u32 = 52;
    pub const SOCKETPAIR: u32 = 53;
    pub const SETSOCKOPT: u32 = 54;
    pub const GETSOCKOPT: u32 = 55;
    pub const CLONE: u32 = 56;
    pub const EXIT: u32 = 60;
    pub const UNAME: u32 = 63;
    pub const FCNTL: u32 = 72;
    pub const FLOCK: u32 = 73;
    pub const FSYNC: u32 = 74;
    pub const FDATASYNC: u32 = 75;
    pub const TRUNCATE: u32 = 76;
    pub const FTRUNCATE: u32 = 77;
    pub const GETDENTS: u32 = 78;
    pub const GETCWD: u32 = 79;
    pub const RENAME: u32 = 82;
    pub const MKDIR: u32 = 83;
    pub const RMDIR: u32 = 84;
    pub const LINK: u32 = 86;
    pub const UNLINK: u32 = 87;
    pub const READLINK: u32 = 89;
    pub const CHMOD: u32 = 90;
    pub const FCHMOD: u32 = 91;
    pub const UMASK: u32 = 95;
    pub const GETTIMEOFDAY: u32 = 96;
    pub const GETRLIMIT: u32 = 97;
    pub const GETRUSAGE: u32 = 98;
    pub const SYSINFO: u32 = 99;
    pub const GETUID: u32 = 102;
    pub const GETGID: u32 = 104;
    pub const GETEUID: u32 = 107;
    pub const GETEGID: u32 = 108;
    pub const GETPPID: u32 = 110;
    pub const RT_SIGPENDING: u32 = 127;
    pub const RT_SIGTIMEDWAIT: u32 = 128;
    pub const RT_SIGSUSPEND: u32 = 130;
    pub const SIGALTSTACK: u32 = 131;
    pub const STATFS: u32 = 137;
    pub const FSTATFS: u32 = 138;
    pub const GETPRIORITY: u32 = 140;
    pub const SCHED_GETPARAM: u32 = 143;
    pub const SCHED_GETSCHEDULER: u32 = 145;
    pub const PRCTL: u32 = 157;
    pub const ARCH_PRCTL: u32 = 158;
    pub const GETTID: u32 = 186;
    pub const TKILL: u32 = 200;
    pub const TIME: u32 = 201;
    pub const FUTEX: u32 = 202;
    pub const SCHED_SETAFFINITY: u32 = 203;
    pub const SCHED_GETAFFINITY: u32 = 204;
    pub const EPOLL_CREATE: u32 = 213;
    pub const GETDENTS64: u32 = 217;
    pub const SET_TID_ADDRESS: u32 = 218;
    pub const RESTART_SYSCALL: u32 = 219;
    pub const FADVISE64: u32 = 221;
    pub const CLOCK_GETTIME: u32 = 228;
    pub const CLOCK_GETRES: u32 = 229;
    pub const CLOCK_NANOSLEEP: u32 = 230;
    pub const EXIT_GROUP: u32 = 231;
    pub const EPOLL_WAIT: u32 = 232;
    pub const EPOLL_CTL: u32 = 233;
    pub const TGKILL: u32 = 234;
    pub const OPENAT: u32 = 257;
    pub const MKDIRAT: u32 = 258;
    pub const NEWFSTATAT: u32 = 262;
    pub const UNLINKAT: u32 = 263;
    pub const RENAMEAT: u32 = 264;
    pub const LINKAT: u32 = 265;
    pub const READLINKAT: u32 = 267;
    pub const FCHMODAT: u32 = 268;
    pub const FACCESSAT: u32 = 269;
    pub const PSELECT6: u32 = 270;
    pub const PPOLL: u32 = 271;
    pub const SET_ROBUST_LIST: u32 = 273;
    pub const GET_ROBUST_LIST: u32 = 274;
    pub const SPLICE: u32 = 275;
    pub const SYNC_FILE_RANGE: u32 = 277;
    pub const UTIMENSAT: u32 = 280;
    pub const EPOLL_PWAIT: u32 = 281;
    pub const SIGNALFD: u32 = 282;
    pub const TIMERFD_CREATE: u32 = 283;
    pub const EVENTFD: u32 = 284;
    pub const FALLOCATE: u32 = 285;
    pub const TIMERFD_SETTIME: u32 = 286;
    pub const TIMERFD_GETTIME: u32 = 287;
    pub const ACCEPT4: u32 = 288;
    pub const SIGNALFD4: u32 = 289;
    pub const EVENTFD2: u32 = 290;
    pub const EPOLL_CREATE1: u32 = 291;
    pub const DUP3: u32 = 292;
    pub const PIPE2: u32 = 293;
    pub const PREADV: u32 = 295;
    pub const PWRITEV: u32 = 296;
    pub const RECVMMSG: u32 = 299;
    pub const PRLIMIT64: u32 = 302;
    pub const SENDMMSG: u32 = 307;
    pub const GETCPU: u32 = 309;
    pub const RENAMEAT2: u32 = 316;
    pub const GETRANDOM: u32 = 318;
    pub const MEMBARRIER: u32 = 324;
    pub const COPY_FILE_RANGE: u32 = 326;
    pub const PREADV2: u32 = 327;
    pub const PWRITEV2: u32 = 328;
    pub const STATX: u32 = 332;
    pub const RSEQ: u32 = 334;
    pub const CLONE3: u32 = 435;
    pub const CLOSE_RANGE: u32 = 436;
    pub const OPENAT2: u32 = 437;
    pub const FACCESSAT2: u32 = 439;
    pub const EPOLL_PWAIT2: u32 = 441;
    pub const FUTEX_WAITV: u32 = 449;

    // Optional VirtioFS syscalls (enabled only when `--share` is active)
    pub const SYMLINK: u32 = 88;
    pub const CHOWN: u32 = 92;
    pub const FCHOWN: u32 = 93;
    pub const LCHOWN: u32 = 94;
    pub const SETXATTR: u32 = 188;
    pub const LSETXATTR: u32 = 189;
    pub const FSETXATTR: u32 = 190;
    pub const GETXATTR: u32 = 191;
    pub const LGETXATTR: u32 = 192;
    pub const FGETXATTR: u32 = 193;
    pub const LISTXATTR: u32 = 194;
    pub const LLISTXATTR: u32 = 195;
    pub const FLISTXATTR: u32 = 196;
    pub const REMOVEXATTR: u32 = 197;
    pub const LREMOVEXATTR: u32 = 198;
    pub const FREMOVEXATTR: u32 = 199;
    pub const MKNODAT: u32 = 259;
    pub const FCHOWNAT: u32 = 260;
    pub const SYMLINKAT: u32 = 266;

    // Optional inotify syscalls (enabled only when `--notify-fd` is active)
    pub const INOTIFY_INIT: u32 = 253;
    pub const INOTIFY_ADD_WATCH: u32 = 254;
    pub const INOTIFY_RM_WATCH: u32 = 255;
    pub const INOTIFY_INIT1: u32 = 294;

    // Explicitly killed dangerous syscalls (`SECCOMP_RET_KILL_PROCESS`)
    pub const FORK: u32 = 57;
    pub const VFORK: u32 = 58;
    pub const EXECVE: u32 = 59;
    pub const KILL: u32 = 62;
    pub const PTRACE: u32 = 101;
    pub const SYSLOG: u32 = 103;
    pub const SETUID: u32 = 105;
    pub const SETGID: u32 = 106;
    pub const SETREUID: u32 = 113;
    pub const SETREGID: u32 = 114;
    pub const SETGROUPS: u32 = 116;
    pub const SETRESUID: u32 = 117;
    pub const SETRESGID: u32 = 119;
    pub const SETFSUID: u32 = 122;
    pub const SETFSGID: u32 = 123;
    pub const CAPSET: u32 = 126;
    pub const PERSONALITY: u32 = 135;
    pub const MODIFY_LDT: u32 = 154;
    pub const PIVOT_ROOT: u32 = 155;
    pub const CHROOT: u32 = 161;
    pub const ACCT: u32 = 163;
    pub const MOUNT: u32 = 165;
    pub const UMOUNT2: u32 = 166;
    pub const SWAPON: u32 = 167;
    pub const SWAPOFF: u32 = 168;
    pub const REBOOT: u32 = 169;
    pub const IOPL: u32 = 172;
    pub const IOPERM: u32 = 173;
    pub const INIT_MODULE: u32 = 175;
    pub const DELETE_MODULE: u32 = 176;
    pub const QUOTACTL: u32 = 179;
    pub const NFSSERVCTL: u32 = 180;
    pub const LOOKUP_DCOOKIE: u32 = 212;
    pub const KEXEC_LOAD: u32 = 246;
    pub const ADD_KEY: u32 = 248;
    pub const REQUEST_KEY: u32 = 249;
    pub const KEYCTL: u32 = 250;
    pub const UNSHARE: u32 = 272;
    pub const PERF_EVENT_OPEN: u32 = 298;
    pub const NAME_TO_HANDLE_AT: u32 = 303;
    pub const OPEN_BY_HANDLE_AT: u32 = 304;
    pub const SETNS: u32 = 308;
    pub const PROCESS_VM_READV: u32 = 310;
    pub const PROCESS_VM_WRITEV: u32 = 311;
    pub const FINIT_MODULE: u32 = 313;
    pub const KEXEC_FILE_LOAD: u32 = 320;
    pub const BPF: u32 = 321;
    pub const EXECVEAT: u32 = 322;
    pub const USERFAULTFD: u32 = 323;
    pub const PIDFD_SEND_SIGNAL: u32 = 424;
    pub const IO_URING_SETUP: u32 = 425;
    pub const IO_URING_ENTER: u32 = 426;
    pub const IO_URING_REGISTER: u32 = 427;
    pub const OPEN_TREE: u32 = 428;
    pub const MOVE_MOUNT: u32 = 429;
    pub const FSOPEN: u32 = 430;
    pub const FSCONFIG: u32 = 431;
    pub const FSMOUNT: u32 = 432;
    pub const FSPICK: u32 = 433;
    pub const PIDFD_OPEN: u32 = 434;
    pub const PIDFD_GETFD: u32 = 438;
    pub const MOUNT_SETATTR: u32 = 442;
    pub const MEMFD_SECRET: u32 = 447;

    pub const BASE_ALLOW: &[u32] = &[
        READ,
        WRITE,
        OPEN,
        CLOSE,
        STAT,
        FSTAT,
        LSTAT,
        POLL,
        LSEEK,
        MUNMAP,
        BRK,
        RT_SIGACTION,
        RT_SIGPROCMASK,
        RT_SIGRETURN,
        IOCTL,
        PREAD64,
        PWRITE64,
        READV,
        WRITEV,
        ACCESS,
        PIPE,
        SELECT,
        SCHED_YIELD,
        MREMAP,
        MSYNC,
        MINCORE,
        MADVISE,
        DUP,
        DUP2,
        NANOSLEEP,
        GETPID,
        SENDFILE,
        CONNECT,
        ACCEPT,
        SENDTO,
        RECVFROM,
        SENDMSG,
        RECVMSG,
        SHUTDOWN,
        BIND,
        LISTEN,
        GETSOCKNAME,
        GETPEERNAME,
        // SOCKETPAIR is filtered by address family (AF_UNIX only) in build_seccomp_filter.
        SETSOCKOPT,
        GETSOCKOPT,
        EXIT,
        UNAME,
        FCNTL,
        FLOCK,
        FSYNC,
        FDATASYNC,
        TRUNCATE,
        FTRUNCATE,
        GETDENTS,
        GETCWD,
        RENAME,
        MKDIR,
        RMDIR,
        LINK,
        UNLINK,
        READLINK,
        CHMOD,
        FCHMOD,
        UMASK,
        GETTIMEOFDAY,
        GETRLIMIT,
        GETRUSAGE,
        SYSINFO,
        GETUID,
        GETGID,
        GETEUID,
        GETEGID,
        GETPPID,
        RT_SIGPENDING,
        RT_SIGTIMEDWAIT,
        RT_SIGSUSPEND,
        SIGALTSTACK,
        STATFS,
        FSTATFS,
        GETPRIORITY,
        SCHED_GETPARAM,
        SCHED_GETSCHEDULER,
        ARCH_PRCTL,
        GETTID,
        TIME,
        FUTEX,
        EPOLL_CREATE,
        GETDENTS64,
        SET_TID_ADDRESS,
        RESTART_SYSCALL,
        FADVISE64,
        CLOCK_GETTIME,
        CLOCK_GETRES,
        CLOCK_NANOSLEEP,
        EXIT_GROUP,
        EPOLL_WAIT,
        EPOLL_CTL,
        OPENAT,
        MKDIRAT,
        NEWFSTATAT,
        UNLINKAT,
        RENAMEAT,
        LINKAT,
        READLINKAT,
        FCHMODAT,
        FACCESSAT,
        PSELECT6,
        PPOLL,
        SET_ROBUST_LIST,
        GET_ROBUST_LIST,
        SPLICE,
        SYNC_FILE_RANGE,
        UTIMENSAT,
        EPOLL_PWAIT,
        SIGNALFD,
        TIMERFD_CREATE,
        EVENTFD,
        FALLOCATE,
        TIMERFD_SETTIME,
        TIMERFD_GETTIME,
        ACCEPT4,
        SIGNALFD4,
        EVENTFD2,
        EPOLL_CREATE1,
        DUP3,
        PIPE2,
        PREADV,
        PWRITEV,
        RECVMMSG,
        SENDMMSG,
        GETCPU,
        RENAMEAT2,
        GETRANDOM,
        MEMBARRIER,
        COPY_FILE_RANGE,
        PREADV2,
        PWRITEV2,
        STATX,
        RSEQ,
        CLOSE_RANGE,
        OPENAT2,
        FACCESSAT2,
        EPOLL_PWAIT2,
        FUTEX_WAITV,
    ];

    pub const VIRTIO_FS_ALLOW: &[u32] = &[
        SYMLINK,
        CHOWN,
        FCHOWN,
        LCHOWN,
        SETXATTR,
        LSETXATTR,
        FSETXATTR,
        GETXATTR,
        LGETXATTR,
        FGETXATTR,
        LISTXATTR,
        LLISTXATTR,
        FLISTXATTR,
        REMOVEXATTR,
        LREMOVEXATTR,
        FREMOVEXATTR,
        MKNODAT,
        FCHOWNAT,
        SYMLINKAT,
    ];

    pub const NOTIFY_ALLOW: &[u32] = &[
        INOTIFY_INIT,
        INOTIFY_ADD_WATCH,
        INOTIFY_RM_WATCH,
        INOTIFY_INIT1,
    ];

    pub const KILL_LIST: &[u32] = &[
        FORK,
        VFORK,
        EXECVE,
        KILL,
        PTRACE,
        SYSLOG,
        SETUID,
        SETGID,
        SETREUID,
        SETREGID,
        SETGROUPS,
        SETRESUID,
        SETRESGID,
        SETFSUID,
        SETFSGID,
        CAPSET,
        PERSONALITY,
        MODIFY_LDT,
        PIVOT_ROOT,
        CHROOT,
        ACCT,
        MOUNT,
        UMOUNT2,
        SWAPON,
        SWAPOFF,
        REBOOT,
        IOPL,
        IOPERM,
        INIT_MODULE,
        DELETE_MODULE,
        QUOTACTL,
        NFSSERVCTL,
        LOOKUP_DCOOKIE,
        KEXEC_LOAD,
        ADD_KEY,
        REQUEST_KEY,
        KEYCTL,
        UNSHARE,
        PERF_EVENT_OPEN,
        NAME_TO_HANDLE_AT,
        OPEN_BY_HANDLE_AT,
        SETNS,
        PROCESS_VM_READV,
        PROCESS_VM_WRITEV,
        FINIT_MODULE,
        KEXEC_FILE_LOAD,
        BPF,
        EXECVEAT,
        USERFAULTFD,
        PIDFD_SEND_SIGNAL,
        IO_URING_SETUP,
        IO_URING_ENTER,
        IO_URING_REGISTER,
        OPEN_TREE,
        MOVE_MOUNT,
        FSOPEN,
        FSCONFIG,
        FSMOUNT,
        FSPICK,
        PIDFD_OPEN,
        PIDFD_GETFD,
        MOUNT_SETATTR,
        MEMFD_SECRET,
    ];
}

/// Canonical Linux `aarch64` syscall numbers (`include/uapi/asm-generic/unistd.h`).
#[allow(dead_code)]
pub mod nr_aarch64 {
    // Allowed base syscalls
    pub const GETCWD: u32 = 17;
    pub const EVENTFD2: u32 = 19;
    pub const EPOLL_CREATE1: u32 = 20;
    pub const EPOLL_CTL: u32 = 21;
    pub const EPOLL_PWAIT: u32 = 22;
    pub const DUP: u32 = 23;
    pub const DUP3: u32 = 24;
    pub const FCNTL: u32 = 25;
    pub const IOCTL: u32 = 29;
    pub const FLOCK: u32 = 32;
    pub const MKDIRAT: u32 = 34;
    pub const UNLINKAT: u32 = 35;
    pub const LINKAT: u32 = 37;
    pub const RENAMEAT: u32 = 38;
    pub const STATFS: u32 = 43;
    pub const FSTATFS: u32 = 44;
    pub const TRUNCATE: u32 = 45;
    pub const FTRUNCATE: u32 = 46;
    pub const FALLOCATE: u32 = 47;
    pub const FACCESSAT: u32 = 48;
    pub const FCHMOD: u32 = 52;
    pub const FCHMODAT: u32 = 53;
    pub const OPENAT: u32 = 56;
    pub const CLOSE: u32 = 57;
    pub const PIPE2: u32 = 59;
    pub const GETDENTS64: u32 = 61;
    pub const LSEEK: u32 = 62;
    pub const READ: u32 = 63;
    pub const WRITE: u32 = 64;
    pub const READV: u32 = 65;
    pub const WRITEV: u32 = 66;
    pub const PREAD64: u32 = 67;
    pub const PWRITE64: u32 = 68;
    pub const PREADV: u32 = 69;
    pub const PWRITEV: u32 = 70;
    pub const SENDFILE: u32 = 71;
    pub const PSELECT6: u32 = 72;
    pub const PPOLL: u32 = 73;
    pub const SIGNALFD4: u32 = 74;
    pub const SPLICE: u32 = 76;
    pub const READLINKAT: u32 = 78;
    pub const NEWFSTATAT: u32 = 79;
    pub const FSTAT: u32 = 80;
    pub const FSYNC: u32 = 82;
    pub const FDATASYNC: u32 = 83;
    pub const SYNC_FILE_RANGE: u32 = 84;
    pub const TIMERFD_CREATE: u32 = 85;
    pub const TIMERFD_SETTIME: u32 = 86;
    pub const TIMERFD_GETTIME: u32 = 87;
    pub const UTIMENSAT: u32 = 88;
    pub const EXIT: u32 = 93;
    pub const EXIT_GROUP: u32 = 94;
    pub const SET_TID_ADDRESS: u32 = 96;
    pub const FUTEX: u32 = 98;
    pub const SET_ROBUST_LIST: u32 = 99;
    pub const GET_ROBUST_LIST: u32 = 100;
    pub const NANOSLEEP: u32 = 101;
    pub const CLOCK_GETTIME: u32 = 113;
    pub const CLOCK_GETRES: u32 = 114;
    pub const CLOCK_NANOSLEEP: u32 = 115;
    pub const SCHED_GETSCHEDULER: u32 = 120;
    pub const SCHED_GETPARAM: u32 = 121;
    pub const SCHED_SETAFFINITY: u32 = 122;
    pub const SCHED_GETAFFINITY: u32 = 123;
    pub const SCHED_YIELD: u32 = 124;
    pub const RESTART_SYSCALL: u32 = 128;
    pub const TKILL: u32 = 130;
    pub const TGKILL: u32 = 131;
    pub const SIGALTSTACK: u32 = 132;
    pub const RT_SIGSUSPEND: u32 = 133;
    pub const RT_SIGACTION: u32 = 134;
    pub const RT_SIGPROCMASK: u32 = 135;
    pub const RT_SIGPENDING: u32 = 136;
    pub const RT_SIGTIMEDWAIT: u32 = 137;
    pub const RT_SIGRETURN: u32 = 139;
    pub const GETPRIORITY: u32 = 141;
    pub const UNAME: u32 = 160;
    pub const GETRLIMIT: u32 = 163;
    pub const GETRUSAGE: u32 = 165;
    pub const UMASK: u32 = 166;
    pub const PRCTL: u32 = 167;
    pub const GETCPU: u32 = 168;
    pub const GETTIMEOFDAY: u32 = 169;
    pub const GETPID: u32 = 172;
    pub const GETPPID: u32 = 173;
    pub const GETUID: u32 = 174;
    pub const GETEUID: u32 = 175;
    pub const GETGID: u32 = 176;
    pub const GETEGID: u32 = 177;
    pub const GETTID: u32 = 178;
    pub const SYSINFO: u32 = 179;
    pub const SOCKET: u32 = 198;
    pub const SOCKETPAIR: u32 = 199;
    pub const BIND: u32 = 200;
    pub const LISTEN: u32 = 201;
    pub const ACCEPT: u32 = 202;
    pub const CONNECT: u32 = 203;
    pub const GETSOCKNAME: u32 = 204;
    pub const GETPEERNAME: u32 = 205;
    pub const SENDTO: u32 = 206;
    pub const RECVFROM: u32 = 207;
    pub const SETSOCKOPT: u32 = 208;
    pub const GETSOCKOPT: u32 = 209;
    pub const SHUTDOWN: u32 = 210;
    pub const SENDMSG: u32 = 211;
    pub const RECVMSG: u32 = 212;
    pub const BRK: u32 = 214;
    pub const MUNMAP: u32 = 215;
    pub const MREMAP: u32 = 216;
    pub const CLONE: u32 = 220;
    pub const MMAP: u32 = 222;
    pub const FADVISE64: u32 = 223;
    pub const MPROTECT: u32 = 226;
    pub const MSYNC: u32 = 227;
    pub const MINCORE: u32 = 232;
    pub const MADVISE: u32 = 233;
    pub const ACCEPT4: u32 = 242;
    pub const RECVMMSG: u32 = 243;
    pub const PRLIMIT64: u32 = 261;
    pub const SENDMMSG: u32 = 269;
    pub const RENAMEAT2: u32 = 276;
    pub const GETRANDOM: u32 = 278;
    pub const MEMBARRIER: u32 = 283;
    pub const COPY_FILE_RANGE: u32 = 285;
    pub const PREADV2: u32 = 286;
    pub const PWRITEV2: u32 = 287;
    pub const STATX: u32 = 291;
    pub const RSEQ: u32 = 293;
    pub const CLONE3: u32 = 435;
    pub const CLOSE_RANGE: u32 = 436;
    pub const OPENAT2: u32 = 437;
    pub const FACCESSAT2: u32 = 439;
    pub const EPOLL_PWAIT2: u32 = 441;
    pub const FUTEX_WAITV: u32 = 449;

    // Optional VirtioFS syscalls (enabled only when `--share` is active)
    pub const SETXATTR: u32 = 5;
    pub const LSETXATTR: u32 = 6;
    pub const FSETXATTR: u32 = 7;
    pub const GETXATTR: u32 = 8;
    pub const LGETXATTR: u32 = 9;
    pub const FGETXATTR: u32 = 10;
    pub const LISTXATTR: u32 = 11;
    pub const LLISTXATTR: u32 = 12;
    pub const FLISTXATTR: u32 = 13;
    pub const REMOVEXATTR: u32 = 14;
    pub const LREMOVEXATTR: u32 = 15;
    pub const FREMOVEXATTR: u32 = 16;
    pub const MKNODAT: u32 = 33;
    pub const SYMLINKAT: u32 = 36;
    pub const FCHOWNAT: u32 = 54;
    pub const FCHOWN: u32 = 55;

    // Optional inotify syscalls (enabled only when `--notify-fd` is active)
    pub const INOTIFY_INIT1: u32 = 26;
    pub const INOTIFY_ADD_WATCH: u32 = 27;
    pub const INOTIFY_RM_WATCH: u32 = 28;

    // Explicitly killed dangerous syscalls (`SECCOMP_RET_KILL_PROCESS`)
    pub const LOOKUP_DCOOKIE: u32 = 18;
    pub const UMOUNT2: u32 = 39;
    pub const MOUNT: u32 = 40;
    pub const PIVOT_ROOT: u32 = 41;
    pub const NFSSERVCTL: u32 = 42;
    pub const CHROOT: u32 = 51;
    pub const QUOTACTL: u32 = 60;
    pub const ACCT: u32 = 89;
    pub const CAPSET: u32 = 91;
    pub const PERSONALITY: u32 = 92;
    pub const UNSHARE: u32 = 97;
    pub const KEXEC_LOAD: u32 = 104;
    pub const INIT_MODULE: u32 = 105;
    pub const DELETE_MODULE: u32 = 106;
    pub const SYSLOG: u32 = 116;
    pub const PTRACE: u32 = 117;
    pub const KILL: u32 = 129;
    pub const REBOOT: u32 = 142;
    pub const SETREGID: u32 = 143;
    pub const SETGID: u32 = 144;
    pub const SETREUID: u32 = 145;
    pub const SETUID: u32 = 146;
    pub const SETRESUID: u32 = 147;
    pub const SETRESGID: u32 = 149;
    pub const SETFSUID: u32 = 151;
    pub const SETFSGID: u32 = 152;
    pub const SETGROUPS: u32 = 159;
    pub const ADD_KEY: u32 = 217;
    pub const REQUEST_KEY: u32 = 218;
    pub const KEYCTL: u32 = 219;
    pub const EXECVE: u32 = 221;
    pub const SWAPON: u32 = 224;
    pub const SWAPOFF: u32 = 225;
    pub const PERF_EVENT_OPEN: u32 = 241;
    pub const NAME_TO_HANDLE_AT: u32 = 264;
    pub const OPEN_BY_HANDLE_AT: u32 = 265;
    pub const SETNS: u32 = 268;
    pub const PROCESS_VM_READV: u32 = 270;
    pub const PROCESS_VM_WRITEV: u32 = 271;
    pub const FINIT_MODULE: u32 = 273;
    pub const BPF: u32 = 280;
    pub const EXECVEAT: u32 = 281;
    pub const USERFAULTFD: u32 = 282;
    pub const KEXEC_FILE_LOAD: u32 = 294;
    pub const PIDFD_SEND_SIGNAL: u32 = 424;
    pub const IO_URING_SETUP: u32 = 425;
    pub const IO_URING_ENTER: u32 = 426;
    pub const IO_URING_REGISTER: u32 = 427;
    pub const OPEN_TREE: u32 = 428;
    pub const MOVE_MOUNT: u32 = 429;
    pub const FSOPEN: u32 = 430;
    pub const FSCONFIG: u32 = 431;
    pub const FSMOUNT: u32 = 432;
    pub const FSPICK: u32 = 433;
    pub const PIDFD_OPEN: u32 = 434;
    pub const PIDFD_GETFD: u32 = 438;
    pub const MOUNT_SETATTR: u32 = 442;
    pub const MEMFD_SECRET: u32 = 447;

    pub const BASE_ALLOW: &[u32] = &[
        GETCWD,
        EVENTFD2,
        EPOLL_CREATE1,
        EPOLL_CTL,
        EPOLL_PWAIT,
        DUP,
        DUP3,
        FCNTL,
        IOCTL,
        FLOCK,
        MKDIRAT,
        UNLINKAT,
        LINKAT,
        RENAMEAT,
        STATFS,
        FSTATFS,
        TRUNCATE,
        FTRUNCATE,
        FALLOCATE,
        FACCESSAT,
        FCHMOD,
        FCHMODAT,
        OPENAT,
        CLOSE,
        PIPE2,
        GETDENTS64,
        LSEEK,
        READ,
        WRITE,
        READV,
        WRITEV,
        PREAD64,
        PWRITE64,
        PREADV,
        PWRITEV,
        SENDFILE,
        PSELECT6,
        PPOLL,
        SIGNALFD4,
        SPLICE,
        READLINKAT,
        NEWFSTATAT,
        FSTAT,
        FSYNC,
        FDATASYNC,
        SYNC_FILE_RANGE,
        TIMERFD_CREATE,
        TIMERFD_SETTIME,
        TIMERFD_GETTIME,
        UTIMENSAT,
        EXIT,
        EXIT_GROUP,
        SET_TID_ADDRESS,
        FUTEX,
        SET_ROBUST_LIST,
        GET_ROBUST_LIST,
        NANOSLEEP,
        CLOCK_GETTIME,
        CLOCK_GETRES,
        CLOCK_NANOSLEEP,
        SCHED_GETSCHEDULER,
        SCHED_GETPARAM,
        SCHED_YIELD,
        RESTART_SYSCALL,
        SIGALTSTACK,
        RT_SIGSUSPEND,
        RT_SIGACTION,
        RT_SIGPROCMASK,
        RT_SIGPENDING,
        RT_SIGTIMEDWAIT,
        RT_SIGRETURN,
        GETPRIORITY,
        UNAME,
        GETRLIMIT,
        GETRUSAGE,
        UMASK,
        GETCPU,
        GETTIMEOFDAY,
        GETPID,
        GETPPID,
        GETUID,
        GETEUID,
        GETGID,
        GETEGID,
        GETTID,
        SYSINFO,
        // SOCKETPAIR is filtered by address family (AF_UNIX only) in build_seccomp_filter.
        BIND,
        LISTEN,
        ACCEPT,
        CONNECT,
        GETSOCKNAME,
        GETPEERNAME,
        SENDTO,
        RECVFROM,
        SETSOCKOPT,
        GETSOCKOPT,
        SHUTDOWN,
        SENDMSG,
        RECVMSG,
        BRK,
        MUNMAP,
        MREMAP,
        FADVISE64,
        MSYNC,
        MINCORE,
        MADVISE,
        ACCEPT4,
        RECVMMSG,
        SENDMMSG,
        RENAMEAT2,
        GETRANDOM,
        MEMBARRIER,
        COPY_FILE_RANGE,
        PREADV2,
        PWRITEV2,
        STATX,
        RSEQ,
        CLOSE_RANGE,
        OPENAT2,
        FACCESSAT2,
        EPOLL_PWAIT2,
        FUTEX_WAITV,
    ];

    pub const VIRTIO_FS_ALLOW: &[u32] = &[
        SETXATTR,
        LSETXATTR,
        FSETXATTR,
        GETXATTR,
        LGETXATTR,
        FGETXATTR,
        LISTXATTR,
        LLISTXATTR,
        FLISTXATTR,
        REMOVEXATTR,
        LREMOVEXATTR,
        FREMOVEXATTR,
        MKNODAT,
        SYMLINKAT,
        FCHOWNAT,
        FCHOWN,
    ];

    pub const NOTIFY_ALLOW: &[u32] = &[INOTIFY_INIT1, INOTIFY_ADD_WATCH, INOTIFY_RM_WATCH];

    pub const KILL_LIST: &[u32] = &[
        LOOKUP_DCOOKIE,
        UMOUNT2,
        MOUNT,
        PIVOT_ROOT,
        NFSSERVCTL,
        CHROOT,
        QUOTACTL,
        ACCT,
        CAPSET,
        PERSONALITY,
        UNSHARE,
        KEXEC_LOAD,
        INIT_MODULE,
        DELETE_MODULE,
        SYSLOG,
        PTRACE,
        KILL,
        REBOOT,
        SETREGID,
        SETGID,
        SETREUID,
        SETUID,
        SETRESUID,
        SETRESGID,
        SETFSUID,
        SETFSGID,
        SETGROUPS,
        ADD_KEY,
        REQUEST_KEY,
        KEYCTL,
        EXECVE,
        SWAPON,
        SWAPOFF,
        PERF_EVENT_OPEN,
        NAME_TO_HANDLE_AT,
        OPEN_BY_HANDLE_AT,
        SETNS,
        PROCESS_VM_READV,
        PROCESS_VM_WRITEV,
        FINIT_MODULE,
        BPF,
        EXECVEAT,
        USERFAULTFD,
        KEXEC_FILE_LOAD,
        PIDFD_SEND_SIGNAL,
        IO_URING_SETUP,
        IO_URING_ENTER,
        IO_URING_REGISTER,
        OPEN_TREE,
        MOVE_MOUNT,
        FSOPEN,
        FSCONFIG,
        FSMOUNT,
        FSPICK,
        PIDFD_OPEN,
        PIDFD_GETFD,
        MOUNT_SETATTR,
        MEMFD_SECRET,
    ];
}

// Compile-time ABI parity checks against libc on Linux x86_64.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const _: () = {
    use nr_x86_64 as x;
    assert!(x::READ == libc::SYS_read as u32);
    assert!(x::WRITE == libc::SYS_write as u32);
    assert!(x::OPEN == libc::SYS_open as u32);
    assert!(x::CLOSE == libc::SYS_close as u32);
    assert!(x::STAT == libc::SYS_stat as u32);
    assert!(x::FSTAT == libc::SYS_fstat as u32);
    assert!(x::LSTAT == libc::SYS_lstat as u32);
    assert!(x::POLL == libc::SYS_poll as u32);
    assert!(x::LSEEK == libc::SYS_lseek as u32);
    assert!(x::MMAP == libc::SYS_mmap as u32);
    assert!(x::MPROTECT == libc::SYS_mprotect as u32);
    assert!(x::MUNMAP == libc::SYS_munmap as u32);
    assert!(x::BRK == libc::SYS_brk as u32);
    assert!(x::RT_SIGACTION == libc::SYS_rt_sigaction as u32);
    assert!(x::RT_SIGPROCMASK == libc::SYS_rt_sigprocmask as u32);
    assert!(x::RT_SIGRETURN == libc::SYS_rt_sigreturn as u32);
    assert!(x::IOCTL == libc::SYS_ioctl as u32);
    assert!(x::PREAD64 == libc::SYS_pread64 as u32);
    assert!(x::PWRITE64 == libc::SYS_pwrite64 as u32);
    assert!(x::READV == libc::SYS_readv as u32);
    assert!(x::WRITEV == libc::SYS_writev as u32);
    assert!(x::ACCESS == libc::SYS_access as u32);
    assert!(x::PIPE == libc::SYS_pipe as u32);
    assert!(x::SELECT == libc::SYS_select as u32);
    assert!(x::SCHED_YIELD == libc::SYS_sched_yield as u32);
    assert!(x::MREMAP == libc::SYS_mremap as u32);
    assert!(x::MSYNC == libc::SYS_msync as u32);
    assert!(x::MINCORE == libc::SYS_mincore as u32);
    assert!(x::MADVISE == libc::SYS_madvise as u32);
    assert!(x::DUP == libc::SYS_dup as u32);
    assert!(x::DUP2 == libc::SYS_dup2 as u32);
    assert!(x::NANOSLEEP == libc::SYS_nanosleep as u32);
    assert!(x::GETPID == libc::SYS_getpid as u32);
    assert!(x::SENDFILE == libc::SYS_sendfile as u32);
    assert!(x::SOCKET == libc::SYS_socket as u32);
    assert!(x::CONNECT == libc::SYS_connect as u32);
    assert!(x::ACCEPT == libc::SYS_accept as u32);
    assert!(x::SENDTO == libc::SYS_sendto as u32);
    assert!(x::RECVFROM == libc::SYS_recvfrom as u32);
    assert!(x::SENDMSG == libc::SYS_sendmsg as u32);
    assert!(x::RECVMSG == libc::SYS_recvmsg as u32);
    assert!(x::SHUTDOWN == libc::SYS_shutdown as u32);
    assert!(x::BIND == libc::SYS_bind as u32);
    assert!(x::LISTEN == libc::SYS_listen as u32);
    assert!(x::GETSOCKNAME == libc::SYS_getsockname as u32);
    assert!(x::GETPEERNAME == libc::SYS_getpeername as u32);
    assert!(x::SOCKETPAIR == libc::SYS_socketpair as u32);
    assert!(x::SETSOCKOPT == libc::SYS_setsockopt as u32);
    assert!(x::GETSOCKOPT == libc::SYS_getsockopt as u32);
    assert!(x::CLONE == libc::SYS_clone as u32);
    assert!(x::FORK == libc::SYS_fork as u32);
    assert!(x::VFORK == libc::SYS_vfork as u32);
    assert!(x::EXECVE == libc::SYS_execve as u32);
    assert!(x::EXIT == libc::SYS_exit as u32);
    assert!(x::KILL == libc::SYS_kill as u32);
    assert!(x::UNAME == libc::SYS_uname as u32);
    assert!(x::FCNTL == libc::SYS_fcntl as u32);
    assert!(x::FLOCK == libc::SYS_flock as u32);
    assert!(x::FSYNC == libc::SYS_fsync as u32);
    assert!(x::FDATASYNC == libc::SYS_fdatasync as u32);
    assert!(x::TRUNCATE == libc::SYS_truncate as u32);
    assert!(x::FTRUNCATE == libc::SYS_ftruncate as u32);
    assert!(x::GETDENTS == libc::SYS_getdents as u32);
    assert!(x::GETCWD == libc::SYS_getcwd as u32);
    assert!(x::RENAME == libc::SYS_rename as u32);
    assert!(x::MKDIR == libc::SYS_mkdir as u32);
    assert!(x::RMDIR == libc::SYS_rmdir as u32);
    assert!(x::LINK == libc::SYS_link as u32);
    assert!(x::UNLINK == libc::SYS_unlink as u32);
    assert!(x::SYMLINK == libc::SYS_symlink as u32);
    assert!(x::READLINK == libc::SYS_readlink as u32);
    assert!(x::CHMOD == libc::SYS_chmod as u32);
    assert!(x::FCHMOD == libc::SYS_fchmod as u32);
    assert!(x::CHOWN == libc::SYS_chown as u32);
    assert!(x::FCHOWN == libc::SYS_fchown as u32);
    assert!(x::LCHOWN == libc::SYS_lchown as u32);
    assert!(x::UMASK == libc::SYS_umask as u32);
    assert!(x::GETTIMEOFDAY == libc::SYS_gettimeofday as u32);
    assert!(x::GETRLIMIT == libc::SYS_getrlimit as u32);
    assert!(x::GETRUSAGE == libc::SYS_getrusage as u32);
    assert!(x::SYSINFO == libc::SYS_sysinfo as u32);
    assert!(x::PTRACE == libc::SYS_ptrace as u32);
    assert!(x::GETUID == libc::SYS_getuid as u32);
    assert!(x::SYSLOG == libc::SYS_syslog as u32);
    assert!(x::GETGID == libc::SYS_getgid as u32);
    assert!(x::SETUID == libc::SYS_setuid as u32);
    assert!(x::SETGID == libc::SYS_setgid as u32);
    assert!(x::GETEUID == libc::SYS_geteuid as u32);
    assert!(x::GETEGID == libc::SYS_getegid as u32);
    assert!(x::GETPPID == libc::SYS_getppid as u32);
    assert!(x::SETREUID == libc::SYS_setreuid as u32);
    assert!(x::SETREGID == libc::SYS_setregid as u32);
    assert!(x::SETGROUPS == libc::SYS_setgroups as u32);
    assert!(x::SETRESUID == libc::SYS_setresuid as u32);
    assert!(x::SETRESGID == libc::SYS_setresgid as u32);
    assert!(x::SETFSUID == libc::SYS_setfsuid as u32);
    assert!(x::SETFSGID == libc::SYS_setfsgid as u32);
    assert!(x::CAPSET == libc::SYS_capset as u32);
    assert!(x::RT_SIGPENDING == libc::SYS_rt_sigpending as u32);
    assert!(x::RT_SIGTIMEDWAIT == libc::SYS_rt_sigtimedwait as u32);
    assert!(x::RT_SIGSUSPEND == libc::SYS_rt_sigsuspend as u32);
    assert!(x::SIGALTSTACK == libc::SYS_sigaltstack as u32);
    assert!(x::PERSONALITY == libc::SYS_personality as u32);
    assert!(x::STATFS == libc::SYS_statfs as u32);
    assert!(x::FSTATFS == libc::SYS_fstatfs as u32);
    assert!(x::GETPRIORITY == libc::SYS_getpriority as u32);
    assert!(x::SCHED_GETPARAM == libc::SYS_sched_getparam as u32);
    assert!(x::SCHED_GETSCHEDULER == libc::SYS_sched_getscheduler as u32);
    assert!(x::MODIFY_LDT == libc::SYS_modify_ldt as u32);
    assert!(x::PIVOT_ROOT == libc::SYS_pivot_root as u32);
    assert!(x::PRCTL == libc::SYS_prctl as u32);
    assert!(x::ARCH_PRCTL == libc::SYS_arch_prctl as u32);
    assert!(x::CHROOT == libc::SYS_chroot as u32);
    assert!(x::ACCT == libc::SYS_acct as u32);
    assert!(x::MOUNT == libc::SYS_mount as u32);
    assert!(x::UMOUNT2 == libc::SYS_umount2 as u32);
    assert!(x::SWAPON == libc::SYS_swapon as u32);
    assert!(x::SWAPOFF == libc::SYS_swapoff as u32);
    assert!(x::REBOOT == libc::SYS_reboot as u32);
    assert!(x::IOPL == libc::SYS_iopl as u32);
    assert!(x::IOPERM == libc::SYS_ioperm as u32);
    assert!(x::INIT_MODULE == libc::SYS_init_module as u32);
    assert!(x::DELETE_MODULE == libc::SYS_delete_module as u32);
    assert!(x::QUOTACTL == libc::SYS_quotactl as u32);
    assert!(x::NFSSERVCTL == libc::SYS_nfsservctl as u32);
    assert!(x::GETTID == libc::SYS_gettid as u32);
    assert!(x::SETXATTR == libc::SYS_setxattr as u32);
    assert!(x::LSETXATTR == libc::SYS_lsetxattr as u32);
    assert!(x::FSETXATTR == libc::SYS_fsetxattr as u32);
    assert!(x::GETXATTR == libc::SYS_getxattr as u32);
    assert!(x::LGETXATTR == libc::SYS_lgetxattr as u32);
    assert!(x::FGETXATTR == libc::SYS_fgetxattr as u32);
    assert!(x::LISTXATTR == libc::SYS_listxattr as u32);
    assert!(x::LLISTXATTR == libc::SYS_llistxattr as u32);
    assert!(x::FLISTXATTR == libc::SYS_flistxattr as u32);
    assert!(x::REMOVEXATTR == libc::SYS_removexattr as u32);
    assert!(x::LREMOVEXATTR == libc::SYS_lremovexattr as u32);
    assert!(x::FREMOVEXATTR == libc::SYS_fremovexattr as u32);
    assert!(x::TKILL == libc::SYS_tkill as u32);
    assert!(x::TIME == libc::SYS_time as u32);
    assert!(x::FUTEX == libc::SYS_futex as u32);
    assert!(x::SCHED_SETAFFINITY == libc::SYS_sched_setaffinity as u32);
    assert!(x::SCHED_GETAFFINITY == libc::SYS_sched_getaffinity as u32);
    assert!(x::LOOKUP_DCOOKIE == libc::SYS_lookup_dcookie as u32);
    assert!(x::EPOLL_CREATE == libc::SYS_epoll_create as u32);
    assert!(x::GETDENTS64 == libc::SYS_getdents64 as u32);
    assert!(x::SET_TID_ADDRESS == libc::SYS_set_tid_address as u32);
    assert!(x::RESTART_SYSCALL == libc::SYS_restart_syscall as u32);
    assert!(x::FADVISE64 == libc::SYS_fadvise64 as u32);
    assert!(x::CLOCK_GETTIME == libc::SYS_clock_gettime as u32);
    assert!(x::CLOCK_GETRES == libc::SYS_clock_getres as u32);
    assert!(x::CLOCK_NANOSLEEP == libc::SYS_clock_nanosleep as u32);
    assert!(x::EXIT_GROUP == libc::SYS_exit_group as u32);
    assert!(x::EPOLL_WAIT == libc::SYS_epoll_wait as u32);
    assert!(x::EPOLL_CTL == libc::SYS_epoll_ctl as u32);
    assert!(x::TGKILL == libc::SYS_tgkill as u32);
    assert!(x::KEXEC_LOAD == libc::SYS_kexec_load as u32);
    assert!(x::ADD_KEY == libc::SYS_add_key as u32);
    assert!(x::REQUEST_KEY == libc::SYS_request_key as u32);
    assert!(x::KEYCTL == libc::SYS_keyctl as u32);
    assert!(x::INOTIFY_INIT == libc::SYS_inotify_init as u32);
    assert!(x::INOTIFY_ADD_WATCH == libc::SYS_inotify_add_watch as u32);
    assert!(x::INOTIFY_RM_WATCH == libc::SYS_inotify_rm_watch as u32);
    assert!(x::OPENAT == libc::SYS_openat as u32);
    assert!(x::MKDIRAT == libc::SYS_mkdirat as u32);
    assert!(x::MKNODAT == libc::SYS_mknodat as u32);
    assert!(x::FCHOWNAT == libc::SYS_fchownat as u32);
    assert!(x::NEWFSTATAT == libc::SYS_newfstatat as u32);
    assert!(x::UNLINKAT == libc::SYS_unlinkat as u32);
    assert!(x::RENAMEAT == libc::SYS_renameat as u32);
    assert!(x::LINKAT == libc::SYS_linkat as u32);
    assert!(x::SYMLINKAT == libc::SYS_symlinkat as u32);
    assert!(x::READLINKAT == libc::SYS_readlinkat as u32);
    assert!(x::FCHMODAT == libc::SYS_fchmodat as u32);
    assert!(x::FACCESSAT == libc::SYS_faccessat as u32);
    assert!(x::PSELECT6 == libc::SYS_pselect6 as u32);
    assert!(x::PPOLL == libc::SYS_ppoll as u32);
    assert!(x::UNSHARE == libc::SYS_unshare as u32);
    assert!(x::SET_ROBUST_LIST == libc::SYS_set_robust_list as u32);
    assert!(x::GET_ROBUST_LIST == libc::SYS_get_robust_list as u32);
    assert!(x::SPLICE == libc::SYS_splice as u32);
    assert!(x::SYNC_FILE_RANGE == libc::SYS_sync_file_range as u32);
    assert!(x::UTIMENSAT == libc::SYS_utimensat as u32);
    assert!(x::EPOLL_PWAIT == libc::SYS_epoll_pwait as u32);
    assert!(x::SIGNALFD == libc::SYS_signalfd as u32);
    assert!(x::TIMERFD_CREATE == libc::SYS_timerfd_create as u32);
    assert!(x::EVENTFD == libc::SYS_eventfd as u32);
    assert!(x::FALLOCATE == libc::SYS_fallocate as u32);
    assert!(x::TIMERFD_SETTIME == libc::SYS_timerfd_settime as u32);
    assert!(x::TIMERFD_GETTIME == libc::SYS_timerfd_gettime as u32);
    assert!(x::ACCEPT4 == libc::SYS_accept4 as u32);
    assert!(x::SIGNALFD4 == libc::SYS_signalfd4 as u32);
    assert!(x::EVENTFD2 == libc::SYS_eventfd2 as u32);
    assert!(x::EPOLL_CREATE1 == libc::SYS_epoll_create1 as u32);
    assert!(x::DUP3 == libc::SYS_dup3 as u32);
    assert!(x::PIPE2 == libc::SYS_pipe2 as u32);
    assert!(x::INOTIFY_INIT1 == libc::SYS_inotify_init1 as u32);
    assert!(x::PREADV == libc::SYS_preadv as u32);
    assert!(x::PWRITEV == libc::SYS_pwritev as u32);
    assert!(x::PERF_EVENT_OPEN == libc::SYS_perf_event_open as u32);
    assert!(x::RECVMMSG == libc::SYS_recvmmsg as u32);
    assert!(x::PRLIMIT64 == libc::SYS_prlimit64 as u32);
    assert!(x::NAME_TO_HANDLE_AT == libc::SYS_name_to_handle_at as u32);
    assert!(x::OPEN_BY_HANDLE_AT == libc::SYS_open_by_handle_at as u32);
    assert!(x::SENDMMSG == libc::SYS_sendmmsg as u32);
    assert!(x::SETNS == libc::SYS_setns as u32);
    assert!(x::GETCPU == libc::SYS_getcpu as u32);
    assert!(x::PROCESS_VM_READV == libc::SYS_process_vm_readv as u32);
    assert!(x::PROCESS_VM_WRITEV == libc::SYS_process_vm_writev as u32);
    assert!(x::FINIT_MODULE == libc::SYS_finit_module as u32);
    assert!(x::RENAMEAT2 == libc::SYS_renameat2 as u32);
    assert!(x::GETRANDOM == libc::SYS_getrandom as u32);
    assert!(x::KEXEC_FILE_LOAD == libc::SYS_kexec_file_load as u32);
    assert!(x::BPF == libc::SYS_bpf as u32);
    assert!(x::EXECVEAT == libc::SYS_execveat as u32);
    assert!(x::USERFAULTFD == libc::SYS_userfaultfd as u32);
    assert!(x::MEMBARRIER == libc::SYS_membarrier as u32);
    assert!(x::COPY_FILE_RANGE == libc::SYS_copy_file_range as u32);
    assert!(x::PREADV2 == libc::SYS_preadv2 as u32);
    assert!(x::PWRITEV2 == libc::SYS_pwritev2 as u32);
    assert!(x::STATX == libc::SYS_statx as u32);
    assert!(x::RSEQ == libc::SYS_rseq as u32);
    assert!(x::PIDFD_SEND_SIGNAL == libc::SYS_pidfd_send_signal as u32);
    assert!(x::IO_URING_SETUP == libc::SYS_io_uring_setup as u32);
    assert!(x::IO_URING_ENTER == libc::SYS_io_uring_enter as u32);
    assert!(x::IO_URING_REGISTER == libc::SYS_io_uring_register as u32);
    assert!(x::OPEN_TREE == libc::SYS_open_tree as u32);
    assert!(x::MOVE_MOUNT == libc::SYS_move_mount as u32);
    assert!(x::FSOPEN == libc::SYS_fsopen as u32);
    assert!(x::FSCONFIG == libc::SYS_fsconfig as u32);
    assert!(x::FSMOUNT == libc::SYS_fsmount as u32);
    assert!(x::FSPICK == libc::SYS_fspick as u32);
    assert!(x::PIDFD_OPEN == libc::SYS_pidfd_open as u32);
    assert!(x::CLONE3 == libc::SYS_clone3 as u32);
    assert!(x::CLOSE_RANGE == libc::SYS_close_range as u32);
    assert!(x::OPENAT2 == libc::SYS_openat2 as u32);
    assert!(x::PIDFD_GETFD == libc::SYS_pidfd_getfd as u32);
    assert!(x::FACCESSAT2 == libc::SYS_faccessat2 as u32);
    assert!(x::EPOLL_PWAIT2 == libc::SYS_epoll_pwait2 as u32);
    assert!(x::MOUNT_SETATTR == libc::SYS_mount_setattr as u32);
    assert!(x::MEMFD_SECRET == libc::SYS_memfd_secret as u32);
    assert!(x::FUTEX_WAITV == libc::SYS_futex_waitv as u32);
};

// Compile-time ABI parity checks against libc on Linux aarch64.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const _: () = {
    use nr_aarch64 as a;
    assert!(a::SETXATTR == libc::SYS_setxattr as u32);
    assert!(a::LSETXATTR == libc::SYS_lsetxattr as u32);
    assert!(a::FSETXATTR == libc::SYS_fsetxattr as u32);
    assert!(a::GETXATTR == libc::SYS_getxattr as u32);
    assert!(a::LGETXATTR == libc::SYS_lgetxattr as u32);
    assert!(a::FGETXATTR == libc::SYS_fgetxattr as u32);
    assert!(a::LISTXATTR == libc::SYS_listxattr as u32);
    assert!(a::LLISTXATTR == libc::SYS_llistxattr as u32);
    assert!(a::FLISTXATTR == libc::SYS_flistxattr as u32);
    assert!(a::REMOVEXATTR == libc::SYS_removexattr as u32);
    assert!(a::LREMOVEXATTR == libc::SYS_lremovexattr as u32);
    assert!(a::FREMOVEXATTR == libc::SYS_fremovexattr as u32);
    assert!(a::GETCWD == libc::SYS_getcwd as u32);
    assert!(a::LOOKUP_DCOOKIE == libc::SYS_lookup_dcookie as u32);
    assert!(a::EVENTFD2 == libc::SYS_eventfd2 as u32);
    assert!(a::EPOLL_CREATE1 == libc::SYS_epoll_create1 as u32);
    assert!(a::EPOLL_CTL == libc::SYS_epoll_ctl as u32);
    assert!(a::EPOLL_PWAIT == libc::SYS_epoll_pwait as u32);
    assert!(a::DUP == libc::SYS_dup as u32);
    assert!(a::DUP3 == libc::SYS_dup3 as u32);
    assert!(a::FCNTL == libc::SYS_fcntl as u32);
    assert!(a::INOTIFY_INIT1 == libc::SYS_inotify_init1 as u32);
    assert!(a::INOTIFY_ADD_WATCH == libc::SYS_inotify_add_watch as u32);
    assert!(a::INOTIFY_RM_WATCH == libc::SYS_inotify_rm_watch as u32);
    assert!(a::IOCTL == libc::SYS_ioctl as u32);
    assert!(a::FLOCK == libc::SYS_flock as u32);
    assert!(a::MKNODAT == libc::SYS_mknodat as u32);
    assert!(a::MKDIRAT == libc::SYS_mkdirat as u32);
    assert!(a::UNLINKAT == libc::SYS_unlinkat as u32);
    assert!(a::SYMLINKAT == libc::SYS_symlinkat as u32);
    assert!(a::LINKAT == libc::SYS_linkat as u32);
    assert!(a::RENAMEAT == libc::SYS_renameat as u32);
    assert!(a::UMOUNT2 == libc::SYS_umount2 as u32);
    assert!(a::MOUNT == libc::SYS_mount as u32);
    assert!(a::PIVOT_ROOT == libc::SYS_pivot_root as u32);
    assert!(a::NFSSERVCTL == libc::SYS_nfsservctl as u32);
    assert!(a::STATFS == libc::SYS_statfs as u32);
    assert!(a::FSTATFS == libc::SYS_fstatfs as u32);
    assert!(a::TRUNCATE == libc::SYS_truncate as u32);
    assert!(a::FTRUNCATE == libc::SYS_ftruncate as u32);
    assert!(a::FALLOCATE == libc::SYS_fallocate as u32);
    assert!(a::FACCESSAT == libc::SYS_faccessat as u32);
    assert!(a::CHROOT == libc::SYS_chroot as u32);
    assert!(a::FCHMOD == libc::SYS_fchmod as u32);
    assert!(a::FCHMODAT == libc::SYS_fchmodat as u32);
    assert!(a::FCHOWNAT == libc::SYS_fchownat as u32);
    assert!(a::FCHOWN == libc::SYS_fchown as u32);
    assert!(a::OPENAT == libc::SYS_openat as u32);
    assert!(a::CLOSE == libc::SYS_close as u32);
    assert!(a::PIPE2 == libc::SYS_pipe2 as u32);
    assert!(a::QUOTACTL == libc::SYS_quotactl as u32);
    assert!(a::GETDENTS64 == libc::SYS_getdents64 as u32);
    assert!(a::LSEEK == libc::SYS_lseek as u32);
    assert!(a::READ == libc::SYS_read as u32);
    assert!(a::WRITE == libc::SYS_write as u32);
    assert!(a::READV == libc::SYS_readv as u32);
    assert!(a::WRITEV == libc::SYS_writev as u32);
    assert!(a::PREAD64 == libc::SYS_pread64 as u32);
    assert!(a::PWRITE64 == libc::SYS_pwrite64 as u32);
    assert!(a::PREADV == libc::SYS_preadv as u32);
    assert!(a::PWRITEV == libc::SYS_pwritev as u32);
    assert!(a::SENDFILE == libc::SYS_sendfile as u32);
    assert!(a::PSELECT6 == libc::SYS_pselect6 as u32);
    assert!(a::PPOLL == libc::SYS_ppoll as u32);
    assert!(a::SIGNALFD4 == libc::SYS_signalfd4 as u32);
    assert!(a::SPLICE == libc::SYS_splice as u32);
    assert!(a::READLINKAT == libc::SYS_readlinkat as u32);
    assert!(a::NEWFSTATAT == libc::SYS_newfstatat as u32);
    assert!(a::FSTAT == libc::SYS_fstat as u32);
    assert!(a::FSYNC == libc::SYS_fsync as u32);
    assert!(a::FDATASYNC == libc::SYS_fdatasync as u32);
    assert!(a::SYNC_FILE_RANGE == libc::SYS_sync_file_range as u32);
    assert!(a::TIMERFD_CREATE == libc::SYS_timerfd_create as u32);
    assert!(a::TIMERFD_SETTIME == libc::SYS_timerfd_settime as u32);
    assert!(a::TIMERFD_GETTIME == libc::SYS_timerfd_gettime as u32);
    assert!(a::UTIMENSAT == libc::SYS_utimensat as u32);
    assert!(a::ACCT == libc::SYS_acct as u32);
    assert!(a::CAPSET == libc::SYS_capset as u32);
    assert!(a::PERSONALITY == libc::SYS_personality as u32);
    assert!(a::EXIT == libc::SYS_exit as u32);
    assert!(a::EXIT_GROUP == libc::SYS_exit_group as u32);
    assert!(a::SET_TID_ADDRESS == libc::SYS_set_tid_address as u32);
    assert!(a::UNSHARE == libc::SYS_unshare as u32);
    assert!(a::FUTEX == libc::SYS_futex as u32);
    assert!(a::SET_ROBUST_LIST == libc::SYS_set_robust_list as u32);
    assert!(a::GET_ROBUST_LIST == libc::SYS_get_robust_list as u32);
    assert!(a::NANOSLEEP == libc::SYS_nanosleep as u32);
    assert!(a::KEXEC_LOAD == libc::SYS_kexec_load as u32);
    assert!(a::INIT_MODULE == libc::SYS_init_module as u32);
    assert!(a::DELETE_MODULE == libc::SYS_delete_module as u32);
    assert!(a::CLOCK_GETTIME == libc::SYS_clock_gettime as u32);
    assert!(a::CLOCK_GETRES == libc::SYS_clock_getres as u32);
    assert!(a::CLOCK_NANOSLEEP == libc::SYS_clock_nanosleep as u32);
    assert!(a::SYSLOG == libc::SYS_syslog as u32);
    assert!(a::PTRACE == libc::SYS_ptrace as u32);
    assert!(a::SCHED_GETSCHEDULER == libc::SYS_sched_getscheduler as u32);
    assert!(a::SCHED_GETPARAM == libc::SYS_sched_getparam as u32);
    assert!(a::SCHED_SETAFFINITY == libc::SYS_sched_setaffinity as u32);
    assert!(a::SCHED_GETAFFINITY == libc::SYS_sched_getaffinity as u32);
    assert!(a::SCHED_YIELD == libc::SYS_sched_yield as u32);
    assert!(a::RESTART_SYSCALL == libc::SYS_restart_syscall as u32);
    assert!(a::KILL == libc::SYS_kill as u32);
    assert!(a::TKILL == libc::SYS_tkill as u32);
    assert!(a::TGKILL == libc::SYS_tgkill as u32);
    assert!(a::SIGALTSTACK == libc::SYS_sigaltstack as u32);
    assert!(a::RT_SIGSUSPEND == libc::SYS_rt_sigsuspend as u32);
    assert!(a::RT_SIGACTION == libc::SYS_rt_sigaction as u32);
    assert!(a::RT_SIGPROCMASK == libc::SYS_rt_sigprocmask as u32);
    assert!(a::RT_SIGPENDING == libc::SYS_rt_sigpending as u32);
    assert!(a::RT_SIGTIMEDWAIT == libc::SYS_rt_sigtimedwait as u32);
    assert!(a::RT_SIGRETURN == libc::SYS_rt_sigreturn as u32);
    assert!(a::GETPRIORITY == libc::SYS_getpriority as u32);
    assert!(a::REBOOT == libc::SYS_reboot as u32);
    assert!(a::SETREGID == libc::SYS_setregid as u32);
    assert!(a::SETGID == libc::SYS_setgid as u32);
    assert!(a::SETREUID == libc::SYS_setreuid as u32);
    assert!(a::SETUID == libc::SYS_setuid as u32);
    assert!(a::SETRESUID == libc::SYS_setresuid as u32);
    assert!(a::SETRESGID == libc::SYS_setresgid as u32);
    assert!(a::SETFSUID == libc::SYS_setfsuid as u32);
    assert!(a::SETFSGID == libc::SYS_setfsgid as u32);
    assert!(a::SETGROUPS == libc::SYS_setgroups as u32);
    assert!(a::UNAME == libc::SYS_uname as u32);
    assert!(a::GETRLIMIT == libc::SYS_getrlimit as u32);
    assert!(a::GETRUSAGE == libc::SYS_getrusage as u32);
    assert!(a::UMASK == libc::SYS_umask as u32);
    assert!(a::PRCTL == libc::SYS_prctl as u32);
    assert!(a::GETCPU == libc::SYS_getcpu as u32);
    assert!(a::GETTIMEOFDAY == libc::SYS_gettimeofday as u32);
    assert!(a::GETPID == libc::SYS_getpid as u32);
    assert!(a::GETPPID == libc::SYS_getppid as u32);
    assert!(a::GETUID == libc::SYS_getuid as u32);
    assert!(a::GETEUID == libc::SYS_geteuid as u32);
    assert!(a::GETGID == libc::SYS_getgid as u32);
    assert!(a::GETEGID == libc::SYS_getegid as u32);
    assert!(a::GETTID == libc::SYS_gettid as u32);
    assert!(a::SYSINFO == libc::SYS_sysinfo as u32);
    assert!(a::SOCKET == libc::SYS_socket as u32);
    assert!(a::SOCKETPAIR == libc::SYS_socketpair as u32);
    assert!(a::BIND == libc::SYS_bind as u32);
    assert!(a::LISTEN == libc::SYS_listen as u32);
    assert!(a::ACCEPT == libc::SYS_accept as u32);
    assert!(a::CONNECT == libc::SYS_connect as u32);
    assert!(a::GETSOCKNAME == libc::SYS_getsockname as u32);
    assert!(a::GETPEERNAME == libc::SYS_getpeername as u32);
    assert!(a::SENDTO == libc::SYS_sendto as u32);
    assert!(a::RECVFROM == libc::SYS_recvfrom as u32);
    assert!(a::SETSOCKOPT == libc::SYS_setsockopt as u32);
    assert!(a::GETSOCKOPT == libc::SYS_getsockopt as u32);
    assert!(a::SHUTDOWN == libc::SYS_shutdown as u32);
    assert!(a::SENDMSG == libc::SYS_sendmsg as u32);
    assert!(a::RECVMSG == libc::SYS_recvmsg as u32);
    assert!(a::BRK == libc::SYS_brk as u32);
    assert!(a::MUNMAP == libc::SYS_munmap as u32);
    assert!(a::MREMAP == libc::SYS_mremap as u32);
    assert!(a::ADD_KEY == libc::SYS_add_key as u32);
    assert!(a::REQUEST_KEY == libc::SYS_request_key as u32);
    assert!(a::KEYCTL == libc::SYS_keyctl as u32);
    assert!(a::CLONE == libc::SYS_clone as u32);
    assert!(a::EXECVE == libc::SYS_execve as u32);
    assert!(a::MMAP == libc::SYS_mmap as u32);
    assert!(a::FADVISE64 == libc::SYS_fadvise64 as u32);
    assert!(a::SWAPON == libc::SYS_swapon as u32);
    assert!(a::SWAPOFF == libc::SYS_swapoff as u32);
    assert!(a::MPROTECT == libc::SYS_mprotect as u32);
    assert!(a::MSYNC == libc::SYS_msync as u32);
    assert!(a::MINCORE == libc::SYS_mincore as u32);
    assert!(a::MADVISE == libc::SYS_madvise as u32);
    assert!(a::PERF_EVENT_OPEN == libc::SYS_perf_event_open as u32);
    assert!(a::ACCEPT4 == libc::SYS_accept4 as u32);
    assert!(a::RECVMMSG == libc::SYS_recvmmsg as u32);
    assert!(a::PRLIMIT64 == libc::SYS_prlimit64 as u32);
    assert!(a::NAME_TO_HANDLE_AT == libc::SYS_name_to_handle_at as u32);
    assert!(a::OPEN_BY_HANDLE_AT == libc::SYS_open_by_handle_at as u32);
    assert!(a::SETNS == libc::SYS_setns as u32);
    assert!(a::SENDMMSG == libc::SYS_sendmmsg as u32);
    assert!(a::PROCESS_VM_READV == libc::SYS_process_vm_readv as u32);
    assert!(a::PROCESS_VM_WRITEV == libc::SYS_process_vm_writev as u32);
    assert!(a::FINIT_MODULE == libc::SYS_finit_module as u32);
    assert!(a::RENAMEAT2 == libc::SYS_renameat2 as u32);
    assert!(a::GETRANDOM == libc::SYS_getrandom as u32);
    assert!(a::BPF == libc::SYS_bpf as u32);
    assert!(a::EXECVEAT == libc::SYS_execveat as u32);
    assert!(a::USERFAULTFD == libc::SYS_userfaultfd as u32);
    assert!(a::MEMBARRIER == libc::SYS_membarrier as u32);
    assert!(a::COPY_FILE_RANGE == libc::SYS_copy_file_range as u32);
    assert!(a::PREADV2 == libc::SYS_preadv2 as u32);
    assert!(a::PWRITEV2 == libc::SYS_pwritev2 as u32);
    assert!(a::STATX == libc::SYS_statx as u32);
    assert!(a::RSEQ == libc::SYS_rseq as u32);
    assert!(a::PIDFD_SEND_SIGNAL == libc::SYS_pidfd_send_signal as u32);
    assert!(a::IO_URING_SETUP == libc::SYS_io_uring_setup as u32);
    assert!(a::IO_URING_ENTER == libc::SYS_io_uring_enter as u32);
    assert!(a::IO_URING_REGISTER == libc::SYS_io_uring_register as u32);
    assert!(a::OPEN_TREE == libc::SYS_open_tree as u32);
    assert!(a::MOVE_MOUNT == libc::SYS_move_mount as u32);
    assert!(a::FSOPEN == libc::SYS_fsopen as u32);
    assert!(a::FSCONFIG == libc::SYS_fsconfig as u32);
    assert!(a::FSMOUNT == libc::SYS_fsmount as u32);
    assert!(a::FSPICK == libc::SYS_fspick as u32);
    assert!(a::PIDFD_OPEN == libc::SYS_pidfd_open as u32);
    assert!(a::CLONE3 == libc::SYS_clone3 as u32);
    assert!(a::CLOSE_RANGE == libc::SYS_close_range as u32);
    assert!(a::OPENAT2 == libc::SYS_openat2 as u32);
    assert!(a::PIDFD_GETFD == libc::SYS_pidfd_getfd as u32);
    assert!(a::FACCESSAT2 == libc::SYS_faccessat2 as u32);
    assert!(a::EPOLL_PWAIT2 == libc::SYS_epoll_pwait2 as u32);
    assert!(a::MOUNT_SETATTR == libc::SYS_mount_setattr as u32);
    assert!(a::MEMFD_SECRET == libc::SYS_memfd_secret as u32);
    assert!(a::FUTEX_WAITV == libc::SYS_futex_waitv as u32);
};

#[inline]
const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

#[inline]
const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Emits a balanced binary search tree over sorted, unique `(syscall_nr, action)` pairs.
/// Every leaf and internal path terminates with a `BPF_RET` instruction, so subtrees
/// never fall through into sibling branches, and jumps exceeding `u8::MAX` automatically
/// use an unconditional 32-bit `BPF_JA` trampoline.
fn emit_decision_tree(entries: &[(u32, u32)], default_action: u32) -> Vec<SockFilter> {
    if entries.is_empty() {
        return vec![bpf_stmt(BPF_RET_K, default_action)];
    }
    if entries.len() == 1 {
        let (nr, action) = entries[0];
        return vec![
            bpf_jump(BPF_JMP_JEQ_K, nr, 0, 1),
            bpf_stmt(BPF_RET_K, action),
            bpf_stmt(BPF_RET_K, default_action),
        ];
    }

    let mid = entries.len() / 2;
    let (pivot_nr, pivot_action) = entries[mid];
    let left = emit_decision_tree(&entries[..mid], default_action);
    let right = emit_decision_tree(&entries[mid + 1..], default_action);

    let mut out = Vec::with_capacity(left.len() + right.len() + 4);
    if left.len() <= u8::MAX as usize {
        // If A >= pivot_nr, jump over `left` directly to pivot equality check.
        out.push(bpf_jump(BPF_JMP_JGE_K, pivot_nr, left.len() as u8, 0));
    } else {
        // Long jump trampoline when left subtree exceeds 255 instructions.
        out.push(bpf_jump(BPF_JMP_JGE_K, pivot_nr, 0, 1));
        out.push(bpf_stmt(BPF_JMP_JA, left.len() as u32));
    }
    out.extend_from_slice(&left);
    out.push(bpf_jump(BPF_JMP_JEQ_K, pivot_nr, 0, 1));
    out.push(bpf_stmt(BPF_RET_K, pivot_action));
    out.extend_from_slice(&right);
    out
}

/// Builds the complete classic BPF syscall allowlist filter for `arch` and `cfg`.
///
/// Policy invariants:
/// 1. Mismatched `AUDIT_ARCH` (or x32 ABI on `x86_64`) terminates the process (`SECCOMP_RET_KILL_PROCESS`).
/// 2. `SYS_clone` inspects `args[0]` flags: any namespace flag (`CLONE_NEWUSER`, `CLONE_NEWNS`,
///    `CLONE_NEWPID`, `CLONE_NEWNET`, `CLONE_NEWIPC`, `CLONE_NEWUTS`, `CLONE_NEWCGROUP`) or any
///    non-thread clone (missing `CLONE_THREAD`) terminates the process (`SECCOMP_RET_KILL_PROCESS`).
///    `SYS_clone3` is omitted so default-deny `ENOSYS` causes libc to fall back to `SYS_clone`,
///    whose flags live directly in registers rather than behind a user pointer.
/// 3. `SYS_socket` inspects `args[0]` (`domain`, low 32 bits matching Linux `int family`):
///    only `AF_UNIX` and `AF_INET` are permitted post-seccomp; every other address family
///    (including `AF_PACKET`, `AF_NETLINK`, `AF_BLUETOOTH`, `AF_INET6`, `AF_VSOCK`) terminates
///    the process (`SECCOMP_RET_KILL_PROCESS`).
/// 4. Explicit high-risk syscalls (`execve`, `ptrace`, `mount`, `bpf`, `kexec_load`, `init_module`,
///    `open_by_handle_at`, `userfaultfd`, `io_uring_setup`, `kill`, `fork`, `unshare`, `setns`, etc.)
///    terminate the process (`SECCOMP_RET_KILL_PROCESS`).
/// 5. Whitelisted VMM/KVM/memory/epoll/vsock/socket/signal/futex/clock/exit syscalls return `SECCOMP_RET_ALLOW`.
/// 6. Every other unlisted syscall fails closed with `ENOSYS` (`SECCOMP_RET_ENOSYS`) so newer
///    libc fallback probes degrade cleanly instead of failing with `EPERM`.
pub fn build_seccomp_filter(
    arch: SeccompArch,
    cfg: SeccompConfig,
) -> Result<Vec<SockFilter>, String> {
    let self_pid = cfg.resolve_self_pid()?;
    struct ArchSyscalls {
        base_allow: &'static [u32],
        fs_allow: &'static [u32],
        notify_allow: &'static [u32],
        kill_list: &'static [u32],
        clone: u32,
        socket: u32,
        socketpair: u32,
        tgkill: u32,
        prlimit64: u32,
        sched_setaffinity: u32,
        sched_getaffinity: u32,
        mmap: u32,
        mprotect: u32,
        prctl: u32,
    }
    let syscalls = match arch {
        SeccompArch::X86_64 => ArchSyscalls {
            base_allow: nr_x86_64::BASE_ALLOW,
            fs_allow: nr_x86_64::VIRTIO_FS_ALLOW,
            notify_allow: nr_x86_64::NOTIFY_ALLOW,
            kill_list: nr_x86_64::KILL_LIST,
            clone: nr_x86_64::CLONE,
            socket: nr_x86_64::SOCKET,
            socketpair: nr_x86_64::SOCKETPAIR,
            tgkill: nr_x86_64::TGKILL,
            prlimit64: nr_x86_64::PRLIMIT64,
            sched_setaffinity: nr_x86_64::SCHED_SETAFFINITY,
            sched_getaffinity: nr_x86_64::SCHED_GETAFFINITY,
            mmap: nr_x86_64::MMAP,
            mprotect: nr_x86_64::MPROTECT,
            prctl: nr_x86_64::PRCTL,
        },
        SeccompArch::Aarch64 => ArchSyscalls {
            base_allow: nr_aarch64::BASE_ALLOW,
            fs_allow: nr_aarch64::VIRTIO_FS_ALLOW,
            notify_allow: nr_aarch64::NOTIFY_ALLOW,
            kill_list: nr_aarch64::KILL_LIST,
            clone: nr_aarch64::CLONE,
            socket: nr_aarch64::SOCKET,
            socketpair: nr_aarch64::SOCKETPAIR,
            tgkill: nr_aarch64::TGKILL,
            prlimit64: nr_aarch64::PRLIMIT64,
            sched_setaffinity: nr_aarch64::SCHED_SETAFFINITY,
            sched_getaffinity: nr_aarch64::SCHED_GETAFFINITY,
            mmap: nr_aarch64::MMAP,
            mprotect: nr_aarch64::MPROTECT,
            prctl: nr_aarch64::PRCTL,
        },
    };

    let mut rules: Vec<(u32, u32)> = Vec::with_capacity(
        syscalls.base_allow.len()
            + syscalls.fs_allow.len()
            + syscalls.notify_allow.len()
            + syscalls.kill_list.len(),
    );
    for &nr in syscalls.base_allow {
        rules.push((nr, SECCOMP_RET_ALLOW));
    }
    if cfg.allow_virtio_fs {
        for &nr in syscalls.fs_allow {
            rules.push((nr, SECCOMP_RET_ALLOW));
        }
    }
    if cfg.allow_notify {
        for &nr in syscalls.notify_allow {
            rules.push((nr, SECCOMP_RET_ALLOW));
        }
    }
    for &nr in syscalls.kill_list {
        rules.push((nr, SECCOMP_RET_KILL_PROCESS));
    }

    rules.sort_unstable_by_key(|&(nr, _)| nr);
    for pair in rules.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(format!(
                "duplicate or conflicting seccomp syscall rule for nr={}",
                pair[0].0
            ));
        }
    }

    let mut prog = Vec::with_capacity(rules.len() * 3 + 64);
    // 1. Validate seccomp_data.arch matches host architecture strictly.
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, arch.audit_arch(), 1, 0));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));

    // 2. Load seccomp_data.nr into accumulator A.
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET));

    // 3. On x86_64, reject x32 ABI syscalls unconditionally.
    if arch == SeccompArch::X86_64 {
        prog.push(bpf_jump(BPF_JMP_JSET_K, X32_SYSCALL_BIT, 0, 1));
        prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    }

    // 4. Filter SYS_clone flags (full 64-bit args[0]: high word must be 0):
    //    kill namespace creation (CLONE_NEW*) and non-thread forks (missing CLONE_THREAD).
    //    Non-clone syscalls skip this 7-instruction block with A still holding seccomp_data.nr.
    prog.push(bpf_jump(BPF_JMP_JEQ_K, syscalls.clone, 0, 7));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_HI_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, 4));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_LO_OFFSET));
    prog.push(bpf_jump(
        BPF_JMP_JSET_K,
        CLONE_FORBIDDEN_NAMESPACE_FLAGS,
        2,
        0,
    ));
    prog.push(bpf_jump(BPF_JMP_JSET_K, CLONE_THREAD, 0, 1));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));

    // 5. Filter SYS_socket domain (full 64-bit args[0]: high word must be 0):
    //    AF_UNIX is always allowed; AF_INET is allowed only when cfg.allow_host_net is true.
    //    Every other family (and AF_INET under --no-host-net) kills the process.
    if cfg.allow_host_net {
        prog.push(bpf_jump(BPF_JMP_JEQ_K, syscalls.socket, 0, 7));
        prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_HI_OFFSET));
        prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, 4));
        prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_LO_OFFSET));
        prog.push(bpf_jump(BPF_JMP_JEQ_K, AF_UNIX, 1, 0));
        prog.push(bpf_jump(BPF_JMP_JEQ_K, AF_INET, 0, 1));
        prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    } else {
        prog.push(bpf_jump(BPF_JMP_JEQ_K, syscalls.socket, 0, 6));
        prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_HI_OFFSET));
        prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, 3));
        prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_LO_OFFSET));
        prog.push(bpf_jump(BPF_JMP_JEQ_K, AF_UNIX, 0, 1));
        prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    }

    // 5b. Filter SYS_socketpair domain strictly to AF_UNIX (full 64-bit args[0]: high word == 0).
    prog.push(bpf_jump(BPF_JMP_JEQ_K, syscalls.socketpair, 0, 6));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_HI_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, 3));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_LO_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, AF_UNIX, 0, 1));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));

    // 6. Filter SYS_tgkill: restrict arg0 (tgid) strictly to self_pid (high word == 0).
    //    SYS_tkill is intentionally removed from BASE_ALLOW (returns ENOSYS).
    prog.push(bpf_jump(BPF_JMP_JEQ_K, syscalls.tgkill, 0, 6));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_HI_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, 3));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_LO_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, self_pid, 0, 1));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));

    // 7a. Filter SYS_prlimit64 / SYS_sched_setaffinity:
    //     restrict arg0 (pid) strictly to 0 (calling thread) or self_pid (high word == 0).
    prog.push(bpf_jump(BPF_JMP_JEQ_K, syscalls.prlimit64, 1, 0));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, syscalls.sched_setaffinity, 0, 7));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_HI_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, 4));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_LO_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 1, 0));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, self_pid, 0, 1));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));

    // 7b. Filter SYS_sched_getaffinity:
    //     allow arg0 (pid) 0 or self_pid (high word == 0) and fail closed with ENOSYS for
    //     other PIDs/TIDs so glibc pthread_getattr_np(pthread_self()) on threads spawned
    //     after seccomp(TSYNC) cleanly takes its ENOSYS fallback instead of SIGSYS.
    prog.push(bpf_jump(BPF_JMP_JEQ_K, syscalls.sched_getaffinity, 0, 7));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_HI_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, 4));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_LO_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 1, 0));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, self_pid, 0, 1));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ENOSYS));

    // 8. Filter SYS_mmap / SYS_mprotect (W^X): require args[2] high word == 0 and deny
    //    mappings with both PROT_WRITE and PROT_EXEC set.
    prog.push(bpf_jump(BPF_JMP_JEQ_K, syscalls.mmap, 1, 0));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, syscalls.mprotect, 0, 7));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS2_HI_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, 4));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS2_LO_OFFSET));
    prog.push(bpf_jump(BPF_JMP_JSET_K, PROT_WRITE, 0, 1));
    prog.push(bpf_jump(BPF_JMP_JSET_K, PROT_EXEC, 1, 0));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_EPERM));

    // 9. Filter SYS_prctl: require args[0] high word == 0 and allow only safe read-only getters,
    //    PR_SET_NAME, and PR_SET_TIMERSLACK. Blocks PR_SCHED_CORE, PR_SET_DUMPABLE, PR_SET_PTRACER,
    //    and all other mutating options.
    let prctl_body_len = 3 + PRCTL_ALLOWED_OPTIONS.len() + 2;
    prog.push(bpf_jump(BPF_JMP_JEQ_K, syscalls.prctl, 0, prctl_body_len as u8));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_HI_OFFSET));
    prog.push(bpf_jump(
        BPF_JMP_JEQ_K,
        0,
        0,
        (1 + PRCTL_ALLOWED_OPTIONS.len()) as u8,
    ));
    prog.push(bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_LO_OFFSET));
    for (i, &opt) in PRCTL_ALLOWED_OPTIONS.iter().enumerate() {
        let to_allow = (PRCTL_ALLOWED_OPTIONS.len() - i) as u8;
        prog.push(bpf_jump(BPF_JMP_JEQ_K, opt, to_allow, 0));
    }
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_EPERM));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));

    // 10. Emit O(log N) binary search dispatch tree with default-deny ENOSYS.
    //     SYS_clone3 and SYS_tkill intentionally fall through here to ENOSYS.
    let tree = emit_decision_tree(&rules, SECCOMP_RET_ENOSYS);
    prog.extend_from_slice(&tree);

    if prog.len() > BPF_MAXINSNS {
        return Err(format!(
            "seccomp-bpf program length {} exceeds kernel limit {BPF_MAXINSNS}",
            prog.len()
        ));
    }
    Ok(prog)
}

#[cfg_attr(
    not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))),
    allow(dead_code)
)]
fn install_seccomp_filter_with<FTsync, FPrctl>(
    insns: usize,
    mut call_tsync: FTsync,
    mut call_prctl: FPrctl,
) -> Result<SeccompStatus, String>
where
    FTsync: FnMut() -> (i64, i32),
    FPrctl: FnMut() -> (i32, i32),
{
    // Prefer seccomp(SECCOMP_SET_MODE_FILTER, TSYNC) to synchronize all existing threads.
    let (rc, errno) = call_tsync();
    match classify_seccomp_tsync_result(rc, errno) {
        TsyncSyscallOutcome::Synced => Ok(SeccompStatus::Applied { insns, tsync: true }),
        TsyncSyscallOutcome::TsyncThreadConflict(tid) => Err(format!(
            "seccomp(SECCOMP_SET_MODE_FILTER, TSYNC) failed: TsyncThreadConflict(tid={tid})"
        )),
        TsyncSyscallOutcome::OsError(err) => {
            if err == libc::ENOSYS || err == libc::EINVAL {
                // Fall back to single-thread prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog)
                // only when seccomp(2) or TSYNC itself is unavailable on an older kernel.
                // Under --isolation=strict, enforce_seccomp_status still rejects tsync == false.
                let (prc, pr_errno) = call_prctl();
                if prc == 0 {
                    return Ok(SeccompStatus::Applied {
                        insns,
                        tsync: false,
                    });
                }
                if pr_errno == libc::ENOSYS
                    || pr_errno == libc::EOPNOTSUPP
                    || pr_errno == libc::EINVAL
                {
                    return Ok(SeccompStatus::Unsupported(pr_errno));
                }
                return Err(format!(
                    "prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER) failed: errno={pr_errno}"
                ));
            }
            if err == libc::EOPNOTSUPP {
                return Ok(SeccompStatus::Unsupported(err));
            }
            Err(format!(
                "seccomp(SECCOMP_SET_MODE_FILTER, TSYNC) failed: errno={err}"
            ))
        }
    }
}

/// Installs the Linux seccomp-bpf filter for the current process without logging.
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn apply_seccomp_filter_quiet(cfg: SeccompConfig) -> Result<SeccompStatus, String> {
    let prog = build_seccomp_filter(SeccompArch::current(), cfg)?;
    let len = u16::try_from(prog.len())
        .map_err(|_| format!("seccomp-bpf program length {} exceeds u16", prog.len()))?;

    // PR_SET_NO_NEW_PRIVS is mandatory for unprivileged seccomp filter installation.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "prctl(PR_SET_NO_NEW_PRIVS, 1) failed before seccomp: {err}"
        ));
    }

    let fprog = SockFprog {
        len,
        filter: prog.as_ptr(),
    };

    install_seccomp_filter_with(
        prog.len(),
        || {
            let rc: i64 = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    SECCOMP_SET_MODE_FILTER,
                    SECCOMP_FILTER_FLAG_TSYNC,
                    (&fprog as *const SockFprog).cast::<libc::c_void>(),
                )
            };
            // Per seccomp(2), errno is only set when rc == -1 (rc > 0 is a conflicting TID).
            let errno = if rc < 0 {
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL)
            } else {
                0
            };
            (rc, errno)
        },
        || {
            let prc = unsafe {
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    SECCOMP_MODE_FILTER,
                    (&fprog as *const SockFprog) as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            let pr_errno = if prc < 0 {
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL)
            } else {
                0
            };
            (prc, pr_errno)
        },
    )
}

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
#[allow(dead_code)]
pub fn apply_seccomp_filter_quiet(_cfg: SeccompConfig) -> Result<SeccompStatus, String> {
    Ok(SeccompStatus::NotApplicable)
}

/// Applies the seccomp-bpf syscall filter and fails closed when `--isolation=strict` is active.
#[allow(dead_code)]
pub fn apply_seccomp_filter_for_profile(
    profile: IsolationProfile,
    cfg: SeccompConfig,
) -> Result<SeccompStatus, String> {
    let raw = apply_seccomp_filter_quiet(cfg)?;
    let status = enforce_seccomp_status(profile, raw)?;
    if !matches!(status, SeccompStatus::NotApplicable) {
        eprintln!("kido-vmm: seccomp-bpf syscall filter {status}");
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pure-Rust classic BPF evaluator over Linux `struct seccomp_data` for host-independent
    /// verification of both `x86_64` and `aarch64` seccomp-bpf programs.
    fn eval_seccomp_bpf_with_args(
        prog: &[SockFilter],
        arch: u32,
        nr: u32,
        args: [u64; 6],
    ) -> Result<(u32, usize), String> {
        let mut pc: usize = 0;
        let mut acc: u32 = 0;
        let mut steps: usize = 0;
        while steps < BPF_MAXINSNS {
            let insn = prog
                .get(pc)
                .ok_or_else(|| format!("BPF pc={pc} out of bounds (len={})", prog.len()))?;
            steps += 1;
            match insn.code {
                BPF_LD_W_ABS => {
                    acc = match insn.k {
                        SECCOMP_DATA_NR_OFFSET => nr,
                        SECCOMP_DATA_ARCH_OFFSET => arch,
                        off if (16..64).contains(&off) && off % 4 == 0 => {
                            let idx = ((off - 16) / 8) as usize;
                            if (off - 16) % 8 == 0 {
                                args[idx] as u32
                            } else {
                                (args[idx] >> 32) as u32
                            }
                        }
                        off => return Err(format!("unexpected BPF_LD offset {off} at pc={pc}")),
                    };
                    pc += 1;
                }
                BPF_JMP_JA => {
                    pc = pc
                        .checked_add(1)
                        .and_then(|p| p.checked_add(insn.k as usize))
                        .ok_or_else(|| format!("BPF_JA overflow at pc={pc}"))?;
                }
                BPF_JMP_JEQ_K => {
                    let delta = if acc == insn.k { insn.jt } else { insn.jf } as usize;
                    pc += 1 + delta;
                }
                BPF_JMP_JGE_K => {
                    let delta = if acc >= insn.k { insn.jt } else { insn.jf } as usize;
                    pc += 1 + delta;
                }
                BPF_JMP_JSET_K => {
                    let delta = if (acc & insn.k) != 0 { insn.jt } else { insn.jf } as usize;
                    pc += 1 + delta;
                }
                BPF_RET_K => return Ok((insn.k, steps)),
                other => return Err(format!("unsupported BPF opcode {other:#x} at pc={pc}")),
            }
        }
        Err("BPF execution exceeded step limit".to_string())
    }

    fn eval_seccomp_bpf(prog: &[SockFilter], arch: u32, nr: u32) -> Result<(u32, usize), String> {
        eval_seccomp_bpf_with_args(prog, arch, nr, [0u64; 6])
    }

    fn verify_all_jump_targets_in_bounds(prog: &[SockFilter]) {
        assert!(!prog.is_empty());
        assert!(prog.len() <= BPF_MAXINSNS);
        for (i, insn) in prog.iter().enumerate() {
            match insn.code {
                BPF_JMP_JA => {
                    let target = i + 1 + insn.k as usize;
                    assert!(
                        target < prog.len(),
                        "BPF_JA at {i} jumps to {target} >= {}",
                        prog.len()
                    );
                }
                BPF_JMP_JEQ_K | BPF_JMP_JGE_K | BPF_JMP_JSET_K => {
                    let t = i + 1 + insn.jt as usize;
                    let f = i + 1 + insn.jf as usize;
                    assert!(t < prog.len(), "jt at {i} jumps to {t} >= {}", prog.len());
                    assert!(f < prog.len(), "jf at {i} jumps to {f} >= {}", prog.len());
                }
                _ => {}
            }
        }
        assert_eq!(
            prog.last().unwrap().code,
            BPF_RET_K,
            "BPF program must end with RET"
        );
    }

    #[test]
    fn seccomp_bpf_x86_64_filter_enforces_arch_x32_allowlist_and_kill_list() {
        let prog = build_seccomp_filter(SeccompArch::X86_64, SeccompConfig::default())
            .expect("build x86_64 seccomp filter");
        verify_all_jump_targets_in_bounds(&prog);

        // Wrong architecture (i386 / aarch64) MUST kill process immediately.
        assert_eq!(
            eval_seccomp_bpf(&prog, AUDIT_ARCH_AARCH64, nr_x86_64::READ).unwrap().0,
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            eval_seccomp_bpf(&prog, 0x4000_0003, nr_x86_64::READ).unwrap().0,
            SECCOMP_RET_KILL_PROCESS
        );

        // x32 ABI bit on x86_64 MUST kill process immediately.
        assert_eq!(
            eval_seccomp_bpf(&prog, AUDIT_ARCH_X86_64, nr_x86_64::READ | X32_SYSCALL_BIT)
                .unwrap()
                .0,
            SECCOMP_RET_KILL_PROCESS
        );

        // Every whitelisted base syscall must evaluate to SECCOMP_RET_ALLOW in O(log N) steps.
        let mut max_steps = 0usize;
        for &nr in nr_x86_64::BASE_ALLOW {
            let (ret, steps) = eval_seccomp_bpf(&prog, AUDIT_ARCH_X86_64, nr).unwrap();
            assert_eq!(ret, SECCOMP_RET_ALLOW, "x86_64 allowed syscall {nr} denied");
            max_steps = max_steps.max(steps);
        }
        assert!(
            max_steps <= 40,
            "binary search dispatch should stay compact (max_steps={max_steps})"
        );

        // Every explicitly dangerous syscall must evaluate to SECCOMP_RET_KILL_PROCESS.
        for &nr in nr_x86_64::KILL_LIST {
            let (ret, _) = eval_seccomp_bpf(&prog, AUDIT_ARCH_X86_64, nr).unwrap();
            assert_eq!(
                ret, SECCOMP_RET_KILL_PROCESS,
                "x86_64 dangerous syscall {nr} was not killed"
            );
        }

        // Spot-check critical dangerous syscalls explicitly.
        for nr in [
            nr_x86_64::EXECVE,
            nr_x86_64::EXECVEAT,
            nr_x86_64::PTRACE,
            nr_x86_64::MOUNT,
            nr_x86_64::BPF,
            nr_x86_64::KEXEC_LOAD,
            nr_x86_64::INIT_MODULE,
            nr_x86_64::OPEN_BY_HANDLE_AT,
            nr_x86_64::USERFAULTFD,
            nr_x86_64::IO_URING_SETUP,
            nr_x86_64::KILL,
            nr_x86_64::FORK,
            nr_x86_64::UNSHARE,
            nr_x86_64::SETNS,
        ] {
            assert_eq!(
                eval_seccomp_bpf(&prog, AUDIT_ARCH_X86_64, nr).unwrap().0,
                SECCOMP_RET_KILL_PROCESS
            );
        }

        // Optional VirtioFS, inotify, and clone3 syscalls fail closed with ENOSYS by default.
        assert_eq!(
            eval_seccomp_bpf(&prog, AUDIT_ARCH_X86_64, nr_x86_64::SETXATTR).unwrap().0,
            SECCOMP_RET_ENOSYS
        );
        assert_eq!(
            eval_seccomp_bpf(&prog, AUDIT_ARCH_X86_64, nr_x86_64::INOTIFY_ADD_WATCH)
                .unwrap()
                .0,
            SECCOMP_RET_ENOSYS
        );
        assert_eq!(
            eval_seccomp_bpf(&prog, AUDIT_ARCH_X86_64, nr_x86_64::CLONE3)
                .unwrap()
                .0,
            SECCOMP_RET_ENOSYS
        );

        // Unlisted / newer libc probe syscalls (e.g. fchmodat2 = 452) fail closed with ENOSYS.
        for unknown in [452u32, 999, 4096, 12345] {
            assert_eq!(
                eval_seccomp_bpf(&prog, AUDIT_ARCH_X86_64, unknown).unwrap().0,
                SECCOMP_RET_ENOSYS
            );
        }

        // Enabling allow_virtio_fs + allow_notify admits those syscalls while still killing EXECVE.
        let full_prog = build_seccomp_filter(
            SeccompArch::X86_64,
            SeccompConfig {
                allow_virtio_fs: true,
                allow_notify: true,
                ..SeccompConfig::default()
            },
        )
        .expect("build full x86_64 seccomp filter");
        verify_all_jump_targets_in_bounds(&full_prog);
        for &nr in nr_x86_64::VIRTIO_FS_ALLOW {
            assert_eq!(
                eval_seccomp_bpf(&full_prog, AUDIT_ARCH_X86_64, nr).unwrap().0,
                SECCOMP_RET_ALLOW
            );
        }
        for &nr in nr_x86_64::NOTIFY_ALLOW {
            assert_eq!(
                eval_seccomp_bpf(&full_prog, AUDIT_ARCH_X86_64, nr).unwrap().0,
                SECCOMP_RET_ALLOW
            );
        }
        assert_eq!(
            eval_seccomp_bpf(&full_prog, AUDIT_ARCH_X86_64, nr_x86_64::EXECVE)
                .unwrap()
                .0,
            SECCOMP_RET_KILL_PROCESS
        );
    }

    #[test]
    fn seccomp_bpf_aarch64_filter_enforces_arch_allowlist_and_kill_list() {
        let prog = build_seccomp_filter(SeccompArch::Aarch64, SeccompConfig::default())
            .expect("build aarch64 seccomp filter");
        verify_all_jump_targets_in_bounds(&prog);

        // Wrong architecture (x86_64) MUST kill process immediately.
        assert_eq!(
            eval_seccomp_bpf(&prog, AUDIT_ARCH_X86_64, nr_aarch64::READ).unwrap().0,
            SECCOMP_RET_KILL_PROCESS
        );

        let mut max_steps = 0usize;
        for &nr in nr_aarch64::BASE_ALLOW {
            let (ret, steps) = eval_seccomp_bpf(&prog, AUDIT_ARCH_AARCH64, nr).unwrap();
            assert_eq!(
                ret, SECCOMP_RET_ALLOW,
                "aarch64 allowed syscall {nr} denied"
            );
            max_steps = max_steps.max(steps);
        }
        assert!(
            max_steps <= 40,
            "binary search dispatch should stay compact (max_steps={max_steps})"
        );

        for &nr in nr_aarch64::KILL_LIST {
            let (ret, _) = eval_seccomp_bpf(&prog, AUDIT_ARCH_AARCH64, nr).unwrap();
            assert_eq!(
                ret, SECCOMP_RET_KILL_PROCESS,
                "aarch64 dangerous syscall {nr} was not killed"
            );
        }

        // Spot-check critical dangerous syscalls explicitly.
        for nr in [
            nr_aarch64::EXECVE,
            nr_aarch64::EXECVEAT,
            nr_aarch64::PTRACE,
            nr_aarch64::MOUNT,
            nr_aarch64::BPF,
            nr_aarch64::KEXEC_LOAD,
            nr_aarch64::INIT_MODULE,
            nr_aarch64::OPEN_BY_HANDLE_AT,
            nr_aarch64::USERFAULTFD,
            nr_aarch64::IO_URING_SETUP,
            nr_aarch64::KILL,
            nr_aarch64::UNSHARE,
            nr_aarch64::SETNS,
        ] {
            assert_eq!(
                eval_seccomp_bpf(&prog, AUDIT_ARCH_AARCH64, nr).unwrap().0,
                SECCOMP_RET_KILL_PROCESS
            );
        }

        assert_eq!(
            eval_seccomp_bpf(&prog, AUDIT_ARCH_AARCH64, nr_aarch64::SETXATTR).unwrap().0,
            SECCOMP_RET_ENOSYS
        );
        assert_eq!(
            eval_seccomp_bpf(&prog, AUDIT_ARCH_AARCH64, nr_aarch64::INOTIFY_ADD_WATCH)
                .unwrap()
                .0,
            SECCOMP_RET_ENOSYS
        );
        assert_eq!(
            eval_seccomp_bpf(&prog, AUDIT_ARCH_AARCH64, nr_aarch64::CLONE3)
                .unwrap()
                .0,
            SECCOMP_RET_ENOSYS
        );
        for unknown in [452u32, 9999] {
            assert_eq!(
                eval_seccomp_bpf(&prog, AUDIT_ARCH_AARCH64, unknown).unwrap().0,
                SECCOMP_RET_ENOSYS
            );
        }

        let full_prog = build_seccomp_filter(
            SeccompArch::Aarch64,
            SeccompConfig {
                allow_virtio_fs: true,
                allow_notify: true,
                ..SeccompConfig::default()
            },
        )
        .expect("build full aarch64 seccomp filter");
        verify_all_jump_targets_in_bounds(&full_prog);
        for &nr in nr_aarch64::VIRTIO_FS_ALLOW {
            assert_eq!(
                eval_seccomp_bpf(&full_prog, AUDIT_ARCH_AARCH64, nr).unwrap().0,
                SECCOMP_RET_ALLOW
            );
        }
        for &nr in nr_aarch64::NOTIFY_ALLOW {
            assert_eq!(
                eval_seccomp_bpf(&full_prog, AUDIT_ARCH_AARCH64, nr).unwrap().0,
                SECCOMP_RET_ALLOW
            );
        }
    }

    #[test]
    fn seccomp_strict_isolation_fails_closed_when_unsupported() {
        let err = enforce_seccomp_status(
            IsolationProfile::Strict,
            SeccompStatus::Unsupported(libc::ENOSYS),
        )
        .unwrap_err();
        assert!(err.contains("strict"), "unexpected err: {err}");
        assert!(err.contains("seccomp"), "unexpected err: {err}");

        assert_eq!(
            enforce_seccomp_status(
                IsolationProfile::Standard,
                SeccompStatus::Unsupported(libc::ENOSYS),
            )
            .unwrap(),
            SeccompStatus::Unsupported(libc::ENOSYS)
        );
        let tenant_err = enforce_seccomp_status(
            IsolationProfile::Tenant,
            SeccompStatus::Unsupported(libc::EOPNOTSUPP),
        )
        .unwrap_err();
        assert!(tenant_err.contains("tenant"), "unexpected err: {tenant_err}");
        assert!(tenant_err.contains("seccomp"), "unexpected err: {tenant_err}");
        assert_eq!(
            enforce_seccomp_status(
                IsolationProfile::Strict,
                SeccompStatus::Applied {
                    insns: 400,
                    tsync: true
                },
            )
            .unwrap(),
            SeccompStatus::Applied {
                insns: 400,
                tsync: true
            }
        );

        // Strict isolation MUST reject single-thread prctl fallback (tsync: false).
        let tsync_err = enforce_seccomp_status(
            IsolationProfile::Strict,
            SeccompStatus::Applied {
                insns: 400,
                tsync: false,
            },
        )
        .unwrap_err();
        assert!(tsync_err.contains("strict"), "unexpected err: {tsync_err}");
        assert!(tsync_err.contains("TSYNC"), "unexpected err: {tsync_err}");

        // Tenant isolation MUST also reject single-thread prctl fallback (tsync: false).
        let tenant_tsync_err = enforce_seccomp_status(
            IsolationProfile::Tenant,
            SeccompStatus::Applied {
                insns: 400,
                tsync: false,
            },
        )
        .unwrap_err();
        assert!(
            tenant_tsync_err.contains("tenant") && tenant_tsync_err.contains("TSYNC"),
            "unexpected err: {tenant_tsync_err}"
        );

        // Standard profile accepts single-thread fallback on older kernels lacking TSYNC.
        assert_eq!(
            enforce_seccomp_status(
                IsolationProfile::Standard,
                SeccompStatus::Applied {
                    insns: 400,
                    tsync: false,
                },
            )
            .unwrap(),
            SeccompStatus::Applied {
                insns: 400,
                tsync: false,
            }
        );
    }

    #[test]
    fn seccomp_tsync_positive_tid_fails_without_reading_stale_errno_or_prctl_fallback() {
        assert_eq!(classify_seccomp_tsync_result(0, libc::EINVAL), TsyncSyscallOutcome::Synced);
        assert_eq!(
            classify_seccomp_tsync_result(4242, libc::EINVAL),
            TsyncSyscallOutcome::TsyncThreadConflict(4242)
        );
        assert_eq!(
            classify_seccomp_tsync_result(1, libc::ENOSYS),
            TsyncSyscallOutcome::TsyncThreadConflict(1)
        );
        assert_eq!(
            classify_seccomp_tsync_result(-1, libc::ENOSYS),
            TsyncSyscallOutcome::OsError(libc::ENOSYS)
        );

        // Even with stale errno == EINVAL or ENOSYS, rc > 0 MUST return Err and never invoke prctl.
        for stale_errno in [libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP, 0] {
            let mut prctl_called = false;
            let err = install_seccomp_filter_with(
                321,
                || (4242, stale_errno),
                || {
                    prctl_called = true;
                    (0, 0)
                },
            )
            .unwrap_err();
            assert!(!prctl_called, "prctl fallback must not run on rc > 0 TSYNC conflict");
            assert!(
                err.contains("TsyncThreadConflict") && err.contains("4242"),
                "unexpected conflict error: {err}"
            );
        }

        // rc == 0 reports tsync: true without invoking prctl.
        let mut prctl_called = false;
        assert_eq!(
            install_seccomp_filter_with(
                321,
                || (0, libc::EINVAL),
                || {
                    prctl_called = true;
                    (0, 0)
                },
            )
            .unwrap(),
            SeccompStatus::Applied {
                insns: 321,
                tsync: true,
            }
        );
        assert!(!prctl_called);

        // rc == -1 with ENOSYS/EINVAL falls back to prctl (tsync: false).
        for fallback_errno in [libc::ENOSYS, libc::EINVAL] {
            assert_eq!(
                install_seccomp_filter_with(
                    321,
                    || (-1, fallback_errno),
                    || (0, 0),
                )
                .unwrap(),
                SeccompStatus::Applied {
                    insns: 321,
                    tsync: false,
                }
            );
            assert_eq!(
                install_seccomp_filter_with(
                    321,
                    || (-1, fallback_errno),
                    || (-1, libc::EINVAL),
                )
                .unwrap(),
                SeccompStatus::Unsupported(libc::EINVAL)
            );
        }

        // rc == -1 with EOPNOTSUPP returns Unsupported without calling prctl.
        let mut prctl_called = false;
        assert_eq!(
            install_seccomp_filter_with(
                321,
                || (-1, libc::EOPNOTSUPP),
                || {
                    prctl_called = true;
                    (0, 0)
                },
            )
            .unwrap(),
            SeccompStatus::Unsupported(libc::EOPNOTSUPP)
        );
        assert!(!prctl_called);

        // rc == -1 with unexpected errno returns Err without calling prctl.
        assert!(install_seccomp_filter_with(
            321,
            || (-1, libc::EFAULT),
            || (0, 0),
        )
        .is_err());
    }

    #[test]
    fn seccomp_bpf_filters_clone_namespaces_and_returns_enosys_for_clone3() {
        // Typical musl and glibc pthread_create clone(2) flags.
        const MUSL_THREAD_FLAGS: u64 = 0x007D_0F00;
        const GLIBC_THREAD_FLAGS: u64 = 0x003D_0F00;
        const SIGCHLD_FLAG: u64 = 17;
        const VFORK_FLAGS: u64 = 0x0000_4100 | SIGCHLD_FLAG;

        let ns_flags = [
            CLONE_NEWUSER,
            CLONE_NEWNS,
            CLONE_NEWPID,
            CLONE_NEWNET,
            CLONE_NEWIPC,
            CLONE_NEWUTS,
            CLONE_NEWCGROUP,
        ];

        for (arch, audit, clone_nr, clone3_nr) in [
            (
                SeccompArch::X86_64,
                AUDIT_ARCH_X86_64,
                nr_x86_64::CLONE,
                nr_x86_64::CLONE3,
            ),
            (
                SeccompArch::Aarch64,
                AUDIT_ARCH_AARCH64,
                nr_aarch64::CLONE,
                nr_aarch64::CLONE3,
            ),
        ] {
            let prog = build_seccomp_filter(arch, SeccompConfig::default()).unwrap();
            verify_all_jump_targets_in_bounds(&prog);

            // Standard pthread thread creation is allowed.
            for flags in [MUSL_THREAD_FLAGS, GLIBC_THREAD_FLAGS, CLONE_THREAD as u64] {
                let (ret, _) =
                    eval_seccomp_bpf_with_args(&prog, audit, clone_nr, [flags, 0, 0, 0, 0, 0])
                        .unwrap();
                assert_eq!(
                    ret, SECCOMP_RET_ALLOW,
                    "{arch:?} thread clone flags={flags:#x} must be allowed"
                );
            }

            // Every namespace creation flag is killed, both standalone and combined with thread flags.
            for ns in ns_flags {
                for flags in [
                    ns as u64,
                    (ns as u64) | SIGCHLD_FLAG,
                    (ns as u64) | MUSL_THREAD_FLAGS,
                    (ns as u64) | GLIBC_THREAD_FLAGS,
                ] {
                    let (ret, _) =
                        eval_seccomp_bpf_with_args(&prog, audit, clone_nr, [flags, 0, 0, 0, 0, 0])
                            .unwrap();
                    assert_eq!(
                        ret, SECCOMP_RET_KILL_PROCESS,
                        "{arch:?} clone namespace flags={flags:#x} must be killed"
                    );
                }
            }

            // Combined forbidden mask is killed.
            let (ret, _) = eval_seccomp_bpf_with_args(
                &prog,
                audit,
                clone_nr,
                [
                    (CLONE_FORBIDDEN_NAMESPACE_FLAGS | CLONE_THREAD) as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
            )
            .unwrap();
            assert_eq!(ret, SECCOMP_RET_KILL_PROCESS);

            // Non-thread fork/vfork clone calls (missing CLONE_THREAD) are killed on both arches.
            for flags in [0u64, SIGCHLD_FLAG, VFORK_FLAGS] {
                let (ret, _) =
                    eval_seccomp_bpf_with_args(&prog, audit, clone_nr, [flags, 0, 0, 0, 0, 0])
                        .unwrap();
                assert_eq!(
                    ret, SECCOMP_RET_KILL_PROCESS,
                    "{arch:?} non-thread clone flags={flags:#x} must be killed"
                );
            }

            // clone3 always returns ENOSYS so libc falls back to register-filtered clone(2).
            let (ret, _) = eval_seccomp_bpf_with_args(
                &prog,
                audit,
                clone3_nr,
                [0x7fff_0000, 88, 0, 0, 0, 0],
            )
            .unwrap();
            assert_eq!(
                ret, SECCOMP_RET_ENOSYS,
                "{arch:?} clone3 must return ENOSYS"
            );
        }
    }

    #[test]
    fn seccomp_bpf_restricts_socket_domains_to_unix_and_inet() {
        // Linux <linux/socket.h> address families common across x86_64 and aarch64.
        const AF_UNSPEC: u64 = 0;
        const AF_INET6: u64 = 10;
        const AF_NETLINK: u64 = 16;
        const AF_PACKET: u64 = 17;
        const AF_BLUETOOTH: u64 = 31;
        const AF_ALG: u64 = 38;
        const AF_VSOCK: u64 = 40;
        const SOCK_STREAM_CLOEXEC: u64 = 1 | 0o200_0000;
        const SOCK_DGRAM_NONBLOCK: u64 = 2 | 0o4000;

        assert!(!nr_x86_64::BASE_ALLOW.contains(&nr_x86_64::SOCKET));
        assert!(!nr_aarch64::BASE_ALLOW.contains(&nr_aarch64::SOCKET));

        for (arch, audit, socket_nr) in [
            (SeccompArch::X86_64, AUDIT_ARCH_X86_64, nr_x86_64::SOCKET),
            (SeccompArch::Aarch64, AUDIT_ARCH_AARCH64, nr_aarch64::SOCKET),
        ] {
            let prog = build_seccomp_filter(arch, SeccompConfig::default()).unwrap();
            verify_all_jump_targets_in_bounds(&prog);

            // AF_UNIX and AF_INET are permitted regardless of socket type flags.
            for domain in [AF_UNIX as u64, AF_INET as u64] {
                for sock_type in [1u64, 2, SOCK_STREAM_CLOEXEC, SOCK_DGRAM_NONBLOCK] {
                    let (ret, _) = eval_seccomp_bpf_with_args(
                        &prog,
                        audit,
                        socket_nr,
                        [domain, sock_type, 0, 0, 0, 0],
                    )
                    .unwrap();
                    assert_eq!(
                        ret, SECCOMP_RET_ALLOW,
                        "{arch:?} socket(domain={domain}, type={sock_type:#x}) must be allowed"
                    );
                }
            }

            // Disallowed address families are killed immediately.
            for forbidden in [
                AF_UNSPEC,
                3, // AF_AX25
                AF_INET6,
                AF_NETLINK,
                AF_PACKET,
                AF_BLUETOOTH,
                AF_ALG,
                AF_VSOCK,
                0xFFFF,
                u32::MAX as u64,
            ] {
                let (ret, _) = eval_seccomp_bpf_with_args(
                    &prog,
                    audit,
                    socket_nr,
                    [forbidden, 1, 0, 0, 0, 0],
                )
                .unwrap();
                assert_eq!(
                    ret, SECCOMP_RET_KILL_PROCESS,
                    "{arch:?} socket(domain={forbidden}) must be killed"
                );
            }
        }
    }

    #[test]
    fn linux_confinement_gate_rejects_metal_snapshot_restore_under_strict() {
        // Non-GPU/NPU VMs apply confinement across every profile.
        for profile in [
            IsolationProfile::Standard,
            IsolationProfile::Tenant,
            IsolationProfile::Strict,
        ] {
            assert!(should_apply_linux_confinement(profile, false, false, false, false).unwrap());
        }

        // Restoring a VirtioMetal snapshot without --gpu/--gpu-worker MUST fail closed under strict.
        let err =
            should_apply_linux_confinement(IsolationProfile::Strict, true, false, false, false)
                .unwrap_err();
        assert!(err.contains("strict"), "unexpected err: {err}");
        assert!(err.contains("VirtioMetal"), "unexpected err: {err}");

        // Explicit --gpu or --gpu-worker also fails closed under strict.
        assert!(should_apply_linux_confinement(IsolationProfile::Strict, false, true, false, false).is_err());
        assert!(should_apply_linux_confinement(IsolationProfile::Strict, false, false, true, false).is_err());

        // VirtioNPU (--npu/--npu-worker) MUST fail closed under strict and tenant.
        let npu_strict =
            should_apply_linux_confinement(IsolationProfile::Strict, false, false, false, true)
                .unwrap_err();
        assert!(npu_strict.contains("VirtioNPU"), "unexpected err: {npu_strict}");
        let npu_tenant =
            should_apply_linux_confinement(IsolationProfile::Tenant, false, false, false, true)
                .unwrap_err();
        assert!(npu_tenant.contains("VirtioNPU"), "unexpected err: {npu_tenant}");

        // Tenant isolation MUST also fail closed on VirtioMetal GPU boot or snapshot restore.
        let tenant_err =
            should_apply_linux_confinement(IsolationProfile::Tenant, true, false, false, false)
                .unwrap_err();
        assert!(tenant_err.contains("tenant"), "unexpected err: {tenant_err}");
        assert!(tenant_err.contains("VirtioMetal"), "unexpected err: {tenant_err}");
        assert!(should_apply_linux_confinement(IsolationProfile::Tenant, false, true, false, false).is_err());
        assert!(should_apply_linux_confinement(IsolationProfile::Tenant, false, false, true, false).is_err());

        // Under standard, attached VirtioMetal or VirtioNPU skips seccomp/Landlock for external worker management.
        assert!(!should_apply_linux_confinement(IsolationProfile::Standard, true, false, false, false).unwrap());
        assert!(!should_apply_linux_confinement(IsolationProfile::Standard, false, true, false, false).unwrap());
        assert!(!should_apply_linux_confinement(IsolationProfile::Standard, false, false, true, false).unwrap());
        assert!(!should_apply_linux_confinement(IsolationProfile::Standard, false, false, false, true).unwrap());
    }

    #[test]
    fn seccomp_bpf_filters_tgkill_tkill_affinity_prlimit_wx_prctl_and_no_host_net() {
        const SELF_PID: u32 = 4242;
        const OTHER_PID: u64 = 9999;
        const PR_SET_DUMPABLE: u64 = 4;
        const PR_SET_NO_NEW_PRIVS: u64 = 38;
        const PR_SCHED_CORE: u64 = 62;
        const PR_SET_PTRACER: u64 = 0x5961_6d61;

        for (arch, audit, tgkill, tkill, prlimit, setaff, getaff, mmap, mprotect, prctl, socket) in [
            (
                SeccompArch::X86_64,
                AUDIT_ARCH_X86_64,
                nr_x86_64::TGKILL,
                nr_x86_64::TKILL,
                nr_x86_64::PRLIMIT64,
                nr_x86_64::SCHED_SETAFFINITY,
                nr_x86_64::SCHED_GETAFFINITY,
                nr_x86_64::MMAP,
                nr_x86_64::MPROTECT,
                nr_x86_64::PRCTL,
                nr_x86_64::SOCKET,
            ),
            (
                SeccompArch::Aarch64,
                AUDIT_ARCH_AARCH64,
                nr_aarch64::TGKILL,
                nr_aarch64::TKILL,
                nr_aarch64::PRLIMIT64,
                nr_aarch64::SCHED_SETAFFINITY,
                nr_aarch64::SCHED_GETAFFINITY,
                nr_aarch64::MMAP,
                nr_aarch64::MPROTECT,
                nr_aarch64::PRCTL,
                nr_aarch64::SOCKET,
            ),
        ] {
            let cfg = SeccompConfig {
                self_pid: SELF_PID,
                ..SeccompConfig::default()
            };
            let prog = build_seccomp_filter(arch, cfg).unwrap();
            verify_all_jump_targets_in_bounds(&prog);

            // tkill is removed completely (ENOSYS).
            assert_eq!(
                eval_seccomp_bpf_with_args(&prog, audit, tkill, [SELF_PID as u64, 9, 0, 0, 0, 0])
                    .unwrap()
                    .0,
                SECCOMP_RET_ENOSYS
            );

            // tgkill allows only self_pid as tgid.
            assert_eq!(
                eval_seccomp_bpf_with_args(&prog, audit, tgkill, [SELF_PID as u64, 4243, 10, 0, 0, 0])
                    .unwrap()
                    .0,
                SECCOMP_RET_ALLOW
            );
            for bad_tgid in [0u64, 1, OTHER_PID, u32::MAX as u64, (1u64 << 32) | (SELF_PID as u64)] {
                assert_eq!(
                    eval_seccomp_bpf_with_args(&prog, audit, tgkill, [bad_tgid, 1, 9, 0, 0, 0])
                        .unwrap()
                        .0,
                    SECCOMP_RET_KILL_PROCESS
                );
            }

            // prlimit64 and sched_setaffinity allow pid 0 or self_pid only (hi == 0), killing others.
            // sched_getaffinity allows pid 0 or self_pid and returns ENOSYS for other PIDs/TIDs
            // so glibc pthread_getattr_np on post-seccomp worker threads degrades cleanly.
            for (nr, deny_action) in [
                (prlimit, SECCOMP_RET_KILL_PROCESS),
                (setaff, SECCOMP_RET_KILL_PROCESS),
                (getaff, SECCOMP_RET_ENOSYS),
            ] {
                assert_eq!(
                    eval_seccomp_bpf_with_args(&prog, audit, nr, [0, 0, 0, 0, 0, 0]).unwrap().0,
                    SECCOMP_RET_ALLOW
                );
                assert_eq!(
                    eval_seccomp_bpf_with_args(&prog, audit, nr, [SELF_PID as u64, 0, 0, 0, 0, 0])
                        .unwrap()
                        .0,
                    SECCOMP_RET_ALLOW
                );
                for bad_pid in [
                    1u64,
                    OTHER_PID,
                    u32::MAX as u64,
                    1u64 << 32,
                    (1u64 << 32) | (SELF_PID as u64),
                ] {
                    assert_eq!(
                        eval_seccomp_bpf_with_args(&prog, audit, nr, [bad_pid, 0, 0, 0, 0, 0])
                            .unwrap()
                            .0,
                        deny_action
                    );
                }
            }

            // mmap / mprotect allow non-RWX protections with upper 32 bits == 0, deny W|X or hi != 0.
            for nr in [mmap, mprotect] {
                for ok_prot in [0u64, 1, 2, 3, 4, 5] {
                    assert_eq!(
                        eval_seccomp_bpf_with_args(&prog, audit, nr, [0, 4096, ok_prot, 0, 0, 0])
                            .unwrap()
                            .0,
                        SECCOMP_RET_ALLOW,
                        "{arch:?} nr={nr} prot={ok_prot} must be allowed"
                    );
                }
                for wx_prot in [6u64, 7, 0x0100_0006, 1u64 << 32, (1u64 << 32) | 3] {
                    assert_eq!(
                        eval_seccomp_bpf_with_args(&prog, audit, nr, [0, 4096, wx_prot, 0, 0, 0])
                            .unwrap()
                            .0,
                        SECCOMP_RET_EPERM,
                        "{arch:?} nr={nr} prot={wx_prot:#x} must be denied"
                    );
                }
            }

            // prctl permits allowlisted safe ops (hi == 0) and denies dangerous ops or hi != 0.
            for &ok_opt in PRCTL_ALLOWED_OPTIONS {
                assert_eq!(
                    eval_seccomp_bpf_with_args(&prog, audit, prctl, [ok_opt as u64, 0, 0, 0, 0, 0])
                        .unwrap()
                        .0,
                    SECCOMP_RET_ALLOW
                );
                assert_eq!(
                    eval_seccomp_bpf_with_args(
                        &prog,
                        audit,
                        prctl,
                        [(1u64 << 32) | (ok_opt as u64), 0, 0, 0, 0, 0]
                    )
                    .unwrap()
                    .0,
                    SECCOMP_RET_EPERM
                );
            }
            for bad_opt in [PR_SET_DUMPABLE, PR_SET_NO_NEW_PRIVS, PR_SCHED_CORE, PR_SET_PTRACER, 999] {
                assert_eq!(
                    eval_seccomp_bpf_with_args(&prog, audit, prctl, [bad_opt, 1, 0, 0, 0, 0])
                        .unwrap()
                        .0,
                    SECCOMP_RET_EPERM
                );
            }

            // clone and socket reject non-zero upper 32 bits; socketpair allows AF_UNIX (hi == 0) only.
            let (clone_nr, sp_nr) = match arch {
                SeccompArch::X86_64 => (nr_x86_64::CLONE, nr_x86_64::SOCKETPAIR),
                SeccompArch::Aarch64 => (nr_aarch64::CLONE, nr_aarch64::SOCKETPAIR),
            };
            assert_eq!(
                eval_seccomp_bpf_with_args(
                    &prog,
                    audit,
                    clone_nr,
                    [(1u64 << 32) | (CLONE_THREAD as u64), 0, 0, 0, 0, 0]
                )
                .unwrap()
                .0,
                SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                eval_seccomp_bpf_with_args(
                    &prog,
                    audit,
                    socket,
                    [(1u64 << 32) | (AF_UNIX as u64), 1, 0, 0, 0, 0]
                )
                .unwrap()
                .0,
                SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                eval_seccomp_bpf_with_args(&prog, audit, sp_nr, [AF_UNIX as u64, 1, 0, 0, 0, 0])
                    .unwrap()
                    .0,
                SECCOMP_RET_ALLOW
            );
            for bad_dom in [0u64, AF_INET as u64, 10, 16, (1u64 << 32) | (AF_UNIX as u64)] {
                assert_eq!(
                    eval_seccomp_bpf_with_args(&prog, audit, sp_nr, [bad_dom, 1, 0, 0, 0, 0])
                        .unwrap()
                        .0,
                    SECCOMP_RET_KILL_PROCESS
                );
            }

            // allow_host_net=false blocks socket(AF_INET) while preserving socket(AF_UNIX).
            let no_net_prog = build_seccomp_filter(
                arch,
                SeccompConfig {
                    allow_host_net: false,
                    self_pid: SELF_PID,
                    ..SeccompConfig::default()
                },
            )
            .unwrap();
            verify_all_jump_targets_in_bounds(&no_net_prog);
            assert_eq!(
                eval_seccomp_bpf_with_args(&no_net_prog, audit, socket, [AF_UNIX as u64, 1, 0, 0, 0, 0])
                    .unwrap()
                    .0,
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_seccomp_bpf_with_args(&no_net_prog, audit, socket, [AF_INET as u64, 1, 0, 0, 0, 0])
                    .unwrap()
                    .0,
                SECCOMP_RET_KILL_PROCESS
            );
        }
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn seccomp_filter_installs_in_child_and_blocks_dangerous_syscalls_on_linux() {
        let mut pipe_fds = [-1i32; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::close(pipe_fds[0]) };
            let status = match apply_seccomp_filter_quiet(SeccompConfig::default()) {
                Ok(s) => s,
                Err(_) => unsafe { libc::_exit(10) },
            };
            // Allowed syscalls (getpid, write) continue working normally.
            let my_pid = unsafe { libc::getpid() };
            if my_pid <= 0 {
                unsafe { libc::_exit(11) };
            }
            let code: u8 = match status {
                SeccompStatus::Applied { .. } => 1,
                SeccompStatus::Unsupported(_) | SeccompStatus::NotApplicable => 2,
            };
            unsafe {
                libc::write(pipe_fds[1], (&code as *const u8).cast(), 1);
                libc::close(pipe_fds[1]);
            }
            if code == 1 {
                // Attempt an explicitly killed syscall (io_uring_setup); kernel must kill child with SIGSYS.
                unsafe {
                    libc::syscall(libc::SYS_io_uring_setup, 0usize, std::ptr::null_mut::<libc::c_void>());
                    libc::_exit(99);
                }
            }
            unsafe { libc::_exit(0) };
        }
        unsafe { libc::close(pipe_fds[1]) };
        let mut code = 0u8;
        let n = unsafe { libc::read(pipe_fds[0], (&mut code as *mut u8).cast(), 1) };
        unsafe { libc::close(pipe_fds[0]) };
        let mut wstatus = 0i32;
        unsafe { libc::waitpid(pid, &mut wstatus, 0) };
        assert_eq!(n, 1);
        if code == 1 {
            assert!(
                libc::WIFSIGNALED(wstatus) && libc::WTERMSIG(wstatus) == libc::SIGSYS,
                "expected child to be killed by SIGSYS on io_uring_setup, got status={wstatus}"
            );
        } else {
            assert_eq!(code, 2);
            assert!(libc::WIFEXITED(wstatus) && libc::WEXITSTATUS(wstatus) == 0);
        }
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn seccomp_allows_post_install_std_thread_spawn_and_denies_other_pid_affinity_with_enosys() {
        let mut pipe_fds = [-1i32; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::close(pipe_fds[0]) };
            let status = match apply_seccomp_filter_quiet(SeccompConfig::default()) {
                Ok(s) => s,
                Err(_) => unsafe { libc::_exit(10) },
            };
            // Spawning a named std::thread after seccomp(TSYNC) exercises glibc
            // pthread_getattr_np -> sched_getaffinity(worker_tid) -> ENOSYS fallback.
            let handle = match std::thread::Builder::new()
                .name("seccomp-worker".to_string())
                .spawn(|| {
                    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
                    let rc_self = unsafe {
                        libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set)
                    };
                    if rc_self != 0 {
                        return 21u8;
                    }
                    let rc_other = unsafe {
                        libc::syscall(
                            libc::SYS_sched_getaffinity,
                            1 as libc::c_long,
                            std::mem::size_of::<libc::cpu_set_t>(),
                            &mut set as *mut libc::cpu_set_t,
                        )
                    };
                    if rc_other == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOSYS)
                    {
                        0u8
                    } else {
                        22u8
                    }
                }) {
                Ok(h) => h,
                Err(_) => unsafe { libc::_exit(12) },
            };
            let thread_res = handle.join().unwrap_or(23);
            let out: [u8; 2] = [
                if matches!(status, SeccompStatus::Applied { .. }) {
                    1
                } else {
                    2
                },
                thread_res,
            ];
            unsafe {
                libc::write(pipe_fds[1], out.as_ptr().cast(), out.len());
                libc::close(pipe_fds[1]);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(pipe_fds[1]) };
        let mut out = [0u8; 2];
        let n = unsafe { libc::read(pipe_fds[0], out.as_mut_ptr().cast(), out.len()) };
        unsafe { libc::close(pipe_fds[0]) };
        let mut wstatus = 0i32;
        unsafe { libc::waitpid(pid, &mut wstatus, 0) };
        assert!(
            libc::WIFEXITED(wstatus) && libc::WEXITSTATUS(wstatus) == 0,
            "child exited abnormally: status={wstatus:#x}"
        );
        assert_eq!(n, 2);
        if out[0] == 1 {
            assert_eq!(
                out[1], 0,
                "post-seccomp thread spawn or other-pid sched_getaffinity ENOSYS check failed (code={})",
                out[1]
            );
        }
    }
}
