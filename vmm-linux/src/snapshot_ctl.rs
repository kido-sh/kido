use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
use crate::cli::CliConfig;

pub(crate) fn write_state(path: Option<&Path>, state: &str) {
    let Some(path) = path else {
        return;
    };
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&tmp)
    {
        if writeln!(f, "{state}").is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }
}


#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) fn raise_nofile_limit() {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
        #[cfg(target_os = "macos")]
        let targets: &[libc::rlim_t] = &[65_536, 10_240];
        #[cfg(not(target_os = "macos"))]
        let targets: &[libc::rlim_t] = &[131_072];

        for &target in targets {
            let desired = if rl.rlim_max == libc::RLIM_INFINITY {
                target
            } else {
                rl.rlim_max.min(target)
            };
            if desired <= rl.rlim_cur {
                break;
            }
            let mut next = rl;
            next.rlim_cur = desired;
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } == 0 {
                break;
            }
        }
    }
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub(crate) struct BlkShutdownGuard(pub(crate) Vec<std::sync::Arc<crate::virtio::blk::VirtioBlk>>);

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
impl BlkShutdownGuard {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn push(&mut self, blk: std::sync::Arc<crate::virtio::blk::VirtioBlk>) {
        self.0.push(blk);
    }

    pub(crate) fn shutdown_all(&mut self) {
        for blk in self.0.drain(..) {
            blk.shutdown();
        }
    }
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
impl Drop for BlkShutdownGuard {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

/// Computes the worker CPU affinity mask and idle-spin configuration for an attached
/// `VirtioBlk` device (root or `--extra-disk`).
///
/// Unencrypted Standard NVMe I/O benefits from staying off slow E-cores on heterogeneous
/// hosts; hardened or encrypted backends preserve the full host I/O pool so AES-256-XTS
/// does not serialize onto one core.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn resolve_blk_worker_config_and_pin(
    base_cfg: crate::virtio::blk::BlkWorkerConfig,
    has_ioevent: bool,
    isolation_hardened: bool,
    disk_encrypted: bool,
    cpu_topo: &crate::cpu_topology::HostCpuTopology,
    io_pin_cpus: &[usize],
) -> (crate::virtio::blk::BlkWorkerConfig, Vec<usize>) {
    let pin_cpus = if isolation_hardened || disk_encrypted {
        io_pin_cpus.to_vec()
    } else {
        cpu_topo.fast_io_subset(io_pin_cpus)
    };
    let worker_cfg = if has_ioevent {
        base_cfg.with_default_idle_spin_iters(crate::virtio::blk::BLK_IDLE_SPIN_ITERS)
    } else {
        base_cfg.with_default_idle_spin_iters(0)
    };
    (worker_cfg, pin_cpus)
}

/// Resolves the VMM main/I/O thread CPU affinity mask on heterogeneous hosts.
///
/// Unhardened workloads prefer any spare performance core(s) inside `io_pin_cpus` (for
/// example reserved CPU 0 on SoCs where CPU 0 is a performance core). When `io_pin_cpus`
/// contains only efficiency cores (for example big.LITTLE SoCs where CPU 0 is an
/// efficiency core) and pinned `guest_vcpu_cpus` leave a performance core unused (and not
/// reserved in `excluded_cpus`, such as explicit `--gpu-pin-cpus`), selects the
/// lowest-ranked unused performance core so `VirtioBlk`, `vhost-vsock`, `NetEngine`, and
/// snapshot restore stay off slow in-order efficiency cores without encroaching on guest
/// vCPUs or explicitly pinned worker cores. Hardened isolation keeps `io_pin_cpus` unchanged.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) fn resolve_main_io_pin_cpus(
    isolation_hardened: bool,
    cpu_topo: &crate::cpu_topology::HostCpuTopology,
    io_pin_cpus: &[usize],
    guest_vcpu_cpus: &[usize],
    excluded_cpus: &[usize],
) -> Vec<usize> {
    if isolation_hardened || !cpu_topo.is_heterogeneous() {
        return io_pin_cpus.to_vec();
    }
    let fast = cpu_topo.fast_io_subset(io_pin_cpus);
    if cpu_topo.count_classes(&fast).0 > 0 {
        return fast;
    }
    if !guest_vcpu_cpus.is_empty() {
        let perf_ranked = cpu_topo.performance_cpus_ranked();
        if let Some(&spare_pcore) = perf_ranked
            .iter()
            .rev()
            .find(|id| !guest_vcpu_cpus.contains(id) && !excluded_cpus.contains(id))
        {
            return vec![spare_pcore];
        }
    }
    io_pin_cpus.to_vec()
}

/// Returns true when snapshot restore setup should temporarily pin the main thread to host
/// performance cores before final host I/O affinity is applied. Disabled under hardened
/// isolation, homogeneous CPUs, or explicit `--pin-cpus` / `--pin-cpus none` policies.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) fn should_pin_restore_setup_to_perf_cores(
    is_restore: bool,
    isolation_hardened: bool,
    is_heterogeneous: bool,
    pin_cpus_spec: Option<&str>,
) -> bool {
    if !is_restore || isolation_hardened || !is_heterogeneous {
        return false;
    }
    !matches!(
        pin_cpus_spec.and_then(|s| crate::cpu_topology::PinPolicy::parse(s).ok()),
        Some(
            crate::cpu_topology::PinPolicy::Explicit(_)
                | crate::cpu_topology::PinPolicy::None
        )
    )
}

/// Resolves the ARM64 PCIe MSI-X controller mode on cold boot or snapshot restore.
///
/// - Guests requesting fixed GICv2m always use the GICv2m MSI frame (`Arm64MsiMode::Gicv2m`).
/// - Standard Linux ARM64 cold boots enable `Gicv3Its` on GICv3 when KVM ITS is active
///   and `Gicv2m` on GICv2 (falling back to `None` if a GICv3 host lacks ITS).
/// - Standard Linux ARM64 restores match the snapshot's saved `PCI_MSIX` / `VGIC_ITS`
///   state so legacy INTx snapshots restore cleanly and MSI-X/ITS snapshots fail closed
///   when the target host lacks matching support.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) fn resolve_arm64_msi_mode(
    force_gicv2m: bool,
    gic_version: crate::boot::GicVersion,
    has_gicv3_its: bool,
    snap_state: Option<(bool, bool)>,
) -> Result<crate::boot::Arm64MsiMode, String> {
    use crate::boot::{Arm64MsiMode, GicVersion};
    if force_gicv2m {
        return Ok(Arm64MsiMode::Gicv2m);
    }
    match snap_state {
        None => match gic_version {
            GicVersion::V2 => Ok(Arm64MsiMode::Gicv2m),
            GicVersion::V3 => {
                if has_gicv3_its {
                    Ok(Arm64MsiMode::Gicv3Its)
                } else {
                    Ok(Arm64MsiMode::None)
                }
            }
        },
        Some((snap_has_msix, snap_has_its)) => {
            if snap_has_its {
                if gic_version != GicVersion::V3 || !has_gicv3_its {
                    return Err(
                        "snapshot requires GICv3 ITS for PCIe MSI-X, but host KVM ITS is unavailable"
                            .to_string(),
                    );
                }
                if !snap_has_msix {
                    return Err(
                        "snapshot contains VGIC_ITS state without PCI_MSIX state".to_string(),
                    );
                }
                Ok(Arm64MsiMode::Gicv3Its)
            } else if snap_has_msix {
                if gic_version != GicVersion::V2 {
                    return Err(
                        "GICv3 snapshot contains PCI_MSIX state without VGIC_ITS state"
                            .to_string(),
                    );
                }
                Ok(Arm64MsiMode::Gicv2m)
            } else {
                Ok(Arm64MsiMode::None)
            }
        }
    }
}

/// Resolves whether x86_64 PCIe devices should advertise MSI-X on cold boot or restore.
///
/// Cold boots enable MSI-X whenever host KVM advertises `KVM_CAP_SIGNAL_MSI`.
/// Restores match the snapshot's saved `PCI_MSIX` presence so legacy INTx snapshots
/// restore cleanly and MSI-X snapshots fail closed if the target host lacks `KVM_CAP_SIGNAL_MSI`.
#[cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]
pub(crate) fn resolve_x86_msix_enabled(
    snap_has_msix: Option<bool>,
    supports_signal_msi: bool,
) -> Result<bool, String> {
    match snap_has_msix {
        None => Ok(supports_signal_msi),
        Some(true) if supports_signal_msi => Ok(true),
        Some(true) => Err(
            "snapshot requires PCIe MSI-X, but host KVM does not support KVM_CAP_SIGNAL_MSI"
                .to_string(),
        ),
        Some(false) => Ok(false),
    }
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) struct FsShutdownGuard(pub(crate) Option<std::sync::Arc<crate::virtio::fs::VirtioFs>>);

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
impl Drop for FsShutdownGuard {
    fn drop(&mut self) {
        if let Some(fs) = self.0.take() {
            fs.shutdown();
        }
    }
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) fn open_root_disk(cfg: &CliConfig, disk_idx: usize) -> Result<Option<std::sync::Arc<crate::virtio::blk::VirtioBlk>>, String> {
    use crate::virtio::blk::VirtioBlk;
    use crate::virtio::cow::{DiskMode, MemCowConfig};
    use crate::virtio::cow3::read_strict_key_file;

    let strict_key = cfg
        .disk_key_file
        .as_deref()
        .map(read_strict_key_file)
        .transpose()?;
    let resolved_mode = cfg.disk_mode.resolve(cfg.auto_remove);

    if let Some(ref arena_dir) = cfg.disk_cow3_arena {
        let base_path = cfg
            .root_disk_base
            .as_ref()
            .ok_or_else(|| "--disk-cow3-arena requires --disk-base".to_string())?;
        let ephemeral_overlay = resolved_mode == DiskMode::Ephemeral;
        let spill_dir = std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir());
        let tip_file = if ephemeral_overlay {
            None
        } else {
            cfg.disk_cow3_tip_file.clone()
        };
        let mut c3_patch = cfg.disk_cow3_patch.clone().unwrap_or_default();
        if cfg.disk_ram_budget_explicit {
            c3_patch.ram_budget = Some(cfg.disk_ram_budget);
        }
        if cfg.disk_quota_explicit {
            c3_patch.disk_quota = Some(cfg.disk_quota);
        }
        if cfg.isolation.is_hardened() {
            c3_patch.isolation = Some(match c3_patch.isolation {
                Some(prev) => prev.max(cfg.isolation),
                None => cfg.isolation,
            });
        }
        let patch_opt = (!c3_patch.is_empty()).then_some(&c3_patch);
        let blk = VirtioBlk::open_cow3_shared(
            arena_dir,
            base_path,
            cfg.disk_cow3_snap,
            patch_opt,
            false,
            ephemeral_overlay,
            cfg.disk_sync,
            cfg.disk_sync_explicit,
            cfg.isolation,
            strict_key,
            spill_dir,
            tip_file,
            disk_idx,
        )?;
        return Ok(Some(std::sync::Arc::new(blk)));
    }

    if resolved_mode == DiskMode::Ephemeral {
        let base_path = cfg
            .root_disk_base
            .as_ref()
            .or(cfg.root_disk.as_ref())
            .ok_or_else(|| "ephemeral disk mode requires --disk-base or --disk".to_string())?;
        let spill_dir = std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir());
        let blk = VirtioBlk::open_ephemeral(
            base_path,
            &cfg.disk_layers,
            false,
            cfg.disk_sync,
            MemCowConfig {
                ram_budget: cfg.disk_ram_budget,
                disk_quota: cfg.disk_quota,
                isolation: cfg.isolation,
                spill_dir,
            },
            disk_idx,
        )?;
        return Ok(Some(std::sync::Arc::new(blk)));
    }

    let Some(ref root_path) = cfg.root_disk else {
        return Ok(None);
    };
    let blk = if cfg.root_disk_base.is_some()
        || cfg.cow_store.is_some()
        || !cfg.disk_layers.is_empty()
    {
        let mut c3_patch = cfg.disk_cow3_patch.clone().unwrap_or_default();
        if cfg.disk_ram_budget_explicit {
            c3_patch.ram_budget = Some(cfg.disk_ram_budget);
        }
        if cfg.disk_quota_explicit {
            c3_patch.disk_quota = Some(cfg.disk_quota);
        }
        let patch_opt = (!c3_patch.is_empty()).then_some(&c3_patch);
        VirtioBlk::open_cow_with_cow3_options_and_key(
            cfg.root_disk_base.as_deref(),
            root_path,
            &cfg.disk_layers,
            cfg.cow_store.as_deref(),
            patch_opt,
            strict_key.as_ref(),
            false,
            cfg.disk_sync,
            cfg.disk_sync_explicit,
            cfg.isolation,
            disk_idx,
        )?
    } else {
        VirtioBlk::open(root_path, false, cfg.disk_sync, disk_idx)?
    };
    Ok(Some(std::sync::Arc::new(blk)))
}


const MAX_STARTUP_ERR_BYTES: usize = 3800;

pub(crate) fn take_passed_fd(fd: RawFd) -> std::os::unix::io::OwnedFd {
    use std::os::unix::io::FromRawFd;
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        } else {
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        std::os::unix::io::OwnedFd::from_raw_fd(fd)
    }
}

pub(crate) const MAX_CONTROL_CMD_BYTES: usize = 16_384;

/// Takes ownership of a pre-connected `--control-fd` passed by the parent supervisor,
/// enforces `FD_CLOEXEC`, verifies it is an `AF_UNIX` `SOCK_STREAM` socket, and sets it
/// non-blocking for inclusion in the main control `poll(2)` loop.
pub(crate) fn take_control_fd_stream(
    fd: RawFd,
) -> Result<std::os::unix::net::UnixStream, String> {
    use std::os::unix::io::AsRawFd;
    let owned = take_passed_fd(fd);
    let raw = owned.as_raw_fd();
    let mut sock_type: libc::c_int = 0;
    let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast::<libc::c_void>(),
            &mut opt_len,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("--control-fd {fd} is not a valid socket: {err}"));
    }
    if sock_type != libc::SOCK_STREAM {
        return Err(format!(
            "--control-fd {fd} must be SOCK_STREAM (got type={sock_type})"
        ));
    }
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let name_rc = unsafe {
        libc::getsockname(
            raw,
            (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
            &mut addr_len,
        )
    };
    if name_rc != 0 || storage.ss_family as libc::c_int != libc::AF_UNIX {
        return Err(format!("--control-fd {fd} must be an AF_UNIX socket"));
    }
    let stream = std::os::unix::net::UnixStream::from(owned);
    stream
        .set_nonblocking(true)
        .map_err(|e| format!("set --control-fd {fd} nonblocking: {e}"))?;
    Ok(stream)
}

pub(crate) fn resolve_control_peer_pid_with_ppid(
    explicit: Option<u32>,
    ppid: libc::pid_t,
    hardened: bool,
    uses_control_sock: bool,
) -> Result<Option<libc::pid_t>, String> {
    if !uses_control_sock {
        return Ok(None);
    }
    if let Some(pid) = explicit {
        return i32::try_from(pid)
            .ok()
            .filter(|&p| p > 0)
            .map(Some)
            .ok_or_else(|| format!("invalid --control-peer-pid {pid} (must be 1..={})", i32::MAX));
    }
    if !hardened {
        // Under standard isolation, detached CLI invocations (such as `kido run -d`) exit
        // after startup while later same-UID CLI commands (`snapshot`, `fork`, `rollback`)
        // connect to the 0600 control.sock. Same-UID + positive-PID SO_PEERCRED checks still
        // apply, and explicit --control-peer-pid above is always honored.
        return Ok(None);
    }
    if ppid > 1 {
        return Ok(Some(ppid));
    }
    Err(
        "refusing to bind --control-sock without peer PID pinning under hardened isolation when parent PID <= 1; pass --control-peer-pid <pid> or --control-fd <fd>"
            .to_string(),
    )
}

/// Resolves the expected peer PID for `control.sock` connections: always honors an explicit
/// `--control-peer-pid`, and under hardened isolation (`tenant` or `strict`) pins to `getppid()`
/// (failing closed if `getppid() <= 1`). Under `standard` isolation without `--control-peer-pid`,
/// returns `None` so later same-UID CLI commands can control a detached VM.
pub(crate) fn resolve_control_peer_pid(
    explicit: Option<u32>,
    hardened: bool,
    uses_control_sock: bool,
) -> Result<Option<libc::pid_t>, String> {
    let ppid = unsafe { libc::getppid() };
    resolve_control_peer_pid_with_ppid(explicit, ppid, hardened, uses_control_sock)
}

/// Verifies `control.sock` peer credentials: effective UID MUST equal `geteuid()`, peer PID
/// MUST be strictly positive (`> 0`, rejecting cross-PID-namespace peers), and when
/// `expected_pid` is `Some(pid)`, peer PID MUST strictly equal `pid`.
pub(crate) fn check_control_peer_cred(
    stream: &std::os::unix::net::UnixStream,
    expected_pid: Option<libc::pid_t>,
) -> bool {
    use std::os::unix::io::AsRawFd;
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0
            || len as usize != std::mem::size_of::<libc::ucred>()
            || cred.uid != unsafe { libc::geteuid() }
            || cred.pid <= 0
        {
            return false;
        }
        if let Some(pid) = expected_pid {
            return cred.pid == pid;
        }
        true
    }
    #[cfg(target_os = "macos")]
    {
        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 0x002;
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) } != 0 {
            return false;
        }
        if euid != unsafe { libc::geteuid() } {
            return false;
        }
        let mut peer_pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                SOL_LOCAL,
                LOCAL_PEERPID,
                (&mut peer_pid as *mut libc::pid_t).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of::<libc::pid_t>() || peer_pid <= 0 {
            return false;
        }
        if let Some(pid) = expected_pid {
            return peer_pid == pid;
        }
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (stream, expected_pid);
        false
    }
}

pub(crate) enum ControlFdLine {
    Command(String),
    Invalid,
    TooLong,
}

/// Persistent line-framed RPC reader/writer over a pre-connected `--control-fd` `socketpair`.
pub(crate) struct ControlFdChannel {
    stream: std::os::unix::net::UnixStream,
    buf: Vec<u8>,
}

impl ControlFdChannel {
    pub(crate) fn new(stream: std::os::unix::net::UnixStream) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(256),
        }
    }

    pub(crate) fn as_raw_fd(&self) -> RawFd {
        use std::os::unix::io::AsRawFd;
        self.stream.as_raw_fd()
    }

    pub(crate) fn drain_lines(&mut self) -> (Vec<ControlFdLine>, bool) {
        use std::io::Read;
        let mut out = Vec::new();
        let mut eof = false;
        let mut tmp = [0u8; 4096];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    if self.buf.len() > MAX_CONTROL_CMD_BYTES * 2 {
                        out.push(ControlFdLine::TooLong);
                        self.buf.clear();
                        return (out, true);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    eof = true;
                    break;
                }
            }
        }
        while let Some(nl) = self.buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.buf.drain(..=nl).collect();
            if line_bytes.len() > MAX_CONTROL_CMD_BYTES {
                out.push(ControlFdLine::TooLong);
            } else if line_bytes.contains(&0) {
                out.push(ControlFdLine::Invalid);
            } else if let Ok(s) = String::from_utf8(line_bytes) {
                out.push(ControlFdLine::Command(s));
            } else {
                out.push(ControlFdLine::Invalid);
            }
        }
        if self.buf.len() >= MAX_CONTROL_CMD_BYTES {
            out.push(ControlFdLine::TooLong);
            self.buf.clear();
            eof = true;
        } else if eof && !self.buf.is_empty() {
            let tail = std::mem::take(&mut self.buf);
            if tail.contains(&0) {
                out.push(ControlFdLine::Invalid);
            } else if let Ok(s) = String::from_utf8(tail) {
                out.push(ControlFdLine::Command(s));
            } else {
                out.push(ControlFdLine::Invalid);
            }
        }
        (out, eof)
    }

    pub(crate) fn write_reply(&mut self, reply: &[u8], timeout: Duration) -> bool {
        let _ = self.stream.set_nonblocking(false);
        let _ = self.stream.set_write_timeout(Some(timeout));
        let ok = self.stream.write_all(reply).is_ok() && self.stream.flush().is_ok();
        let _ = self.stream.set_nonblocking(true);
        ok
    }
}

pub(crate) fn report_startup_err(
    ready_fd: &mut Option<std::os::unix::io::OwnedFd>,
    state_file: Option<&Path>,
    msg: String,
) -> String {
    // Write terminal state BEFORE signaling ready_fd so a parent retrying or
    // falling back in the same container directory cannot race with this write.
    write_state(state_file, "error");
    if let Some(fd) = ready_fd.take() {
        let mut sanitized = msg.replace(['\r', '\n'], " ");
        if sanitized.len() > MAX_STARTUP_ERR_BYTES {
            let mut cut = MAX_STARTUP_ERR_BYTES;
            while cut > 0 && !sanitized.is_char_boundary(cut) {
                cut -= 1;
            }
            sanitized.truncate(cut);
            sanitized.push_str("...");
        }
        crate::slot::signal_ready_fd(Some(fd), &format!("ERR {sanitized}\n"));
    }
    msg
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_snapshot_artifacts<F>(
    dir: &Path,
    mem: &crate::memory::GuestMemory,
    known_parent_ram: Option<&(PathBuf, Option<crate::memory::FileIdentity>)>,
    explicit_parent: Option<&Path>,
    durable: bool,
    metal: Option<&std::sync::Arc<crate::virtio::metal::VirtioMetal>>,
    root_blk: Option<&std::sync::Arc<crate::virtio::blk::VirtioBlk>>,
    write_state_file: F,
) -> Result<(), String>
where
    F: FnOnce(&Path, u64) -> Result<(), String>,
{
    use crate::memory::RAM_WEAVE_FILE_NAME;
    use crate::snapshot::{
        HotSet, DEFAULT_HOTSET_MAX_BYTES, HOTSET_FILE_NAME, MAX_HOTSET_EXTENTS, RAM_FILE_NAME,
        STATE_FILE_NAME,
    };
    use crate::virtio::metal::{KMST_BAR4_FILE_NAME, KMST_FILE_NAME};

    let ram_path = dir.join(RAM_FILE_NAME);
    let ram_weave_path = dir.join(RAM_WEAVE_FILE_NAME);
    let state_path = dir.join(STATE_FILE_NAME);
    let hotset_path = dir.join(HOTSET_FILE_NAME);
    let kmst_path = dir.join(KMST_FILE_NAME);
    let kmst_bar4_path = dir.join(KMST_BAR4_FILE_NAME);
    let cow3_snap_path = dir.join("cow3.snap");
    let disk_cow_path = dir.join("disk.cow");

    // Pre-check GPU checkpoint eligibility BEFORE writing ram.bin so non-checkpointable
    // state (e.g. active guest-dmabuf buffers) fails immediately with zero RAM-save pause.
    if let Some(metal) = metal {
        metal
            .can_checkpoint()
            .map_err(|e| format!("checkpoint live GPU state: {e}"))?;
    }

    let hot_extents = mem.collect_hot_extents(DEFAULT_HOTSET_MAX_BYTES, MAX_HOTSET_EXTENTS);
    let parent_ref = match explicit_parent {
        Some(p) => {
            let id = known_parent_ram
                .filter(|(known, _)| known.as_path() == p)
                .and_then(|(_, id)| *id);
            Some((p, id))
        }
        None => known_parent_ram.map(|(p, id)| (p.as_path(), *id)),
    };
    let nonzero_pages = mem.save_snapshot_ram_with_sync(&ram_path, parent_ref, durable)?;

    if !hot_extents.is_empty() {
        let hotset = HotSet {
            extents: hot_extents,
        };
        if let Err(e) = hotset.write_to_file_with_sync(&hotset_path, durable) {
            let _ = fs::remove_file(&ram_path);
            let _ = fs::remove_file(&ram_weave_path);
            return Err(e);
        }
    } else if let Err(e) = fs::remove_file(&hotset_path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            let _ = fs::remove_file(&ram_path);
            let _ = fs::remove_file(&ram_weave_path);
            return Err(format!("remove stale {}: {e}", hotset_path.display()));
        }
    }

    let mut wrote_gpu_ckpt = false;
    if let Some(metal) = metal {
        match metal.checkpoint_to_dir(dir, durable) {
            Ok(wrote) => wrote_gpu_ckpt = wrote,
            Err(e) => {
                let _ = fs::remove_file(&ram_path);
                let _ = fs::remove_file(&ram_weave_path);
                let _ = fs::remove_file(&hotset_path);
                let _ = fs::remove_file(&kmst_path);
                let _ = fs::remove_file(&kmst_bar4_path);
                return Err(format!("checkpoint live GPU state: {e}"));
            }
        }
    }
    if !wrote_gpu_ckpt {
        // Prevent a dormant or GPU-less snapshot from inheriting stale GPU files in dir.
        let _ = fs::remove_file(&kmst_path);
        let _ = fs::remove_file(&kmst_bar4_path);
    }

    let mut committed_cow3_snap: Option<u64> = None;
    if let Some(blk) = root_blk {
        if blk.is_cow3() {
            match blk.commit_cow3_snapshot_to_file(&cow3_snap_path) {
                Ok(snap_id) => committed_cow3_snap = Some(snap_id),
                Err(e) => {
                    let _ = fs::remove_file(&ram_path);
                    let _ = fs::remove_file(&ram_weave_path);
                    let _ = fs::remove_file(&hotset_path);
                    let _ = fs::remove_file(&kmst_path);
                    let _ = fs::remove_file(&kmst_bar4_path);
                    return Err(format!("commit KIDOCOW3 root disk snapshot: {e}"));
                }
            }
        } else if blk.is_ephemeral() {
            if let Err(e) = blk.promote_to_cow2(&disk_cow_path) {
                let _ = fs::remove_file(&ram_path);
                let _ = fs::remove_file(&ram_weave_path);
                let _ = fs::remove_file(&hotset_path);
                let _ = fs::remove_file(&kmst_path);
                let _ = fs::remove_file(&kmst_bar4_path);
                return Err(format!("promote ephemeral root disk: {e}"));
            }
        }
    }

    if let Err(e) = write_state_file(&state_path, nonzero_pages) {
        let _ = fs::remove_file(&ram_path);
        let _ = fs::remove_file(&ram_weave_path);
        let _ = fs::remove_file(&hotset_path);
        let _ = fs::remove_file(&disk_cow_path);
        let _ = fs::remove_file(&cow3_snap_path);
        if let (Some(snap_id), Some(blk)) = (committed_cow3_snap, root_blk) {
            let _ = blk.delete_cow3_snapshot(snap_id);
        }
        let _ = fs::remove_file(&kmst_path);
        let _ = fs::remove_file(&kmst_bar4_path);
        return Err(e);
    }
    Ok(())
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) fn promote_root_disk(
    root_blk: Option<&std::sync::Arc<crate::virtio::blk::VirtioBlk>>,
    dst_str: &str,
    is_paused: bool,
) -> Result<(), String> {
    if !is_paused {
        return Err("VM must be paused before PROMOTE_DISK".to_string());
    }
    let Some(blk) = root_blk else {
        return Err("VM has no root disk attached".to_string());
    };
    blk.handle_promote_disk_cmd(dst_str)
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) fn format_control_err(err: impl std::fmt::Display) -> String {
    format!("ERR {}\n", err.to_string().replace(['\r', '\n'], " "))
}

/// Authenticates a newly accepted control socket client, configures 5s read/write
/// timeouts, and reads a single NUL- and length-validated command line.
#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) fn read_control_client_line(
    stream: &std::os::unix::net::UnixStream,
    expected_peer_pid: Option<libc::pid_t>,
) -> Option<ControlFdLine> {
    use std::io::{BufRead, BufReader, Read};
    if !check_control_peer_cred(stream, expected_peer_pid) {
        return None;
    }
    // macOS/BSD accept() inherits O_NONBLOCK from the non-blocking UnixListener.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let reader_stream = stream.try_clone().ok()?;
    let mut reader = BufReader::new(Read::take(reader_stream, MAX_CONTROL_CMD_BYTES as u64));
    let mut line = String::new();
    let n = reader.read_line(&mut line).ok()?;
    if n == 0 {
        return None;
    }
    if line.contains('\0') {
        Some(ControlFdLine::Invalid)
    } else if n >= MAX_CONTROL_CMD_BYTES && !line.ends_with('\n') {
        Some(ControlFdLine::TooLong)
    } else {
        Some(ControlFdLine::Command(line))
    }
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) struct CoreControlHandlers<'a> {
    pub(crate) do_pause: &'a dyn Fn(&mut bool, &mut crate::metrics::VmRuntimeClock),
    pub(crate) do_resume: &'a dyn Fn(&mut bool, &mut crate::metrics::VmRuntimeClock),
    pub(crate) do_snapshot: &'a dyn Fn(&str, bool, bool) -> Result<(), String>,
    pub(crate) allow_snapshot_fast: bool,
    pub(crate) do_promote_disk: &'a dyn Fn(&str, bool) -> Result<(), String>,
    pub(crate) do_metrics: &'a dyn Fn(&crate::metrics::VmRuntimeClock) -> String,
    pub(crate) metal: Option<&'a std::sync::Arc<crate::virtio::metal::VirtioMetal>>,
    pub(crate) cold_only_reason: Option<&'static str>,
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) fn is_cold_only_blocked_control_cmd(trimmed: &str) -> bool {
    trimmed == "SNAPSHOT_STATS"
        || trimmed.starts_with("SNAPSHOT ")
        || trimmed.starts_with("SNAPSHOT_FAST ")
        || trimmed.starts_with("SNAPSHOT_TIMED ")
        || trimmed.starts_with("SNAPSHOT_FAST_TIMED ")
        || trimmed.starts_with("PROMOTE_DISK ")
        || trimmed.starts_with("COW3_EXPORT_DELTA ")
        || trimmed == "MIGRATE_PRECOPY_START"
        || trimmed.starts_with("MIGRATE_PRECOPY_START ")
        || trimmed.starts_with("MIGRATE_PRECOPY_ROUND ")
        || trimmed == "MIGRATE_PRECOPY_ABORT"
        || trimmed.starts_with("MIGRATE_FINALIZE ")
        || trimmed == "RAID1_EPOCH_START"
        || trimmed.starts_with("RAID1_EPOCH_START ")
        || trimmed.starts_with("RAID1_EPOCH_CAPTURE ")
        || trimmed == "RAID1_EPOCH_STOP"
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) fn try_dispatch_core_control_command(
    trimmed: &str,
    is_paused: &mut bool,
    vm_clock: &mut crate::metrics::VmRuntimeClock,
    h: &CoreControlHandlers<'_>,
) -> Option<String> {
    if let Some(reason) = h.cold_only_reason {
        if is_cold_only_blocked_control_cmd(trimmed) {
            return Some(format_control_err(reason));
        }
    }
    if trimmed == "PAUSE" {
        (h.do_pause)(is_paused, vm_clock);
        Some(if *is_paused {
            "OK\n".to_string()
        } else {
            "ERR failed to pause VM\n".to_string()
        })
    } else if trimmed == "RESUME" {
        (h.do_resume)(is_paused, vm_clock);
        Some("OK\n".to_string())
    } else if trimmed == "STATUS" {
        Some(if *is_paused {
            "OK paused\n".to_string()
        } else {
            "OK running\n".to_string()
        })
    } else if trimmed == "METRICS" {
        Some(format!("OK {}\n", (h.do_metrics)(vm_clock)))
    } else if trimmed == "CAPS" {
        Some(format!("OK {}\n", crate::capabilities::cached().to_json()))
    } else if trimmed == "SNAPSHOT_STATS" {
        Some(format!("OK {}\n", vm_clock.format_snapshot_stats_json()))
    } else if let Some((dir, durable, timed)) = trimmed
        .strip_prefix("SNAPSHOT ")
        .map(|d| (d, true, false))
        .or_else(|| {
            trimmed
                .strip_prefix("SNAPSHOT_FAST ")
                .filter(|_| h.allow_snapshot_fast)
                .map(|d| (d, false, false))
        })
        .or_else(|| trimmed.strip_prefix("SNAPSHOT_TIMED ").map(|d| (d, true, true)))
        .or_else(|| {
            trimmed
                .strip_prefix("SNAPSHOT_FAST_TIMED ")
                .filter(|_| h.allow_snapshot_fast)
                .map(|d| (d, false, true))
        })
    {
        let t0 = crate::metrics::monotonic_boottime_ns();
        Some(match (h.do_snapshot)(dir, *is_paused, durable) {
            Ok(()) => {
                let t1 = crate::metrics::monotonic_boottime_ns();
                let s = vm_clock.record_snapshot_at(t0, t1, durable);
                if timed {
                    format!(
                        "OK pause_us={} total_us={} durable={}\n",
                        s.pause_us, s.total_us, s.durable
                    )
                } else {
                    "OK\n".to_string()
                }
            }
            Err(e) => format_control_err(e),
        })
    } else if let Some(dst) = trimmed.strip_prefix("PROMOTE_DISK ") {
        Some(match (h.do_promote_disk)(dst, *is_paused) {
            Ok(()) => "OK\n".to_string(),
            Err(e) => format_control_err(e),
        })
    } else if trimmed == "GPU_LS" {
        Some(match h.metal {
            Some(m) => format!("OK {}\n", m.list_slots_json()),
            None => "OK []\n".to_string(),
        })
    } else {
        None
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_startup_err_writes_sanitized_err_and_state() {
        use std::io::Read;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let mut reader = unsafe { fs::File::from_raw_fd(fds[0]) };
        let passed = take_passed_fd(fds[1]);
        let fd_flags = unsafe { libc::fcntl(passed.as_raw_fd(), libc::F_GETFD) };
        assert!(fd_flags >= 0 && (fd_flags & libc::FD_CLOEXEC) != 0);
        let mut ready_fd = Some(passed);

        let state_path = std::env::temp_dir().join(format!(
            "kido-vmm-startup-err-test-{}.state",
            std::process::id()
        ));
        let _ = fs::remove_file(&state_path);

        let returned = report_startup_err(
            &mut ready_fd,
            Some(&state_path),
            "bind tcp forward 127.0.0.1:41234 -> 1023:\nAddress already in use\r".to_string(),
        );
        assert!(ready_fd.is_none());
        assert!(returned.contains("Address already in use"));

        let mut buf = String::new();
        reader.read_to_string(&mut buf).unwrap();
        assert_eq!(
            buf,
            "ERR bind tcp forward 127.0.0.1:41234 -> 1023: Address already in use \n"
        );
        assert_eq!(fs::read_to_string(&state_path).unwrap(), "error\n");
        let _ = fs::remove_file(&state_path);

        // Oversized multi-byte UTF-8 message must truncate safely within PIPE_BUF / 4096B reader cap.
        let mut fds2 = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds2.as_mut_ptr()) }, 0);
        let mut reader2 = unsafe { fs::File::from_raw_fd(fds2[0]) };
        let mut ready_fd2 = Some(take_passed_fd(fds2[1]));
        let huge = "e".repeat(3799) + "\u{3042}".repeat(500).as_str();
        let _ = report_startup_err(&mut ready_fd2, None, huge);
        let mut buf2 = String::new();
        reader2.read_to_string(&mut buf2).unwrap();
        assert!(buf2.starts_with("ERR "));
        assert!(buf2.ends_with("...\n"));
        assert!(buf2.len() <= 4096);
    }

    #[cfg(any(
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
        all(target_os = "macos", target_arch = "aarch64"),
    ))]
    #[test]
    fn persist_snapshot_artifacts_rollback_removes_ram_weave() {
        use crate::virtio::cow::IsolationProfile;
        use crate::memory::{GuestMemory, MemoryMappingOptions, RAM_BASE, RAM_WEAVE_FILE_NAME};
        use crate::snapshot::{RAM_FILE_NAME, STATE_FILE_NAME};

        let base_dir = std::env::temp_dir().join(format!(
            "kido-snap-rollback-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let s1_dir = base_dir.join("s1");
        let s2_dir = base_dir.join("s2");
        fs::create_dir_all(&s1_dir).unwrap();
        fs::create_dir_all(&s2_dir).unwrap();

        // Create a 16 MiB parent snapshot with non-zero data so incremental save emits ram.weave.
        let ram_len = 16 * 1024 * 1024;
        let mem1 = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
        mem1.write_slice(RAM_BASE, &vec![0x5Au8; 8 * 1024 * 1024]).unwrap();
        let s1_ram = s1_dir.join(RAM_FILE_NAME);
        mem1.save_sparse_with_sync(&s1_ram, false).unwrap();

        // Restore into mem2 (backed by s1_ram) and touch only the first 4 KiB.
        let opts = MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard);
        let mem2 = GuestMemory::map_private_file_with_options(RAM_BASE, &s1_ram, ram_len, opts)
            .unwrap();
        mem2.write_slice(RAM_BASE, &[0xA5u8; 4096]).unwrap();

        // Failing write_state_file must roll back BOTH ram.bin and ram.weave.
        let mut saw_weave_before_rollback = false;
        let err = persist_snapshot_artifacts(
            &s2_dir,
            &mem2,
            Some(&(s1_ram.clone(), None)),
            None,
            false,
            None,
            None,
            |_state_path, _nz| {
                if s2_dir.join(RAM_WEAVE_FILE_NAME).exists() {
                    saw_weave_before_rollback = true;
                } else {
                    // On non-reflink filesystems (e.g., Linux tmpfs), plant a weave file
                    // to verify the rollback path unconditionally removes ram.weave.
                    fs::write(s2_dir.join(RAM_WEAVE_FILE_NAME), b"stale-weave").unwrap();
                    saw_weave_before_rollback = true;
                }
                Err("simulated state write failure".to_string())
            },
        )
        .unwrap_err();
        assert!(saw_weave_before_rollback);
        assert!(err.contains("simulated state write failure"));
        assert!(!s2_dir.join(RAM_FILE_NAME).exists());
        assert!(!s2_dir.join(RAM_WEAVE_FILE_NAME).exists());
        assert!(!s2_dir.join(STATE_FILE_NAME).exists());

        // Mutate a previously unmodified extent (> 2 MiB) and retry into the SAME directory.
        let mut_off = 4 * 1024 * 1024u64;
        mem2.write_slice(RAM_BASE + mut_off, &[0x3Cu8; 4096]).unwrap();
        persist_snapshot_artifacts(
            &s2_dir,
            &mem2,
            Some(&(s1_ram.clone(), None)),
            None,
            false,
            None,
            None,
            |state_path, _nz| fs::write(state_path, b"ok").map_err(|e| e.to_string()),
        )
        .unwrap();

        // Restoring s2_dir + applying ram.weave must preserve the updated bytes at mut_off.
        let restored = GuestMemory::map_private_file_with_options(
            RAM_BASE,
            &s2_dir.join(RAM_FILE_NAME),
            ram_len,
            opts,
        )
        .unwrap();
        restored
            .apply_ram_weave_for_ram_path(&s2_dir.join(RAM_FILE_NAME), opts)
            .unwrap();
        let mut check = [0u8; 4096];
        restored.read_slice(RAM_BASE + mut_off, &mut check).unwrap();
        assert_eq!(check, [0x3Cu8; 4096]);

        let _ = fs::remove_dir_all(&base_dir);
    }

    #[cfg(any(
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
        all(target_os = "macos", target_arch = "aarch64"),
    ))]
    #[test]
    fn control_dispatch_caps_and_snapshot_timing_telemetry() {
        let mut is_paused = false;
        let mut vm_clock = crate::metrics::VmRuntimeClock::new();
        let do_pause = |p: &mut bool, clk: &mut crate::metrics::VmRuntimeClock| {
            *p = true;
            clk.on_pause();
        };
        let do_resume = |p: &mut bool, clk: &mut crate::metrics::VmRuntimeClock| {
            *p = false;
            clk.on_resume();
        };
        let do_snapshot = |dir: &str, paused: bool, durable: bool| -> Result<(), String> {
            if !paused {
                return Err("VM must be paused".to_string());
            }
            if dir == "fail" {
                return Err("disk error".to_string());
            }
            if dir == "fast-only" && durable {
                return Err("expected fast".to_string());
            }
            Ok(())
        };
        let do_promote = |_: &str, _: bool| -> Result<(), String> { Ok(()) };
        let do_metrics = |_: &crate::metrics::VmRuntimeClock| -> String { "{}".to_string() };
        let handlers = CoreControlHandlers {
            do_pause: &do_pause,
            do_resume: &do_resume,
            do_snapshot: &do_snapshot,
            allow_snapshot_fast: true,
            do_promote_disk: &do_promote,
            do_metrics: &do_metrics,
            metal: None,
            cold_only_reason: None,
        };

        let cold_handlers = CoreControlHandlers {
            cold_only_reason: Some("--apple-vma2 supports cold single-node boot only in this build"),
            ..handlers
        };
        let want_err = "ERR --apple-vma2 supports cold single-node boot only in this build\n";
        for blocked in [
            "SNAPSHOT /tmp/s",
            "SNAPSHOT_FAST /tmp/s",
            "SNAPSHOT_TIMED /tmp/s",
            "SNAPSHOT_FAST_TIMED /tmp/s",
            "SNAPSHOT_STATS",
            "PROMOTE_DISK /tmp/d",
            "COW3_EXPORT_DELTA /tmp/delta",
            "MIGRATE_PRECOPY_START",
            "MIGRATE_PRECOPY_START max_rounds=4",
            "MIGRATE_PRECOPY_ROUND /tmp/r0",
            "MIGRATE_PRECOPY_ABORT",
            "MIGRATE_FINALIZE /tmp/m",
            "RAID1_EPOCH_START",
            "RAID1_EPOCH_START period=10",
            "RAID1_EPOCH_CAPTURE /tmp/e",
            "RAID1_EPOCH_STOP",
        ] {
            assert_eq!(
                try_dispatch_core_control_command(
                    blocked,
                    &mut is_paused,
                    &mut vm_clock,
                    &cold_handlers,
                )
                .as_deref(),
                Some(want_err),
                "expected cold-only rejection for {blocked}"
            );
        }
        assert_eq!(
            try_dispatch_core_control_command(
                "STATUS",
                &mut is_paused,
                &mut vm_clock,
                &cold_handlers,
            )
            .as_deref(),
            Some("OK running\n")
        );

        let caps = try_dispatch_core_control_command("CAPS", &mut is_paused, &mut vm_clock, &handlers)
            .expect("CAPS reply");
        assert!(caps.starts_with("OK {\"version\":") && caps.ends_with("}\n"));
        assert!(caps.contains("\"cow3\":true"));
        assert!(caps.contains("\"snapshot_stats\":true"));

        assert_eq!(
            try_dispatch_core_control_command("PAUSE", &mut is_paused, &mut vm_clock, &handlers)
                .as_deref(),
            Some("OK\n")
        );
        // Legacy SNAPSHOT and SNAPSHOT_FAST keep exact "OK\n" replies for backward compatibility.
        assert_eq!(
            try_dispatch_core_control_command(
                "SNAPSHOT /tmp/s1",
                &mut is_paused,
                &mut vm_clock,
                &handlers
            )
            .as_deref(),
            Some("OK\n")
        );
        assert_eq!(
            try_dispatch_core_control_command(
                "SNAPSHOT_FAST fast-only",
                &mut is_paused,
                &mut vm_clock,
                &handlers
            )
            .as_deref(),
            Some("OK\n")
        );
        let timed = try_dispatch_core_control_command(
            "SNAPSHOT_FAST_TIMED fast-only",
            &mut is_paused,
            &mut vm_clock,
            &handlers,
        )
        .expect("SNAPSHOT_FAST_TIMED reply");
        assert!(
            timed.starts_with("OK pause_us=")
                && timed.contains(" total_us=")
                && timed.ends_with(" durable=false\n"),
            "unexpected timed reply: {timed}"
        );
        let err_reply = try_dispatch_core_control_command(
            "SNAPSHOT_TIMED fail",
            &mut is_paused,
            &mut vm_clock,
            &handlers,
        )
        .expect("error reply");
        assert_eq!(err_reply, "ERR disk error\n");

        assert_eq!(
            try_dispatch_core_control_command("RESUME", &mut is_paused, &mut vm_clock, &handlers)
                .as_deref(),
            Some("OK\n")
        );
        let stats = try_dispatch_core_control_command(
            "SNAPSHOT_STATS",
            &mut is_paused,
            &mut vm_clock,
            &handlers,
        )
        .expect("SNAPSHOT_STATS reply");
        assert!(
            stats.starts_with("OK {\"count\":3,\"last_durable\":false,") && stats.ends_with("}\n"),
            "unexpected stats reply: {stats}"
        );
    }

    #[test]
    fn resolve_blk_worker_config_and_x86_msix_policies() {
        use crate::cpu_topology::{HostCpuInfo, HostCpuTopology};
        use crate::virtio::blk::{BlkWorkerConfig, BLK_IDLE_SPIN_ITERS};

        let topo = HostCpuTopology::from_cpus(vec![
            HostCpuInfo::online_cpu(0, None, Some(1024), Some(2_600_000)),
            HostCpuInfo::online_cpu(1, None, Some(512), Some(1_800_000)),
        ]);
        let base = BlkWorkerConfig::default();

        // Standard unencrypted disk with ioeventfd uses fast P-core subset and default spin budget.
        let (cfg_ioev, pin_std) =
            resolve_blk_worker_config_and_pin(base, true, false, false, &topo, &[0, 1]);
        assert_eq!(cfg_ioev.effective_idle_spin_iters(true), BLK_IDLE_SPIN_ITERS);
        assert_eq!(pin_std, vec![0]);

        // Encrypted or hardened disk retains full host I/O pool; missing ioeventfd disables spin.
        let (cfg_no_ioev, pin_enc) =
            resolve_blk_worker_config_and_pin(base, false, false, true, &topo, &[0, 1]);
        assert_eq!(cfg_no_ioev.effective_idle_spin_iters(false), 0);
        assert_eq!(pin_enc, vec![0, 1]);

        // x86_64 MSI-X resolution: cold boot follows host KVM capability, legacy INTx snapshots
        // keep INTx, and MSI-X snapshots fail closed when host lacks KVM_CAP_SIGNAL_MSI.
        assert_eq!(resolve_x86_msix_enabled(None, true), Ok(true));
        assert_eq!(resolve_x86_msix_enabled(None, false), Ok(false));
        assert_eq!(resolve_x86_msix_enabled(Some(false), true), Ok(false));
        assert_eq!(resolve_x86_msix_enabled(Some(true), true), Ok(true));
        assert!(resolve_x86_msix_enabled(Some(true), false).is_err());

        // ARM64 main/I/O thread placement keeps P-core subset (or spare unused P-core when
        // CPU 0 is an efficiency core) unless hardened, all P-cores are assigned to guest,
        // or the spare P-core is explicitly reserved in excluded_cpus (e.g. --gpu-pin-cpus).
        assert_eq!(
            resolve_main_io_pin_cpus(false, &topo, &[0, 1], &[], &[]),
            vec![0]
        );
        assert_eq!(
            resolve_main_io_pin_cpus(true, &topo, &[0, 1], &[], &[]),
            vec![0, 1]
        );
        let big_little = HostCpuTopology::from_cpus(vec![
            HostCpuInfo::online_cpu(0, None, Some(382), Some(1_958_000)),
            HostCpuInfo::online_cpu(1, None, Some(382), Some(1_958_000)),
            HostCpuInfo::online_cpu(4, None, Some(889), Some(2_400_000)),
            HostCpuInfo::online_cpu(5, None, Some(889), Some(2_400_000)),
            HostCpuInfo::online_cpu(6, None, Some(889), Some(2_400_000)),
            HostCpuInfo::online_cpu(7, None, Some(1024), Some(2_707_000)),
        ]);
        // Guest pinned to [7, 4, 5] leaves P-core 6 unused -> host I/O uses [6].
        assert_eq!(
            resolve_main_io_pin_cpus(false, &big_little, &[0, 1], &[7, 4, 5], &[]),
            vec![6]
        );
        // When P-core 6 is explicitly reserved in excluded_cpus (--gpu-pin-cpus 6),
        // spare-P-core fallback must not reclaim it.
        assert_eq!(
            resolve_main_io_pin_cpus(false, &big_little, &[0, 1], &[7, 4, 5], &[6]),
            vec![0, 1]
        );
        // Guest using all P-cores [7, 4, 5, 6] -> host I/O stays on [0, 1].
        assert_eq!(
            resolve_main_io_pin_cpus(false, &big_little, &[0, 1], &[7, 4, 5, 6], &[]),
            vec![0, 1]
        );
        // Hardened mode preserves full io_pin_cpus unchanged.
        assert_eq!(
            resolve_main_io_pin_cpus(true, &big_little, &[0, 1], &[7, 4, 5], &[]),
            vec![0, 1]
        );

        // Pre-restore P-core setup pinning skips hardened, homogeneous, Explicit, and None.
        assert!(should_pin_restore_setup_to_perf_cores(true, false, true, None));
        assert!(should_pin_restore_setup_to_perf_cores(true, false, true, Some("auto")));
        assert!(!should_pin_restore_setup_to_perf_cores(false, false, true, None));
        assert!(!should_pin_restore_setup_to_perf_cores(true, true, true, None));
        assert!(!should_pin_restore_setup_to_perf_cores(true, false, false, None));
        assert!(!should_pin_restore_setup_to_perf_cores(true, false, true, Some("none")));
        assert!(!should_pin_restore_setup_to_perf_cores(true, false, true, Some("4,5")));

        // ARM64 MSI-X controller mode resolution across cold boot and snapshot restore.
        use crate::boot::{Arm64MsiMode, GicVersion};
        assert_eq!(
            resolve_arm64_msi_mode(true, GicVersion::V3, true, None),
            Ok(Arm64MsiMode::Gicv2m)
        );
        assert_eq!(
            resolve_arm64_msi_mode(false, GicVersion::V2, false, None),
            Ok(Arm64MsiMode::Gicv2m)
        );
        assert_eq!(
            resolve_arm64_msi_mode(false, GicVersion::V3, true, None),
            Ok(Arm64MsiMode::Gicv3Its)
        );
        assert_eq!(
            resolve_arm64_msi_mode(false, GicVersion::V3, false, None),
            Ok(Arm64MsiMode::None)
        );
        assert_eq!(
            resolve_arm64_msi_mode(false, GicVersion::V3, true, Some((false, false))),
            Ok(Arm64MsiMode::None)
        );
        assert_eq!(
            resolve_arm64_msi_mode(false, GicVersion::V2, false, Some((true, false))),
            Ok(Arm64MsiMode::Gicv2m)
        );
        assert_eq!(
            resolve_arm64_msi_mode(false, GicVersion::V3, true, Some((true, true))),
            Ok(Arm64MsiMode::Gicv3Its)
        );
        assert!(resolve_arm64_msi_mode(false, GicVersion::V3, false, Some((true, true))).is_err());
        assert!(resolve_arm64_msi_mode(false, GicVersion::V3, true, Some((false, true))).is_err());
        // Standard GICv3 snapshot with PCI_MSIX but missing VGIC_ITS fails closed.
        assert!(resolve_arm64_msi_mode(false, GicVersion::V3, true, Some((true, false))).is_err());
        assert!(resolve_arm64_msi_mode(false, GicVersion::V3, false, Some((true, false))).is_err());
    }
}
