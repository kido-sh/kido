#[cfg(any(target_os = "linux", test))]
use std::ffi::CString;
#[cfg(any(target_os = "linux", test))]
use std::fs;
#[cfg(any(target_os = "linux", test))]
use std::io::{self, Write};
use std::net::Ipv4Addr;
#[cfg(any(target_os = "linux", test))]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;
#[cfg(any(target_os = "linux", test))]
use std::sync::atomic::{AtomicU64, Ordering};

pub const MIN_UNIX_TIME: i64 = 1_700_000_000;
pub const MAX_UNIX_TIME: i64 = 4_102_444_800;

#[cfg(target_os = "linux")]
const NIC_WAIT_MS: u64 = 3_000;
#[cfg(target_os = "linux")]
const NIC_POLL_MS: u64 = 20;
#[cfg(target_os = "linux")]
const REAP_GRACE_MS: u64 = 500;
#[cfg(target_os = "linux")]
const KILL_REAP_MS: u64 = 50;
#[cfg(target_os = "linux")]
const ARPHRD_ETHER: &str = "1";

#[cfg(target_os = "linux")]
const SIOC_GIF_FLAGS: libc::c_ulong = 0x8913;
#[cfg(target_os = "linux")]
const SIOC_SIF_FLAGS: libc::c_ulong = 0x8914;
#[cfg(target_os = "linux")]
const SIOC_SIF_ADDR: libc::c_ulong = 0x8916;
#[cfg(target_os = "linux")]
const SIOC_SIF_NETMASK: libc::c_ulong = 0x891c;
#[cfg(target_os = "linux")]
const SIOC_ADDRT: libc::c_ulong = 0x890b;

#[cfg(any(target_os = "linux", test))]
static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn is_kido_init_argv0(argv0: &str) -> bool {
    Path::new(argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "kido-init")
}

pub fn is_sane_unix_time(ts: i64) -> bool {
    (MIN_UNIX_TIME..=MAX_UNIX_TIME).contains(&ts)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_netmask(mask: &str) -> Ipv4Addr {
    mask.parse::<Ipv4Addr>()
        .unwrap_or(Ipv4Addr::new(255, 255, 255, 0))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn select_nic_candidate(names: &[String]) -> Option<&str> {
    if let Some(eth0) = names.iter().find(|n| n.as_str() == "eth0") {
        return Some(eth0.as_str());
    }
    let mut cands: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|&n| n != "lo" && !n.is_empty())
        .collect();
    cands.sort_unstable();
    cands.first().copied()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn should_write_hosts(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
        Ok(meta) if meta.file_type().is_symlink() => fs::metadata(path).is_err(),
        _ => false,
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn write_file_atomic_no_follow(path: &Path, content: &[u8]) -> io::Result<()> {
    write_file_atomic_no_follow_mode(path, content, 0o644)
}

#[cfg(any(target_os = "linux", test))]
fn write_file_atomic_no_follow_mode(
    path: &Path,
    content: &[u8],
    mode: libc::mode_t,
) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/"));
    let pid = std::process::id();
    let mut last_err = None;
    for _ in 0..16 {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path: PathBuf = dir.join(format!(".kido-init.{pid}.{seq}.tmp"));
        let Ok(c_tmp) = CString::new(tmp_path.as_os_str().as_encoded_bytes()) else {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        };
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let raw_fd = unsafe { libc::open(c_tmp.as_ptr(), flags, 0o600 as libc::c_uint) };
        if raw_fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EEXIST) {
                last_err = Some(err);
                continue;
            }
            return Err(err);
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let mut file = fs::File::from(owned);
        if let Err(err) = file.write_all(content) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
            let err = io::Error::last_os_error();
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        drop(file);
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        return Ok(());
    }
    Err(last_err.unwrap_or_else(|| io::Error::from_raw_os_error(libc::EEXIST)))
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_distinct_device(target_dev: u64, parent_dev: u64) -> bool {
    target_dev != parent_dev
}

/// Returns `Ok(true)` only when `path` is a real directory (not a symlink) whose
/// `st_dev` differs from `parent`, indicating a pre-existing mountpoint such as an
/// initrd-staged `tmpfs` at `/run` carrying `/run/kido/host.pub`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_distinct_mountpoint(path: &Path, parent: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let target_meta = fs::symlink_metadata(path)?;
    if !target_meta.file_type().is_dir() {
        return Ok(false);
    }
    let parent_meta = fs::metadata(parent)?;
    Ok(is_distinct_device(target_meta.dev(), parent_meta.dev()))
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn should_preserve_existing_run_mount(run_path: &Path, root_path: &Path) -> bool {
    is_distinct_mountpoint(run_path, root_path).unwrap_or(false)
}

/// Formats 16 CSPRNG bytes into a 32-hex-char RFC 4122 v4 `machine-id(5)` line (`33` bytes).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn format_machine_id_hex(mut raw: [u8; 16]) -> [u8; 33] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    raw[6] = (raw[6] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    let mut out = [0u8; 33];
    for (i, &b) in raw.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out[32] = b'\n';
    out
}

/// Atomically rotates a regular non-symlink `machine-id` file using fresh OS CSPRNG bytes,
/// preserving its existing file mode.
///
/// Compatibility policy:
/// - Absent file (`NotFound`), non-regular file/symlink, or read-only root filesystem
///   (`ReadOnlyFilesystem`) returns `Ok(false)` without mutating or creating the path.
/// - OS CSPRNG failure, all-zero CSPRNG output, or unexpected filesystem I/O failure returns
///   `Err` so `fork_init` fails closed.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn rotate_machine_id_at(path: &Path) -> io::Result<bool> {
    use rand_core::{OsRng, RngCore};
    rotate_machine_id_at_with_rng(path, |buf| {
        OsRng
            .try_fill_bytes(buf)
            .map_err(|e| io::Error::other(format!("os csprng failed: {e}")))
    })
}

#[cfg(any(target_os = "linux", test))]
fn rotate_machine_id_at_with_rng<F>(path: &Path, mut rng: F) -> io::Result<bool>
where
    F: FnMut(&mut [u8]) -> io::Result<()>,
{
    use std::os::unix::fs::PermissionsExt;
    use zeroize::Zeroize;

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_file() {
        return Ok(false);
    }
    let existing_mode = (meta.permissions().mode() & 0o777) as libc::mode_t;
    let mode = if existing_mode == 0 {
        0o444
    } else {
        existing_mode
    };
    let mut raw = [0u8; 16];
    rng(&mut raw)?;
    if raw == [0u8; 16] {
        return Err(io::Error::other("os csprng returned all-zero machine-id"));
    }
    let mut formatted = format_machine_id_hex(raw);
    raw.zeroize();
    let res = write_file_atomic_no_follow_mode(path, &formatted, mode);
    formatted.zeroize();
    match res {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::ptr;
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::time::{Duration, Instant};

    use zeroize::Zeroize;

    static SUPERVISED_BY_PID1: AtomicBool = AtomicBool::new(false);

    pub fn is_supervised_by_pid1() -> bool {
        SUPERVISED_BY_PID1.load(Ordering::Acquire)
    }

    fn mount_fs(source: &str, target: &str, fstype: &str, flags: libc::c_ulong, data: Option<&str>) -> io::Result<()> {
        let _ = fs::create_dir_all(target);
        let c_src = CString::new(source).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let c_tgt = CString::new(target).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let c_typ = CString::new(fstype).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let c_data = match data {
            Some(d) => Some(CString::new(d).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?),
            None => None,
        };
        let data_ptr = c_data
            .as_ref()
            .map_or(ptr::null(), |s| s.as_ptr().cast::<libc::c_void>());
        let rc = unsafe {
            libc::mount(
                c_src.as_ptr(),
                c_tgt.as_ptr(),
                c_typ.as_ptr(),
                flags,
                data_ptr,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EBUSY) {
            return Ok(());
        }
        Err(err)
    }

    fn ensure_char_dev(path: &str, mode: libc::mode_t, major: u32, minor: u32) {
        if Path::new(path).exists() {
            return;
        }
        let Ok(cpath) = CString::new(path) else {
            return;
        };
        let dev = libc::makedev(major, minor);
        unsafe {
            if libc::mknod(cpath.as_ptr(), libc::S_IFCHR | mode, dev) == 0 {
                libc::chmod(cpath.as_ptr(), mode);
            }
        }
    }

    fn ensure_console_fds() {
        let missing: Vec<libc::c_int> = (0..=2)
            .filter(|&fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0)
            .collect();
        if missing.is_empty() {
            return;
        }
        let c_con = c"/dev/console";
        let c_null = c"/dev/null";
        let mut fd = unsafe { libc::open(c_con.as_ptr(), libc::O_RDWR) };
        if fd < 0 {
            fd = unsafe { libc::open(c_null.as_ptr(), libc::O_RDWR) };
        }
        if fd >= 0 {
            for &target in &missing {
                if fd != target {
                    unsafe {
                        libc::dup2(fd, target);
                    }
                }
            }
            if fd > 2 {
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }

    fn mount_virtual_filesystems() {
        let base_flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        if let Err(e) = mount_fs("proc", "/proc", "proc", base_flags, None) {
            crate::log_line(&format!("init: mount /proc: {e}"));
        }
        if let Err(e) = mount_fs("sysfs", "/sys", "sysfs", base_flags, None) {
            crate::log_line(&format!("init: mount /sys: {e}"));
        }
        let dev_flags = libc::MS_NOSUID | libc::MS_NOEXEC;
        if mount_fs("devtmpfs", "/dev", "devtmpfs", dev_flags, None).is_err() {
            if let Err(e) = mount_fs("tmpfs", "/dev", "tmpfs", dev_flags, Some("mode=0755")) {
                crate::log_line(&format!("init: mount /dev: {e}"));
            }
            ensure_char_dev("/dev/null", 0o666, 1, 3);
            ensure_char_dev("/dev/zero", 0o666, 1, 5);
            ensure_char_dev("/dev/random", 0o666, 1, 8);
            ensure_char_dev("/dev/urandom", 0o666, 1, 9);
            ensure_char_dev("/dev/console", 0o600, 5, 1);
            ensure_char_dev("/dev/ptmx", 0o666, 5, 2);
        }
        ensure_console_fds();
        if let Err(e) = mount_fs(
            "devpts",
            "/dev/pts",
            "devpts",
            libc::MS_NOSUID | libc::MS_NOEXEC,
            Some("gid=5,mode=0620,ptmxmode=0666"),
        ) {
            crate::log_line(&format!("init: mount /dev/pts: {e}"));
        }
        if !Path::new("/dev/ptmx").exists() && Path::new("/dev/pts/ptmx").exists() {
            let _ = std::os::unix::fs::symlink("/dev/pts/ptmx", "/dev/ptmx");
        }
        let _ = mount_fs("tmpfs", "/dev/shm", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, Some("mode=1777"));
        if should_preserve_existing_run_mount(Path::new("/run"), Path::new("/")) {
            // Preserve pre-mounted /run (e.g. initrd tmpfs carrying /run/kido/host.pub)
            // while enforcing safe mount flags and directory permissions.
            if let Err(e) = mount_fs("tmpfs", "/run", "tmpfs", libc::MS_REMOUNT | base_flags, None) {
                crate::log_line(&format!("init: remount /run: {e}"));
            }
            if let Ok(c_run) = CString::new("/run") {
                unsafe {
                    libc::chmod(c_run.as_ptr(), 0o755);
                }
            }
        } else if let Err(e) = mount_fs("tmpfs", "/run", "tmpfs", base_flags, Some("mode=0755")) {
            crate::log_line(&format!("init: mount /run: {e}"));
        }
        let _ = mount_fs("tmpfs", "/tmp", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, Some("mode=1777"));
    }

    pub fn set_realtime_clock(unix_secs: i64) -> io::Result<()> {
        let ts = libc::timespec {
            tv_sec: unix_secs as _,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn make_sockaddr_in(ip: Ipv4Addr) -> libc::sockaddr {
        let mut sa_in: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa_in.sin_family = libc::AF_INET as libc::sa_family_t;
        sa_in.sin_port = 0;
        sa_in.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        };
        let mut sa: libc::sockaddr = unsafe { std::mem::zeroed() };
        unsafe {
            ptr::copy_nonoverlapping(
                (&sa_in as *const libc::sockaddr_in).cast::<u8>(),
                (&mut sa as *mut libc::sockaddr).cast::<u8>(),
                std::mem::size_of::<libc::sockaddr_in>(),
            );
        }
        sa
    }

    fn make_ifreq(ifname: &str) -> Result<libc::ifreq, String> {
        let bytes = ifname.as_bytes();
        if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
            return Err(format!("invalid interface name {ifname:?}"));
        }
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        for (i, &b) in bytes.iter().enumerate() {
            ifr.ifr_name[i] = b as libc::c_char;
        }
        Ok(ifr)
    }

    fn configure_iface(sock_fd: libc::c_int, ifname: &str, ip: Ipv4Addr, mask: Ipv4Addr) -> Result<(), String> {
        let mut ifr = make_ifreq(ifname)?;
        ifr.ifr_ifru.ifru_addr = make_sockaddr_in(ip);
        if unsafe { libc::ioctl(sock_fd, SIOC_SIF_ADDR as _, &ifr) } != 0 {
            return Err(format!("SIOCSIFADDR {ifname}={ip}: {}", io::Error::last_os_error()));
        }

        let mut ifr_mask = make_ifreq(ifname)?;
        ifr_mask.ifr_ifru.ifru_addr = make_sockaddr_in(mask);
        if unsafe { libc::ioctl(sock_fd, SIOC_SIF_NETMASK as _, &ifr_mask) } != 0 {
            return Err(format!("SIOCSIFNETMASK {ifname}={mask}: {}", io::Error::last_os_error()));
        }

        let mut ifr_flags = make_ifreq(ifname)?;
        if unsafe { libc::ioctl(sock_fd, SIOC_GIF_FLAGS as _, &mut ifr_flags) } != 0 {
            return Err(format!("SIOCGIFFLAGS {ifname}: {}", io::Error::last_os_error()));
        }
        unsafe {
            ifr_flags.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        }
        if unsafe { libc::ioctl(sock_fd, SIOC_SIF_FLAGS as _, &ifr_flags) } != 0 {
            return Err(format!("SIOCSIFFLAGS {ifname}: {}", io::Error::last_os_error()));
        }
        Ok(())
    }

    fn add_default_route(sock_fd: libc::c_int, ifname: &str, gw: Ipv4Addr) -> Result<(), String> {
        let c_dev = CString::new(ifname).map_err(|_| format!("invalid interface name {ifname:?}"))?;
        let mut rt: libc::rtentry = unsafe { std::mem::zeroed() };
        rt.rt_dst = make_sockaddr_in(Ipv4Addr::UNSPECIFIED);
        rt.rt_genmask = make_sockaddr_in(Ipv4Addr::UNSPECIFIED);
        rt.rt_gateway = make_sockaddr_in(gw);
        rt.rt_flags = libc::RTF_UP | libc::RTF_GATEWAY;
        rt.rt_dev = c_dev.as_ptr() as *mut libc::c_char;
        let rc = unsafe { libc::ioctl(sock_fd, SIOC_ADDRT as _, &rt) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(format!("SIOCADDRT default via {gw} dev {ifname}: {err}"));
            }
        }
        Ok(())
    }

    fn find_primary_nic() -> Option<String> {
        let deadline = Instant::now() + Duration::from_millis(NIC_WAIT_MS);
        loop {
            let mut names = Vec::new();
            if let Ok(entries) = fs::read_dir("/sys/class/net") {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name == "lo" {
                        continue;
                    }
                    let type_path = entry.path().join("type");
                    let is_eth = fs::read_to_string(&type_path)
                        .map(|s| s.trim() == ARPHRD_ETHER)
                        .unwrap_or(false);
                    if is_eth {
                        names.push(name);
                    }
                }
            }
            if let Some(chosen) = select_nic_candidate(&names) {
                return Some(chosen.to_string());
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(NIC_POLL_MS));
        }
    }

    fn configure_network(ip_str: &str, mask_str: &str, gw_str: &str, dns_str: &str) {
        let sock_raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if sock_raw < 0 {
            crate::log_line(&format!("init: net socket: {}", io::Error::last_os_error()));
            return;
        }
        let sock = unsafe { OwnedFd::from_raw_fd(sock_raw) };

        if let Err(e) = configure_iface(
            sock.as_raw_fd(),
            "lo",
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(255, 0, 0, 0),
        ) {
            crate::log_line(&format!("init: {e}"));
        }

        if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
            let mask = parse_netmask(mask_str);
            if let Some(nic) = find_primary_nic() {
                if let Err(e) = configure_iface(sock.as_raw_fd(), &nic, ip, mask) {
                    crate::log_line(&format!("init: {e}"));
                } else {
                    if let Ok(gw) = gw_str.parse::<Ipv4Addr>()
                        && let Err(e) = add_default_route(sock.as_raw_fd(), &nic, gw)
                    {
                        crate::log_line(&format!("init: {e}"));
                    }
                    crate::log_line(&format!("init: configured {nic} {ip}/{mask} gw={gw_str}"));
                }
            } else {
                crate::log_line("init: no ethernet interface found in /sys/class/net");
            }
        }

        if let Ok(dns) = dns_str.parse::<Ipv4Addr>() {
            let content = format!("nameserver {dns}\n");
            if let Err(e) = write_file_atomic_no_follow(Path::new("/etc/resolv.conf"), content.as_bytes()) {
                crate::log_line(&format!("init: write /etc/resolv.conf: {e}"));
            }
        }
        let hosts = Path::new("/etc/hosts");
        if should_write_hosts(hosts) {
            let _ = write_file_atomic_no_follow(hosts, b"127.0.0.1 localhost\n::1 localhost\n");
        }
    }

    fn set_default_hostname() {
        let mut buf = [0u8; 65];
        let need_default = if unsafe {
            libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len() - 1)
        } == 0
        {
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let cur = std::str::from_utf8(&buf[..len]).unwrap_or("");
            cur.is_empty() || cur == "(none)"
        } else {
            true
        };
        if need_default {
            let name = b"kido";
            unsafe {
                libc::sethostname(name.as_ptr().cast::<libc::c_char>(), name.len() as _);
            }
        }
    }

    fn reap_all_nonblocking(child_pid: libc::pid_t) -> bool {
        let mut child_exited = false;
        loop {
            let mut status: libc::c_int = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid == child_pid {
                child_exited = true;
            } else if pid < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ECHILD) {
                    return true;
                }
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            } else if pid == 0 {
                break;
            }
        }
        child_exited
    }

    fn reap_for_duration(limit_ms: u64) {
        let deadline = Instant::now() + Duration::from_millis(limit_ms);
        while Instant::now() < deadline {
            let mut st: libc::c_int = 0;
            let pid = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
            if pid < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
                break;
            }
            if pid <= 0 {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    fn supervise_pid1(child_pid: libc::pid_t, mask: &libc::sigset_t) -> ! {
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }
        let sfd_raw = unsafe { libc::signalfd(-1, mask, libc::SFD_CLOEXEC) };
        if sfd_raw >= 0 {
            let sfd = unsafe { OwnedFd::from_raw_fd(sfd_raw) };
            let mut forwarded = false;
            loop {
                if reap_all_nonblocking(child_pid) {
                    break;
                }
                let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
                let n = unsafe {
                    libc::read(
                        sfd.as_raw_fd(),
                        (&mut info as *mut libc::signalfd_siginfo).cast::<libc::c_void>(),
                        std::mem::size_of::<libc::signalfd_siginfo>(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                if n as usize == std::mem::size_of::<libc::signalfd_siginfo>() {
                    let sig = info.ssi_signo as libc::c_int;
                    if (sig == libc::SIGTERM || sig == libc::SIGINT) && !forwarded {
                        forwarded = true;
                        unsafe {
                            libc::kill(child_pid, sig);
                        }
                    } else if sig == libc::SIGCHLD && reap_all_nonblocking(child_pid) {
                        break;
                    }
                }
            }
        } else {
            // Fallback if signalfd is unavailable: reap directly with waitpid.
            loop {
                let mut status: libc::c_int = 0;
                let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
                if pid == child_pid {
                    break;
                }
                if pid < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ECHILD) {
                        break;
                    }
                    if err.raw_os_error() != Some(libc::EINTR) {
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        }

        // Agent worker exited: terminate stragglers, reap, kill remaining, sync, and power off.
        unsafe {
            libc::kill(-1, libc::SIGTERM);
        }
        reap_for_duration(REAP_GRACE_MS);
        unsafe {
            libc::kill(-1, libc::SIGKILL);
        }
        reap_for_duration(KILL_REAP_MS);
        unsafe {
            libc::sync();
            libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
        }
        std::process::exit(0);
    }

    fn scrub_initial_env_prefix(key_prefix: &str) {
        unsafe extern "C" {
            static environ: *const *mut libc::c_char;
        }
        let mut ptrs: Vec<(*mut libc::c_char, usize)> = Vec::new();
        let mut matching_keys: Vec<String> = Vec::new();
        unsafe {
            let mut cur = environ;
            if !cur.is_null() {
                while !(*cur).is_null() {
                    let entry = *cur;
                    let len = libc::strlen(entry);
                    let bytes = std::slice::from_raw_parts(entry.cast::<u8>(), len);
                    if let Some(eq_pos) = bytes.iter().position(|&b| b == b'=') {
                        let name_bytes = &bytes[..eq_pos];
                        if name_bytes.starts_with(key_prefix.as_bytes()) {
                            if let Ok(name) = std::str::from_utf8(name_bytes) {
                                matching_keys.push(name.to_string());
                            }
                            let val_start = eq_pos + 1;
                            for i in val_start..len {
                                ptr::write_volatile(entry.add(i), 0);
                            }
                            ptrs.push((entry, val_start));
                        }
                    }
                    cur = cur.add(1);
                }
            }
            for k in &matching_keys {
                std::env::remove_var(k);
            }
            std::env::remove_var(key_prefix);
            if std::process::id() == 1 {
                for (entry, plen) in ptrs {
                    for i in 0..plen {
                        ptr::write_volatile(entry.add(i), 0);
                    }
                }
            }
        }
    }

    pub fn bootstrap_and_supervise() {
        mount_virtual_filesystems();
        let mut ba = crate::boot_args();
        if is_sane_unix_time(ba.time)
            && let Err(e) = set_realtime_clock(ba.time)
        {
            crate::log_line(&format!("init: clock_settime({}): {e}", ba.time));
        }
        set_default_hostname();
        configure_network(&ba.ip, &ba.mask, &ba.gw, &ba.dns);
        ba.secret.zeroize();

        // Scrub all kido_secret* variables from both environ[] and the kernel initial envp
        // stack (/proc/*/environ) BEFORE fork() so neither PID 1 nor PID 2 retains any secret.
        scrub_initial_env_prefix("kido_secret");

        // Only fork a PID 1 reaper when actually running as PID 1 so exec.rs waitpid
        // runs in PID 2 and never races with PID 1 orphan zombie reaping.
        if std::process::id() == 1 {
            let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
            let mut old_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
            unsafe {
                libc::sigemptyset(&mut mask);
                libc::sigaddset(&mut mask, libc::SIGTERM);
                libc::sigaddset(&mut mask, libc::SIGINT);
                libc::sigaddset(&mut mask, libc::SIGCHLD);
                libc::sigprocmask(libc::SIG_BLOCK, &mask, &mut old_mask);
            }

            let pid = unsafe { libc::fork() };
            if pid < 0 {
                unsafe {
                    libc::sigprocmask(libc::SIG_SETMASK, &old_mask, ptr::null_mut());
                }
                crate::log_line(&format!("init: fork failed: {}", io::Error::last_os_error()));
                return;
            }
            if pid > 0 {
                supervise_pid1(pid, &mask);
            }
            // Child (PID 2): mark supervised, restore default handlers, and unblock signals.
            SUPERVISED_BY_PID1.store(true, Ordering::Release);
            unsafe {
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                libc::signal(libc::SIGCHLD, libc::SIG_DFL);
                libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                libc::sigprocmask(libc::SIG_SETMASK, &old_mask, ptr::null_mut());
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::{bootstrap_and_supervise, is_supervised_by_pid1, set_realtime_clock};

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn argv0_detection() {
        assert!(is_kido_init_argv0("/sbin/kido-init"));
        assert!(is_kido_init_argv0("kido-init"));
        assert!(!is_kido_init_argv0("/usr/sbin/kido-agent"));
        assert!(!is_kido_init_argv0(""));
    }

    #[test]
    fn nic_selection_prefers_eth0_and_skips_lo() {
        let names = vec!["lo".into(), "ens3".into(), "eth0".into()];
        assert_eq!(select_nic_candidate(&names), Some("eth0"));

        let no_eth0 = vec!["lo".into(), "enp0s2".into(), "enp0s1".into()];
        assert_eq!(select_nic_candidate(&no_eth0), Some("enp0s1"));

        let only_lo = vec!["lo".into()];
        assert_eq!(select_nic_candidate(&only_lo), None);
    }

    #[test]
    fn netmask_and_time_helpers() {
        assert_eq!(parse_netmask("255.255.0.0"), Ipv4Addr::new(255, 255, 0, 0));
        assert_eq!(parse_netmask(""), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(parse_netmask("bad"), Ipv4Addr::new(255, 255, 255, 0));

        assert!(!is_sane_unix_time(-1));
        assert!(!is_sane_unix_time(i64::MIN));
        assert!(!is_sane_unix_time(0));
        assert!(!is_sane_unix_time(MIN_UNIX_TIME - 1));
        assert!(is_sane_unix_time(MIN_UNIX_TIME));
        assert!(is_sane_unix_time(MAX_UNIX_TIME));
        assert!(!is_sane_unix_time(MAX_UNIX_TIME + 1));
        assert!(!is_sane_unix_time(i64::MAX));
    }

    #[test]
    fn atomic_write_replaces_dangling_symlink_and_sets_mode() {
        let dir = std::env::temp_dir().join(format!("kido-init-atomic-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let dangling_target = dir.join("missing-systemd-stub.conf");
        let resolv = dir.join("resolv.conf");
        symlink(&dangling_target, &resolv).unwrap();
        assert!(should_write_hosts(&resolv));

        write_file_atomic_no_follow(&resolv, b"nameserver 10.0.2.3\n").unwrap();
        let meta = fs::symlink_metadata(&resolv).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o644);
        assert_eq!(fs::read_to_string(&resolv).unwrap(), "nameserver 10.0.2.3\n");
        assert!(!dangling_target.exists());
        assert!(!should_write_hosts(&resolv));

        let missing = dir.join("hosts");
        assert!(should_write_hosts(&missing));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn distinct_mountpoint_detection_preserves_premounted_run_and_ignores_same_dev_or_symlinks() {
        let dir = std::env::temp_dir().join(format!("kido-init-run-mnt-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let run_dir = dir.join("run");
        fs::create_dir_all(&run_dir).unwrap();

        // Directory on the same filesystem as root must mount fresh tmpfs.
        assert!(!is_distinct_mountpoint(&run_dir, &dir).unwrap());
        assert!(!should_preserve_existing_run_mount(&run_dir, &dir));

        // Missing path must mount fresh tmpfs without panicking.
        let missing = dir.join("missing-run");
        assert!(is_distinct_mountpoint(&missing, &dir).is_err());
        assert!(!should_preserve_existing_run_mount(&missing, &dir));

        // Regular file at target path is not a mountpoint directory.
        let reg_file = dir.join("not-a-dir");
        fs::write(&reg_file, b"x").unwrap();
        assert!(!is_distinct_mountpoint(&reg_file, &dir).unwrap());
        assert!(!should_preserve_existing_run_mount(&reg_file, &dir));

        // Symlink pointing even to a distinct mountpoint (/dev) must NOT be treated as a mounted /run.
        let sym_run = dir.join("sym-run");
        symlink(Path::new("/dev"), &sym_run).unwrap();
        assert!(!is_distinct_mountpoint(&sym_run, &dir).unwrap());
        assert!(!should_preserve_existing_run_mount(&sym_run, &dir));

        // Distinct st_dev triggers mount preservation.
        assert!(is_distinct_device(42, 7));
        assert!(!is_distinct_device(7, 7));

        // On Unix hosts where /dev is a separate filesystem (devfs/devtmpfs), verify st_dev detection.
        if let (Ok(dev_m), Ok(root_m)) = (fs::symlink_metadata("/dev"), fs::metadata("/")) {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                should_preserve_existing_run_mount(Path::new("/dev"), Path::new("/")),
                dev_m.dev() != root_m.dev()
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_machine_id_rotation_preserves_mode_skips_symlinks_and_fails_closed_on_csprng_error() {
        let dir = std::env::temp_dir().join(format!("kido-vmgenid-mid-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Absent file is not created.
        let missing = dir.join("machine-id");
        assert!(!rotate_machine_id_at(&missing).unwrap());
        assert!(!missing.exists());

        // Symlink is never followed or replaced.
        let target = dir.join("target-mid");
        fs::write(&target, "0123456789abcdef0123456789abcdef\n").unwrap();
        let sym = dir.join("sym-mid");
        symlink(&target, &sym).unwrap();
        assert!(!rotate_machine_id_at(&sym).unwrap());
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "0123456789abcdef0123456789abcdef\n"
        );

        // Regular 0444 file rotates atomically to distinct 32-hex-char v4 IDs and preserves 0444.
        let mid = dir.join("etc-machine-id");
        fs::write(&mid, "00000000000000000000000000000000\n").unwrap();
        fs::set_permissions(&mid, fs::Permissions::from_mode(0o444)).unwrap();

        // CSPRNG error and all-zero RNG both fail closed without modifying the file.
        assert!(
            rotate_machine_id_at_with_rng(&mid, |_| Err(io::Error::other("csprng eio"))).is_err()
        );
        assert!(rotate_machine_id_at_with_rng(&mid, |buf| {
            buf.fill(0);
            Ok(())
        })
        .is_err());
        assert_eq!(
            fs::read_to_string(&mid).unwrap(),
            "00000000000000000000000000000000\n"
        );

        assert!(rotate_machine_id_at(&mid).unwrap());
        let first = fs::read_to_string(&mid).unwrap();
        assert_eq!(first.len(), 33);
        assert!(first.ends_with('\n'));
        assert!(first[..32].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(first, "00000000000000000000000000000000\n");
        assert_eq!(fs::symlink_metadata(&mid).unwrap().permissions().mode() & 0o777, 0o444);

        assert!(rotate_machine_id_at(&mid).unwrap());
        let second = fs::read_to_string(&mid).unwrap();
        assert_eq!(second.len(), 33);
        assert_ne!(second, first);
        assert_eq!(fs::symlink_metadata(&mid).unwrap().permissions().mode() & 0o777, 0o444);

        let _ = fs::remove_dir_all(&dir);
    }
}
