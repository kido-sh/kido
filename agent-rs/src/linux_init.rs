use std::net::Ipv4Addr;
use std::path::Path;

pub const MIN_UNIX_TIME: i64 = 1_700_000_000;

#[cfg(target_os = "linux")]
const NIC_WAIT_MS: u64 = 3_000;
#[cfg(target_os = "linux")]
const NIC_POLL_MS: u64 = 20;
#[cfg(target_os = "linux")]
const REAP_GRACE_MS: u64 = 500;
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

pub fn is_kido_init_argv0(argv0: &str) -> bool {
    Path::new(argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "kido-init")
}

pub fn is_sane_unix_time(ts: i64) -> bool {
    ts >= MIN_UNIX_TIME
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

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::ptr;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use zeroize::Zeroize;

    static FWD_SIGNAL: AtomicI32 = AtomicI32::new(0);

    extern "C" fn pid1_sig_handler(sig: libc::c_int) {
        FWD_SIGNAL.store(sig, Ordering::SeqCst);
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
            libc::mknod(cpath.as_ptr(), libc::S_IFCHR | mode, dev);
        }
    }

    fn ensure_console_fds() {
        if unsafe { libc::fcntl(2, libc::F_GETFD) } >= 0 {
            return;
        }
        let c_con = c"/dev/console";
        let c_null = c"/dev/null";
        let mut fd = unsafe { libc::open(c_con.as_ptr(), libc::O_RDWR) };
        if fd < 0 {
            fd = unsafe { libc::open(c_null.as_ptr(), libc::O_RDWR) };
        }
        if fd >= 0 {
            for target in 0..=2 {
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
        if mount_fs("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID, None).is_err() {
            if let Err(e) = mount_fs("tmpfs", "/dev", "tmpfs", libc::MS_NOSUID, Some("mode=0755")) {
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
        let _ = mount_fs("tmpfs", "/run", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, Some("mode=0755"));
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
            if let Err(e) = fs::write("/etc/resolv.conf", content) {
                crate::log_line(&format!("init: write /etc/resolv.conf: {e}"));
            }
        }
        if !Path::new("/etc/hosts").exists() {
            let _ = fs::write("/etc/hosts", "127.0.0.1 localhost\n::1 localhost\n");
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

    fn supervise_pid1(child_pid: libc::pid_t) -> ! {
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = pid1_sig_handler as *const () as libc::sighandler_t;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;
            libc::sigaction(libc::SIGTERM, &sa, ptr::null_mut());
            libc::sigaction(libc::SIGINT, &sa, ptr::null_mut());
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }

        let mut forwarded = false;
        loop {
            let sig = FWD_SIGNAL.swap(0, Ordering::SeqCst);
            if sig != 0 && !forwarded {
                forwarded = true;
                unsafe {
                    libc::kill(child_pid, libc::SIGTERM);
                }
            }
            let mut status: libc::c_int = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
            if pid == child_pid {
                break;
            }
            if pid < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if err.raw_os_error() == Some(libc::ECHILD) {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }

        // Agent worker exited: terminate stragglers, reap briefly, sync, and power off.
        unsafe {
            libc::kill(-1, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_millis(REAP_GRACE_MS);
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
        unsafe {
            libc::kill(-1, libc::SIGKILL);
            libc::sync();
            libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
        }
        std::process::exit(0);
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

        // Only fork a PID 1 reaper when actually running as PID 1 so exec.rs waitpid
        // runs in PID 2 and never races with PID 1 orphan zombie reaping.
        if std::process::id() == 1 {
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                crate::log_line(&format!("init: fork failed: {}", io::Error::last_os_error()));
                return;
            }
            if pid > 0 {
                supervise_pid1(pid);
            }
            // Child (PID 2): run kido-agent with default signal dispositions.
            unsafe {
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                libc::signal(libc::SIGCHLD, libc::SIG_DFL);
                libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::{bootstrap_and_supervise, set_realtime_clock};

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!is_sane_unix_time(0));
        assert!(!is_sane_unix_time(1_699_999_999));
        assert!(is_sane_unix_time(1_700_000_000));
    }
}
