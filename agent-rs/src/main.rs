mod auth;
mod exec;
mod linux_init;
mod notify;
mod proto;
mod user;

use std::env;
#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::OsRng;
use zeroize::{Zeroize, Zeroizing};

use crate::auth::{MAX_PRE_AUTH, PRE_AUTH_TIMEOUT, Pending, RateLog};
use crate::notify::{MountTable, SysMounts};
use crate::proto::{
    DEFAULT_PORT, FORK_ENTROPY_SIZE, FORK_TOKEN_SIZE, FRAME_RESPONSE, OP_EXEC, OP_FORK_INIT,
    OP_NOTIFY, OP_PING, OP_SHUTDOWN, Request, Response, VERSION,
};

const MAX_CONNS: usize = 256;
const MAX_PRE_AUTH_WORKERS: usize = MAX_PRE_AUTH * 2;
#[cfg(target_os = "macos")]
const RB_HALT: libc::c_int = 0x08;
#[cfg(target_os = "linux")]
const RNDADDENTROPY: libc::c_ulong = 0x4008_5203;
#[cfg(target_os = "linux")]
const RNDRESEEDCRNG: libc::c_ulong = 0x0000_5207;
#[cfg(target_os = "linux")]
const MAX_CMDLINE_BYTES: usize = 64 << 10;
#[cfg(target_os = "linux")]
const MAX_NOFILE_LINUX: libc::rlim_t = 65_536;

pub static FORK_LOCK: RwLock<()> = RwLock::new(());

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn reboot(howto: libc::c_int) -> libc::c_int;
}

pub fn log_line(msg: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut err = io::stderr().lock();
    let _ = writeln!(
        err,
        "kido-agent: {}.{:06} {msg}",
        now.as_secs(),
        now.subsec_micros()
    );
    let _ = err.flush();
}

fn fatal(msg: &str) -> ! {
    log_line(msg);
    std::process::exit(1);
}

pub(crate) struct BootConfig {
    pub key: String,
    pub secret: Zeroizing<String>,
    pub ip: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub gw: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub dns: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub mask: String,
    pub port: u16,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub time: i64,
}

#[cfg(target_os = "macos")]
fn read_bootargs_raw() -> Option<Zeroizing<Vec<u8>>> {
    let name = CString::new("kern.bootargs").ok()?;
    let mut len: libc::size_t = 0;
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            ptr::null_mut(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        return None;
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(len);
    if buf.last() == Some(&0) {
        buf.pop();
    }
    Some(buf)
}

#[cfg(target_os = "linux")]
fn read_bootargs_raw() -> Option<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let mut f = std::fs::File::open("/proc/cmdline").ok()?;
    let mut buf = Zeroizing::new(Vec::with_capacity(512));
    (&mut f)
        .take(MAX_CMDLINE_BYTES as u64)
        .read_to_end(&mut buf)
        .ok()?;
    while matches!(buf.last(), Some(0 | b'\n' | b'\r')) {
        buf.pop();
    }
    Some(buf)
}

fn split_cmdline_bytes(raw: &[u8]) -> Vec<&[u8]> {
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        while i < raw.len() && raw[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= raw.len() {
            break;
        }
        let start = i;
        let mut in_quotes = false;
        while i < raw.len() {
            let b = raw[i];
            if b == b'"' {
                in_quotes = !in_quotes;
                i += 1;
            } else if !in_quotes && b.is_ascii_whitespace() {
                break;
            } else {
                i += 1;
            }
        }
        tokens.push(&raw[start..i]);
    }
    tokens
}

fn unquote_value(v: &str) -> &str {
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

fn parse_bootargs_bytes(raw: &[u8]) -> BootConfig {
    let mut c = BootConfig {
        key: String::new(),
        secret: Zeroizing::new(String::new()),
        ip: String::new(),
        gw: String::new(),
        dns: String::new(),
        mask: String::new(),
        port: DEFAULT_PORT,
        time: 0,
    };
    for tok in split_cmdline_bytes(raw) {
        let Ok(field) = std::str::from_utf8(tok) else {
            continue;
        };
        let Some((k, raw_v)) = field.split_once('=') else {
            continue;
        };
        let v = unquote_value(raw_v);
        match k {
            "kido_key" => c.key = v.to_string(),
            "kido_secret" => {
                c.secret.zeroize();
                *c.secret = v.to_string();
            }
            "kido_ip" => c.ip = v.to_string(),
            "kido_gw" => c.gw = v.to_string(),
            "kido_dns" => c.dns = v.to_string(),
            "kido_mask" => c.mask = v.to_string(),
            "kido_port" => {
                if let Ok(p) = v.parse::<u16>()
                    && p > 0
                {
                    c.port = p;
                }
            }
            "kido_time" => {
                if let Ok(t) = v.parse::<i64>()
                    && linux_init::is_sane_unix_time(t)
                {
                    c.time = t;
                }
            }
            _ => {}
        }
    }
    c
}

pub(crate) fn boot_args() -> BootConfig {
    let Some(args) = read_bootargs_raw() else {
        return parse_bootargs_bytes(b"");
    };
    parse_bootargs_bytes(&args)
}

fn listen_host(ip: &str) -> Result<String, String> {
    if ip.is_empty() {
        return Ok("0.0.0.0".into());
    }
    ip.parse::<Ipv4Addr>()
        .map(|_| ip.to_string())
        .map_err(|_| format!("kido_ip={ip:?} is not an IPv4 address"))
}

fn listen_when_up(addr: &str) -> io::Result<TcpListener> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match TcpListener::bind(addr) {
            Ok(ln) => return Ok(ln),
            Err(e)
                if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e),
        }
    }
}

fn accept_cloexec(ln_fd: RawFd) -> io::Result<Option<TcpStream>> {
    let _fork_guard = FORK_LOCK.read().unwrap_or_else(|e| e.into_inner());
    let fd = unsafe { libc::accept(ln_fd, ptr::null_mut(), ptr::null_mut()) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) {
            return Ok(None);
        }
        return Err(e);
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        let e = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(e);
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        let e = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(e);
    }
    Ok(Some(unsafe { TcpStream::from_raw_fd(fd) }))
}

struct CliFlags {
    listen: String,
    key: String,
    secret: Zeroizing<String>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    init: bool,
}

fn parse_flags() -> CliFlags {
    let mut flags = CliFlags {
        listen: String::new(),
        key: String::new(),
        secret: Zeroizing::new(String::new()),
        init: false,
    };
    let argv0 = env::args().next().unwrap_or_default();
    let tolerant = std::process::id() == 1 || linux_init::is_kido_init_argv0(&argv0);
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        let stripped = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .unwrap_or("");
        if stripped.is_empty() {
            continue;
        }
        if stripped == "init" {
            flags.init = true;
            continue;
        }
        let (name, val) = if let Some((n, v)) = stripped.split_once('=') {
            (n, v.to_string())
        } else {
            match stripped {
                "listen" | "key" | "secret" => {
                    let v = args
                        .next()
                        .unwrap_or_else(|| fatal(&format!("flag -{stripped} needs an argument")));
                    (stripped, v)
                }
                _ if tolerant => continue,
                _ => fatal(&format!("unknown flag: {arg}")),
            }
        };
        match name {
            "listen" => flags.listen = val,
            "key" => flags.key = val,
            "secret" => {
                flags.secret.zeroize();
                *flags.secret = val;
            }
            "init" => flags.init = matches!(val.as_str(), "1" | "true" | "yes"),
            _ if tolerant => {}
            _ => fatal(&format!("unknown flag: {arg}")),
        }
    }
    flags
}

struct AgentCreds {
    host_key: VerifyingKey,
    identity: SigningKey,
    boot: Option<Zeroizing<[u8; 32]>>,
    generation: u64,
}

struct Server {
    creds: RwLock<AgentCreds>,
    fork_init_mu: Mutex<()>,
    pending: Pending,
    live_pre_auth: AtomicUsize,
    active_conns: AtomicUsize,
    refusals: RateLog,
    halt: Once,
    mounts: Arc<dyn MountTable>,
    notify_conn: Mutex<Option<Arc<TcpStream>>>,
    notify_send: Mutex<()>,
    notify_log: RateLog,
}

struct CounterPermit<'a>(&'a AtomicUsize);

impl<'a> CounterPermit<'a> {
    fn try_acquire(counter: &'a AtomicUsize, limit: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Relaxed);
        loop {
            if cur >= limit {
                return None;
            }
            match counter.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self(counter)),
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for CounterPermit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

struct OwnedPreAuthPermit(Arc<Server>);

impl Drop for OwnedPreAuthPermit {
    fn drop(&mut self) {
        self.0.live_pre_auth.fetch_sub(1, Ordering::Release);
    }
}

impl Server {
    fn acquire_pre_auth_worker(self: &Arc<Self>) -> Option<OwnedPreAuthPermit> {
        for attempt in 0..20 {
            let mut cur = self.live_pre_auth.load(Ordering::Relaxed);
            loop {
                if cur >= MAX_PRE_AUTH_WORKERS {
                    break;
                }
                match self.live_pre_auth.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return Some(OwnedPreAuthPermit(Arc::clone(self))),
                    Err(next) => cur = next,
                }
            }
            if attempt < 19 {
                thread::sleep(Duration::from_millis(1));
            }
        }
        None
    }

    fn serve(self: Arc<Self>, conn_id: u64, stream: Arc<TcpStream>, pre_auth_permit: OwnedPreAuthPermit) {
        let _ = stream.set_nodelay(true);
        let deadline = Instant::now() + PRE_AUTH_TIMEOUT;

        let peer = stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".into());
        let (identity_snap, boot_snap, host_key_snap, snap_gen) = {
            let g = self.creds.read().unwrap_or_else(|e| e.into_inner());
            let id_bytes = Zeroizing::new(g.identity.to_bytes());
            (
                SigningKey::from_bytes(&id_bytes),
                g.boot.as_ref().map(|b| Zeroizing::new(**b)),
                g.host_key,
                g.generation,
            )
        };
        let auth_res = auth::authenticate(
            &identity_snap,
            boot_snap.as_deref(),
            &host_key_snap,
            &self.pending,
            conn_id,
            Arc::clone(&stream),
            deadline,
        );
        self.pending.remove(conn_id);
        drop(pre_auth_permit);

        let (mut req, mut cw, cr) = match auth_res {
            Ok(v) => v,
            Err(e) => {
                self.refusals.log(&format!("{peer}: {e}"));
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
        };

        let Some(_permit) = CounterPermit::try_acquire(&self.active_conns, MAX_CONNS) else {
            self.refusals
                .log(&format!("refusing {peer}: {MAX_CONNS} sessions open"));
            let _ = cw.write_message(FRAME_RESPONSE, &Response::err("too many sessions"));
            let _ = stream.shutdown(Shutdown::Both);
            return;
        };
        cw.writer_mut().set_deadline(None);

        match req.op.as_str() {
            OP_PING => {
                let _ = cw.write_message(FRAME_RESPONSE, &Response::ok_version());
            }
            OP_FORK_INIT => {
                let resp = self.handle_fork_init(&mut req, snap_gen);
                let _ = cw.write_message(FRAME_RESPONSE, &resp);
            }
            OP_EXEC => {
                exec::handle_exec(Arc::clone(&stream), cw, cr, &req);
            }
            OP_NOTIFY => {
                notify::handle_notify(
                    Arc::clone(&stream),
                    cw,
                    cr,
                    &req,
                    Arc::clone(&self.mounts),
                    &self.notify_conn,
                    &self.notify_send,
                    &self.notify_log,
                );
            }
            OP_SHUTDOWN => {
                log_line("shutdown requested");
                let _ = cw.write_message(FRAME_RESPONSE, &Response::ok_version());
                let _ = stream.shutdown(Shutdown::Both);
                self.halt.call_once(|| {
                    let _ = thread::Builder::new()
                        .stack_size(256 * 1024)
                        .spawn(poweroff);
                });
            }
            other => {
                let _ = cw.write_message(
                    FRAME_RESPONSE,
                    &Response::err(format!("unknown op {other:?}")),
                );
            }
        }
        let _ = stream.shutdown(Shutdown::Both);
    }

    fn handle_fork_init(&self, req: &mut Request, snap_gen: u64) -> Response {
        let _fork_guard = self.fork_init_mu.lock().unwrap_or_else(|e| e.into_inner());
        let res = (|| -> Result<Response, String> {
            {
                let g = self.creds.read().unwrap_or_else(|e| e.into_inner());
                if g.generation != snap_gen {
                    return Err("stale fork_init: credentials already rotated".to_string());
                }
            }
            if req.entropy.len() != FORK_ENTROPY_SIZE {
                return Err(format!(
                    "fork_init requires {FORK_ENTROPY_SIZE} bytes of entropy"
                ));
            }
            let host_arr: [u8; 32] = req
                .new_host_key
                .as_slice()
                .try_into()
                .map_err(|_| "fork_init requires 32-byte ed25519 new_host_key".to_string())?;
            let new_host_key = VerifyingKey::from_bytes(&host_arr)
                .map_err(|_| "fork_init invalid ed25519 new_host_key".to_string())?;
            let token_arr: Zeroizing<[u8; FORK_TOKEN_SIZE]> = Zeroizing::new(
                req.auth_token
                    .as_slice()
                    .try_into()
                    .map_err(|_| format!("fork_init requires {FORK_TOKEN_SIZE}-byte auth_token"))?,
            );

            inject_guest_entropy(&req.entropy)?;
            if linux_init::is_sane_unix_time(req.unix_time) {
                set_guest_time(req.unix_time);
            }
            let new_identity = SigningKey::generate(&mut OsRng);
            let new_pub = new_identity.verifying_key().to_bytes();

            if !req.hostname.is_empty() {
                let bytes = req.hostname.as_bytes();
                let rc = unsafe {
                    libc::sethostname(bytes.as_ptr().cast::<libc::c_char>(), bytes.len() as _)
                };
                if rc != 0 && env::var_os("KIDO_AGENT_TEST_MAIN").is_none() {
                    let e = io::Error::last_os_error();
                    log_line(&format!("fork_init sethostname({:?}): {e}", req.hostname));
                }
            }

            let mut g = self.creds.write().unwrap_or_else(|e| e.into_inner());
            if g.generation != snap_gen {
                return Err("stale fork_init: credentials already rotated".to_string());
            }
            g.host_key = new_host_key;
            g.identity = new_identity;
            g.boot = Some(token_arr);
            g.generation = g.generation.wrapping_add(1);
            Ok(Response::ok_fork_init(new_pub))
        })();

        req.entropy.zeroize();
        req.auth_token.zeroize();
        match res {
            Ok(r) => r,
            Err(e) => Response::err(e),
        }
    }
}

fn set_guest_time(unix_secs: i64) {
    #[cfg(target_os = "linux")]
    {
        if let Err(e) = linux_init::set_realtime_clock(unix_secs)
            && env::var_os("KIDO_AGENT_TEST_MAIN").is_none()
            && e.kind() != io::ErrorKind::PermissionDenied
        {
            log_line(&format!("fork_init clock_settime({unix_secs}): {e}"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let tv = libc::timeval {
            tv_sec: unix_secs as libc::time_t,
            tv_usec: 0,
        };
        let rc = unsafe { libc::settimeofday(&tv, ptr::null()) };
        if rc != 0 {
            let e = io::Error::last_os_error();
            if env::var_os("KIDO_AGENT_TEST_MAIN").is_none()
                && e.kind() != io::ErrorKind::PermissionDenied
            {
                log_line(&format!("fork_init settimeofday({unix_secs}): {e}"));
            }
        }
    }
}

fn inject_guest_entropy(entropy: &[u8]) -> Result<(), String> {
    if let Ok(path) = env::var("KIDO_AGENT_ENTROPY_PATH") {
        let mut f = match std::fs::OpenOptions::new().write(true).open(&path) {
            Ok(f) => f,
            Err(e)
                if env::var_os("KIDO_AGENT_TEST_MAIN").is_some()
                    && e.kind() == io::ErrorKind::PermissionDenied =>
            {
                return Ok(());
            }
            Err(e) => return Err(format!("open {path}: {e}")),
        };
        if let Err(e) = f.write_all(entropy) {
            if env::var_os("KIDO_AGENT_TEST_MAIN").is_some()
                && e.kind() == io::ErrorKind::PermissionDenied
            {
                return Ok(());
            }
            return Err(format!("write {path}: {e}"));
        }
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct RandPoolInfo {
            entropy_count: libc::c_int,
            buf_size: libc::c_int,
            buf: [u8; FORK_ENTROPY_SIZE],
        }
        let path = "/dev/urandom";
        let f = match std::fs::OpenOptions::new().write(true).open(path) {
            Ok(f) => f,
            Err(e)
                if env::var_os("KIDO_AGENT_TEST_MAIN").is_some()
                    && e.kind() == io::ErrorKind::PermissionDenied =>
            {
                return Ok(());
            }
            Err(e) => return Err(format!("open {path}: {e}")),
        };
        let mut info = RandPoolInfo {
            entropy_count: (entropy.len() * 8) as libc::c_int,
            buf_size: entropy.len() as libc::c_int,
            buf: [0u8; FORK_ENTROPY_SIZE],
        };
        info.buf[..entropy.len()].copy_from_slice(entropy);
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), RNDADDENTROPY as _, &info) };
        info.buf.zeroize();
        if rc != 0 {
            let e = io::Error::last_os_error();
            if env::var_os("KIDO_AGENT_TEST_MAIN").is_some()
                && e.kind() == io::ErrorKind::PermissionDenied
            {
                return Ok(());
            }
            return Err(format!("ioctl RNDADDENTROPY {path}: {e}"));
        }
        // Linux 5.17+ / 6.x only mixes RNDADDENTROPY into input_pool without rekeying an
        // already-initialized CRNG until CRNG_RESEED_INTERVAL (300s). RNDRESEEDCRNG forces
        // an immediate crng_reseed() so the next getrandom() / /dev/urandom read is unique.
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), RNDRESEEDCRNG as _, 0 as libc::c_int) };
        if rc != 0 {
            let e = io::Error::last_os_error();
            if env::var_os("KIDO_AGENT_TEST_MAIN").is_some()
                && e.kind() == io::ErrorKind::PermissionDenied
            {
                return Ok(());
            }
            return Err(format!("ioctl RNDRESEEDCRNG {path}: {e}"));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        let path = "/dev/random";
        let mut f = match std::fs::OpenOptions::new().write(true).open(path) {
            Ok(f) => f,
            Err(e)
                if env::var_os("KIDO_AGENT_TEST_MAIN").is_some()
                    && e.kind() == io::ErrorKind::PermissionDenied =>
            {
                return Ok(());
            }
            Err(e) => return Err(format!("open {path}: {e}")),
        };
        if let Err(e) = f.write_all(entropy) {
            if env::var_os("KIDO_AGENT_TEST_MAIN").is_some()
                && e.kind() == io::ErrorKind::PermissionDenied
            {
                return Ok(());
            }
            return Err(format!("write {path}: {e}"));
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn run_with_timeout(prog: &str) {
    let spawn_res = {
        let _fork_guard = FORK_LOCK.write().unwrap_or_else(|e| e.into_inner());
        Command::new(prog)
            .stdin(Stdio::null())
            .stdout(Stdio::from(io::stderr()))
            .stderr(Stdio::from(io::stderr()))
            .spawn()
    };
    let mut child = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            log_line(&format!("{prog}: {e}"));
            return;
        }
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                if !st.success() {
                    log_line(&format!("{prog}: exit status {st}"));
                }
                return;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    log_line(&format!("{prog}: still running after 10 s"));
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                log_line(&format!("{prog}: {e}"));
                return;
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn poweroff() {
    thread::sleep(Duration::from_millis(100));
    run_with_timeout("/bin/sync");
    run_with_timeout("/bin/poweroff");
    thread::sleep(Duration::from_secs(5));
    log_line("still running 5 s after poweroff; halting");
    unsafe {
        libc::sync();
        reboot(RB_HALT);
    }
}

#[cfg(target_os = "linux")]
fn poweroff() {
    thread::sleep(Duration::from_millis(100));
    if linux_init::is_supervised_by_pid1() {
        // Exit PID 2 cleanly so PID 1 executes SIGTERM -> reap -> SIGKILL -> sync -> POWER_OFF.
        std::process::exit(0);
    }
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    std::process::exit(0);
}

#[cfg(target_os = "macos")]
fn read_u32_sysctl(key: &str) -> Option<u32> {
    let name = CString::new(key).ok()?;
    let mut val: u32 = 0;
    let mut len: libc::size_t = std::mem::size_of::<u32>();
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut val as *mut u32).cast::<libc::c_void>(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && len == std::mem::size_of::<u32>() {
        Some(val)
    } else {
        None
    }
}

fn raise_nofile_limit() {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return;
    }
    #[cfg(target_os = "macos")]
    let target = {
        let max_per_proc = read_u32_sysctl("kern.maxfilesperproc")
            .map(|v| v as libc::rlim_t)
            .unwrap_or(10240);
        rl.rlim_max.min(max_per_proc)
    };
    #[cfg(target_os = "linux")]
    let target = if rl.rlim_max == libc::RLIM_INFINITY {
        MAX_NOFILE_LINUX
    } else {
        rl.rlim_max.min(MAX_NOFILE_LINUX)
    };
    if target > rl.rlim_cur {
        rl.rlim_cur = target;
        unsafe {
            libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
        }
    }
}

fn main() {
    let mut flags = parse_flags();
    #[cfg(target_os = "linux")]
    {
        let argv0 = env::args().next().unwrap_or_default();
        if flags.init || std::process::id() == 1 || linux_init::is_kido_init_argv0(&argv0) {
            linux_init::bootstrap_and_supervise();
            unsafe {
                env::remove_var("kido_secret");
            }
        }
    }
    raise_nofile_limit();
    let mut ba = boot_args();
    if flags.key.is_empty() {
        flags.key = ba.key;
    }
    if flags.secret.is_empty() {
        *flags.secret = std::mem::take(&mut *ba.secret);
    }
    ba.secret.zeroize();

    let host_key = proto::parse_key(&flags.key).unwrap_or_else(|e| {
        fatal(&format!(
            "kido_key: {e} (the host passes it in the boot-args; --key for tests)"
        ))
    });
    let boot = if flags.secret.is_empty() {
        log_line(
            "no kido_secret in the boot-args: kido will not accept this agent at its first contact",
        );
        None
    } else {
        let parsed = proto::parse_secret(&flags.secret)
            .unwrap_or_else(|e| fatal(&format!("kido_secret: {e}")));
        Some(Zeroizing::new(parsed))
    };
    flags.secret.zeroize();

    let identity = SigningKey::generate(&mut OsRng);
    if flags.listen.is_empty() {
        if ba.port >= 1024 {
            fatal(&format!(
                "kido_port={}: the agent port must be below 1024, so that guest users cannot bind it next to the agent",
                ba.port
            ));
        }
        let host = listen_host(&ba.ip).unwrap_or_else(|e| fatal(&e));
        flags.listen = format!("{host}:{}", ba.port);
    }

    let ln = listen_when_up(&flags.listen).unwrap_or_else(|e| fatal(&e.to_string()));
    ln.set_nonblocking(true)
        .unwrap_or_else(|e| fatal(&e.to_string()));
    let addr = ln.local_addr().unwrap_or_else(|e| fatal(&e.to_string()));
    log_line(&format!(
        "listening on {addr} (protocol {VERSION}, key authentication, sealed channel)"
    ));

    let server = Arc::new(Server {
        creds: RwLock::new(AgentCreds {
            host_key,
            identity,
            boot,
            generation: 0,
        }),
        fork_init_mu: Mutex::new(()),
        pending: Pending::default(),
        live_pre_auth: AtomicUsize::new(0),
        active_conns: AtomicUsize::new(0),
        refusals: RateLog::default(),
        halt: Once::new(),
        mounts: Arc::new(SysMounts),
        notify_conn: Mutex::new(None),
        notify_send: Mutex::new(()),
        notify_log: RateLog::default(),
    });

    let ln_fd = ln.as_raw_fd();
    let next_id = AtomicU64::new(1);
    let mut pfd = libc::pollfd {
        fd: ln_fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        pfd.revents = 0;
        let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            log_line(&format!("poll: {e}"));
            thread::sleep(Duration::from_millis(100));
            continue;
        }
        loop {
            let stream = match accept_cloexec(ln_fd) {
                Ok(Some(s)) => Arc::new(s),
                Ok(None) => break,
                Err(e) => {
                    log_line(&format!("accept: {e}"));
                    thread::sleep(Duration::from_millis(100));
                    break;
                }
            };
            let id = next_id.fetch_add(1, Ordering::Relaxed);
            if let Some(old) = server.pending.add(id, Arc::clone(&stream)) {
                let old_peer = old
                    .peer_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| "unknown".into());
                server.refusals.log(&format!(
                    "closing {old_peer}: {MAX_PRE_AUTH} newer connections are authenticating"
                ));
                auth::evict_stream(&old);
            }
            let Some(pre_auth_permit) = server.acquire_pre_auth_worker() else {
                server.pending.remove(id);
                auth::evict_stream(&stream);
                server
                    .refusals
                    .log("refusing connection: pre-auth worker ceiling reached");
                continue;
            };
            let srv = Arc::clone(&server);
            let st = Arc::clone(&stream);
            if let Err(e) = thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || srv.serve(id, st, pre_auth_permit))
            {
                server.pending.remove(id);
                auth::evict_stream(&stream);
                server.refusals.log(&format!("spawn pre-auth thread: {e}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::RngCore;
    use std::collections::HashSet;

    #[test]
    fn listen_host_checks() {
        assert_eq!(listen_host("10.0.2.15").unwrap(), "10.0.2.15");
        assert_eq!(listen_host("").unwrap(), "0.0.0.0");
        assert!(listen_host("not-an-ip").is_err());
        assert!(listen_host("::1").is_err());
    }

    #[test]
    fn parse_bootargs_extracts_all_linux_and_darwin_fields() {
        let mut raw = b"console=ttyAMA0,115200 root=UUID=1234 rw init=/sbin/kido-init \
                   label=\"foo bar\" bad=\xff\xfe kido_key=abc kido_secret=\"sec123\" \
                   kido_ip=10.0.2.15 kido_gw=10.0.2.2 kido_dns=10.0.2.3 \
                   kido_mask=255.255.0.0 kido_port=999 kido_time=1760000000"
            .to_vec();
        let ba = parse_bootargs_bytes(&raw);
        assert_eq!(ba.key, "abc");
        assert_eq!(*ba.secret, "sec123");
        assert_eq!(ba.ip, "10.0.2.15");
        assert_eq!(ba.gw, "10.0.2.2");
        assert_eq!(ba.dns, "10.0.2.3");
        assert_eq!(ba.mask, "255.255.0.0");
        assert_eq!(ba.port, 999);
        assert_eq!(ba.time, 1_760_000_000);

        // Reject out-of-bounds kido_time values (> MAX_UNIX_TIME or negative).
        raw.extend_from_slice(b" kido_time=999999999999");
        let ba2 = parse_bootargs_bytes(&raw);
        assert_eq!(ba2.time, 1_760_000_000);
        let ba_neg = parse_bootargs_bytes(b"kido_time=-5");
        assert_eq!(ba_neg.time, 0);
    }

    #[test]
    fn fork_init_rotates_keys_writes_unique_entropy_and_rejects_malformed() {
        use std::sync::atomic::AtomicUsize;

        let base_host = SigningKey::generate(&mut OsRng);
        let base_ident = SigningKey::generate(&mut OsRng);
        let dir = std::env::temp_dir().join(format!(
            "kido-agent-rs-fork-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let mut seen_entropy: HashSet<Vec<u8>> = HashSet::new();
        let mut seen_agent_keys: HashSet<Vec<u8>> = HashSet::new();

        for i in 0..10u8 {
            let ent_path = dir.join(format!("entropy-{i}.bin"));
            std::fs::File::create(&ent_path).unwrap();
            unsafe {
                std::env::set_var("KIDO_AGENT_ENTROPY_PATH", &ent_path);
            }

            let srv = Server {
                creds: RwLock::new(AgentCreds {
                    host_key: base_host.verifying_key(),
                    identity: SigningKey::from_bytes(&base_ident.to_bytes()),
                    boot: Some(Zeroizing::new([0x42u8; 32])),
                    generation: 0,
                }),
                fork_init_mu: Mutex::new(()),
                pending: Pending::default(),
                live_pre_auth: AtomicUsize::new(0),
                active_conns: AtomicUsize::new(0),
                refusals: RateLog::default(),
                halt: Once::new(),
                mounts: Arc::new(SysMounts),
                notify_conn: Mutex::new(None),
                notify_send: Mutex::new(()),
                notify_log: RateLog::default(),
            };

            // Malformed entropy length must fail without mutating credentials or generation.
            let mut bad_req = Request {
                op: OP_FORK_INIT.to_string(),
                entropy: vec![0xAA; 16],
                new_host_key: vec![0u8; 32],
                auth_token: vec![0u8; FORK_TOKEN_SIZE],
                ..Default::default()
            };
            let bad_resp = srv.handle_fork_init(&mut bad_req, 0);
            assert!(!bad_resp.ok);
            assert_eq!(srv.creds.read().unwrap().generation, 0);
            assert_eq!(
                srv.creds.read().unwrap().host_key.to_bytes(),
                base_host.verifying_key().to_bytes()
            );

            // Valid fork_init with unique 64-byte CSPRNG entropy and new host key.
            let new_host = SigningKey::generate(&mut OsRng);
            let mut ent = [0u8; FORK_ENTROPY_SIZE];
            let mut tok = [0u8; FORK_TOKEN_SIZE];
            OsRng.fill_bytes(&mut ent);
            OsRng.fill_bytes(&mut tok);

            let mut req = Request {
                op: OP_FORK_INIT.to_string(),
                entropy: ent.to_vec(),
                new_host_key: new_host.verifying_key().to_bytes().to_vec(),
                auth_token: tok.to_vec(),
                ..Default::default()
            };
            let resp = srv.handle_fork_init(&mut req, 0);
            assert!(resp.ok, "fork_init failed: {:?}", resp.error);
            let new_key = resp.new_agent_key.as_ref().expect("new_agent_key present");
            assert_eq!(new_key.len(), 32);
            assert_ne!(new_key.as_slice(), &base_ident.verifying_key().to_bytes());
            assert!(seen_agent_keys.insert(new_key.clone()));

            // Replayed/concurrent fork_init with stale snap_gen=0 must fail without clobbering.
            let stale_host = SigningKey::generate(&mut OsRng);
            let mut stale_req = Request {
                op: OP_FORK_INIT.to_string(),
                entropy: vec![0xBB; FORK_ENTROPY_SIZE],
                new_host_key: stale_host.verifying_key().to_bytes().to_vec(),
                auth_token: vec![0xCC; FORK_TOKEN_SIZE],
                ..Default::default()
            };
            let stale_resp = srv.handle_fork_init(&mut stale_req, 0);
            assert!(!stale_resp.ok);
            assert!(stale_req.entropy.iter().all(|&b| b == 0));
            assert!(stale_req.auth_token.iter().all(|&b| b == 0));

            // Request secret buffers were zeroized after handling.
            assert!(req.entropy.iter().all(|&b| b == 0));
            assert!(req.auth_token.iter().all(|&b| b == 0));

            // Credentials remain at generation 1 with new_host + new_identity intact.
            let g = srv.creds.read().unwrap();
            assert_eq!(g.generation, 1);
            assert_eq!(g.host_key.to_bytes(), new_host.verifying_key().to_bytes());
            assert_eq!(
                g.identity.verifying_key().to_bytes().as_slice(),
                new_key.as_slice()
            );
            assert_eq!(g.boot.as_ref().unwrap().as_slice(), &tok);

            // Entropy file received exact unique 64 bytes (untouched by stale replay).
            let written = std::fs::read(&ent_path).unwrap();
            assert_eq!(written.as_slice(), &ent);
            assert!(seen_entropy.insert(written));
        }
        unsafe {
            std::env::remove_var("KIDO_AGENT_ENTROPY_PATH");
        }
        assert_eq!(seen_entropy.len(), 10);
        assert_eq!(seen_agent_keys.len(), 10);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
