mod auth;
mod exec;
mod linux_init;
mod notify;
mod proto;
mod user;

use std::env;
use std::ffi::CString;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use zeroize::{Zeroize, Zeroizing};

use crate::auth::{
    AuthInfo, MAX_PRE_AUTH, PRE_AUTH_TIMEOUT, Pending, PrevRetryExpect, RateLog, SelectedAuthCreds,
};
use crate::notify::{MountTable, SysMounts};
use crate::proto::{
    AgentIdentity, DEFAULT_PORT, ERR_PQ_REQUIRED, ERR_UNAUTHORIZED, FORK_ENTROPY_SIZE,
    FORK_TOKEN_SIZE, FORK_TX_ID_SIZE, FRAME_RESPONSE, Hello, HostKey, MLDSA87_PK_SIZE,
    MlDsa87VerifyingKey, OP_EXEC, OP_FORK_INIT, OP_NOTIFY, OP_PING, OP_SHUTDOWN, RekeyPolicy,
    Request, Response, VERSION, VERSION_V3,
};

const MIN_MAX_CONNS: usize = 256;
const FD_RESERVE: u64 = (MAX_PRE_AUTH as u64) + 64;
const FDS_PER_SESSION: u64 = 8;
const NOFILE_INF_FALLBACK: u64 = 65_536;
const MAX_PRE_AUTH_WORKERS: usize = MAX_PRE_AUTH * 2;
const SESSION_THREAD_STACK_BYTES: usize = 1024 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 16 * 1024;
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
    pub key_pq: String,
    pub key_pq_file: String,
    pub require_pq: bool,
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

fn parse_bool_flag(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

fn parse_bootargs_bytes(raw: &[u8]) -> BootConfig {
    let mut c = BootConfig {
        key: String::new(),
        key_pq: String::new(),
        key_pq_file: String::new(),
        require_pq: false,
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
            "kido_key_pq" => c.key_pq = v.to_string(),
            "kido_key_pq_file" => c.key_pq_file = v.to_string(),
            "kido_require_pq" => c.require_pq = parse_bool_flag(v),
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
    key_pq: String,
    key_pq_file: String,
    require_pq: bool,
    secret: Zeroizing<String>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    init: bool,
}

fn parse_flags() -> CliFlags {
    let mut flags = CliFlags {
        listen: String::new(),
        key: String::new(),
        key_pq: String::new(),
        key_pq_file: String::new(),
        require_pq: false,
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
        if stripped == "require-pq" {
            flags.require_pq = true;
            continue;
        }
        let (name, val) = if let Some((n, v)) = stripped.split_once('=') {
            (n, v.to_string())
        } else {
            match stripped {
                "listen" | "key" | "key-pq" | "key-pq-file" | "secret" => {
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
            "key-pq" => flags.key_pq = val,
            "key-pq-file" => flags.key_pq_file = val,
            "require-pq" => flags.require_pq = parse_bool_flag(&val),
            "secret" => {
                flags.secret.zeroize();
                *flags.secret = val;
            }
            "init" => flags.init = parse_bool_flag(&val),
            _ if tolerant => {}
            _ => fatal(&format!("unknown flag: {arg}")),
        }
    }
    flags
}

fn open_regular_key_file_no_symlinks(path: &str) -> Result<std::fs::File, String> {
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(format!("invalid key file path {path:?}"));
    }
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err(format!("key file path {path:?} must be absolute"));
    }
    let mut components: Vec<CString> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => {
                let c_seg = CString::new(seg.as_bytes())
                    .map_err(|_| format!("invalid key file path component in {path:?}"))?;
                components.push(c_seg);
            }
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err(format!(
                    "key file path {path:?} must not contain traversal components"
                ));
            }
        }
    }
    if components.is_empty() {
        return Err(format!("key file path {path:?} is a directory"));
    }

    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(format!("open /: {}", io::Error::last_os_error()));
    }
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };

    for seg in &components[..components.len() - 1] {
        let next_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(format!(
                "open key file directory for {path}: {}",
                io::Error::last_os_error()
            ));
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
    }

    let leaf = components.last().expect("non-empty components");
    let raw_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(format!("open {path}: {}", io::Error::last_os_error()));
    }
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw_fd) });
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("key file {path} is not a regular file"));
    }
    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err(format!(
            "key file {path} exceeds {MAX_KEY_FILE_BYTES} bytes"
        ));
    }
    Ok(file)
}

fn read_bounded_key_file(path: &str) -> Result<String, String> {
    use std::io::Read;
    let f = open_regular_key_file_no_symlinks(path)?;
    let mut buf = Vec::new();
    f.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {path}: {e}"))?;
    if buf.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(format!("key file {path} exceeds {MAX_KEY_FILE_BYTES} bytes"));
    }
    let text = String::from_utf8(buf).map_err(|_| format!("key file {path} is not valid UTF-8"))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(format!("key file {path} is empty"));
    }
    Ok(trimmed.to_string())
}

fn resolve_host_key(
    key_pq: &str,
    key_pq_file: &str,
    legacy_key: &str,
    require_pq_flag: bool,
) -> Result<(HostKey, bool), String> {
    if !key_pq.trim().is_empty() {
        let host = HostKey::parse_pq(key_pq)?;
        return Ok((host, true));
    }
    if !key_pq_file.trim().is_empty() {
        let text = read_bounded_key_file(key_pq_file.trim())?;
        let host = HostKey::parse_pq(&text)?;
        return Ok((host, true));
    }
    if !legacy_key.trim().is_empty() {
        let host = HostKey::parse_any(legacy_key)?;
        if host.is_pq() {
            return Ok((host, true));
        }
        if require_pq_flag {
            return Err(ERR_PQ_REQUIRED.to_string());
        }
        return Ok((host, false));
    }
    if require_pq_flag {
        return Err(format!(
            "{ERR_PQ_REQUIRED} (provision --key-pq / --key-pq-file / kido_key_pq)"
        ));
    }
    Err("not a base64url ML-DSA-87 or ed25519 public key".to_string())
}

struct PendingForkTx {
    tx_id: Zeroizing<[u8; FORK_TX_ID_SIZE]>,
    prev_host_key: HostKey,
    prev_identity: AgentIdentity,
    new_host_key: HostKey,
    new_agent_pub: Zeroizing<Vec<u8>>,
    generation: u64,
}

impl PendingForkTx {
    fn matches(&self, req: &Request, auth_host_key: &HostKey) -> bool {
        let new_host_bytes = self.new_host_key.as_bytes();
        let prev_host_bytes = self.prev_host_key.as_bytes();
        let auth_host_bytes = auth_host_key.as_bytes();
        if req.fork_tx_id.len() != FORK_TX_ID_SIZE
            || req.new_host_key.len() != new_host_bytes.len()
            || auth_host_bytes.len() != prev_host_bytes.len()
        {
            return false;
        }
        let tx_ok = proto::ct_eq(&req.fork_tx_id, &*self.tx_id);
        let new_host_ok = proto::ct_eq(&req.new_host_key, new_host_bytes);
        let prev_host_ok = proto::ct_eq(auth_host_bytes, prev_host_bytes);
        tx_ok & new_host_ok & prev_host_ok
    }
}

struct AgentCreds {
    host_key: HostKey,
    identity: AgentIdentity,
    boot: Option<Zeroizing<Vec<u8>>>,
    require_pq: bool,
    rekey_policy: RekeyPolicy,
    generation: u64,
    pending_fork: Option<PendingForkTx>,
}

struct Server {
    creds: RwLock<AgentCreds>,
    fork_init_mu: Mutex<()>,
    has_pending_fork: AtomicBool,
    pending: Pending,
    live_pre_auth: AtomicUsize,
    active_conns: AtomicUsize,
    max_conns: usize,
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

    fn select_auth_creds(&self, h: &Hello) -> SelectedAuthCreds {
        let g = self.creds.read().unwrap_or_else(|e| e.into_inner());
        let require_pq = g.require_pq || g.host_key.is_pq();
        if let Some(ref pf) = g.pending_fork {
            let cur_pub = g.identity.public_key_bytes();
            let prev_pub = pf.prev_identity.public_key_bytes();
            if h.agent_key.len() == prev_pub.len()
                && !proto::ct_eq(&h.agent_key, &cur_pub)
                && proto::ct_eq(&h.agent_key, &prev_pub)
            {
                return SelectedAuthCreds {
                    identity: pf.prev_identity.clone_key(),
                    boot: None,
                    host_key: pf.prev_host_key.clone(),
                    require_pq: require_pq || pf.prev_host_key.is_pq(),
                    rekey_policy: g.rekey_policy,
                    snap_gen: g.generation,
                    prev_retry: Some(PrevRetryExpect {
                        tx_id: Zeroizing::new(*pf.tx_id),
                        new_host_key: pf.new_host_key.clone(),
                    }),
                };
            }
        }
        SelectedAuthCreds {
            identity: g.identity.clone_key(),
            boot: g.boot.as_ref().map(|b| Zeroizing::new((**b).clone())),
            host_key: g.host_key.clone(),
            require_pq,
            rekey_policy: g.rekey_policy,
            snap_gen: g.generation,
            prev_retry: None,
        }
    }

    fn confirm_pending_fork(&self, auth_gen: u64) {
        if !self.has_pending_fork.load(Ordering::Acquire) {
            return;
        }
        let _fork_guard = self.fork_init_mu.lock().unwrap_or_else(|e| e.into_inner());
        let mut g = self.creds.write().unwrap_or_else(|e| e.into_inner());
        if let Some(ref pf) = g.pending_fork
            && auth_gen.wrapping_sub(pf.generation) < (1u64 << 63)
        {
            g.pending_fork = None;
            self.has_pending_fork.store(false, Ordering::Release);
        }
    }

    fn serve(self: Arc<Self>, conn_id: u64, stream: Arc<TcpStream>, pre_auth_permit: OwnedPreAuthPermit) {
        let _ = stream.set_nodelay(true);
        let deadline = Instant::now() + PRE_AUTH_TIMEOUT;

        let peer = stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".into());
        let auth_res = auth::authenticate(
            |h| self.select_auth_creds(h),
            &self.pending,
            conn_id,
            Arc::clone(&stream),
            deadline,
        );
        self.pending.remove(conn_id);
        drop(pre_auth_permit);

        let (mut req, mut cw, cr, auth_info) = match auth_res {
            Ok(v) => v,
            Err(e) => {
                self.refusals.log(&format!("{peer}: {e}"));
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
        };

        if !auth_info.used_prev_key && req.op != OP_FORK_INIT {
            self.confirm_pending_fork(auth_info.snap_gen);
        }

        let limit = self.max_conns.max(1);
        let Some(_permit) = CounterPermit::try_acquire(&self.active_conns, limit) else {
            req.entropy.zeroize();
            req.auth_token.zeroize();
            req.fork_tx_id.zeroize();
            self.refusals
                .log(&format!("refusing {peer}: {limit} sessions open"));
            let _ = cw.write_message(FRAME_RESPONSE, &Response::err("too many sessions"));
            let _ = stream.shutdown(Shutdown::Both);
            return;
        };
        cw.writer_mut().set_deadline(None);

        match req.op.as_str() {
            OP_PING => {
                let _ = cw.write_message(FRAME_RESPONSE, &Response::ok_version_for(auth_info.is_pq));
            }
            OP_FORK_INIT => {
                let resp = self.handle_fork_init(&mut req, &auth_info);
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
                let _ = cw.write_message(FRAME_RESPONSE, &Response::ok_version_for(auth_info.is_pq));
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

    fn handle_fork_init(&self, req: &mut Request, auth_info: &AuthInfo) -> Response {
        let _fork_guard = self.fork_init_mu.lock().unwrap_or_else(|e| e.into_inner());
        let res = (|| -> Result<Response, String> {
            let require_pq_fork: bool;
            {
                let g = self.creds.read().unwrap_or_else(|e| e.into_inner());
                require_pq_fork = g.require_pq || g.host_key.is_pq() || auth_info.is_pq;
                if auth_info.used_prev_key {
                    if let Some(ref pf) = g.pending_fork
                        && pf.generation == auth_info.snap_gen
                        && pf.matches(req, &auth_info.auth_host_key)
                    {
                        return Ok(Response::ok_fork_init_bytes(
                            pf.new_host_key.is_pq(),
                            (*pf.new_agent_pub).clone(),
                        ));
                    }
                    return Err(ERR_UNAUTHORIZED.to_string());
                }
                if g.generation != auth_info.snap_gen {
                    if let Some(ref pf) = g.pending_fork
                        && pf.generation == g.generation
                        && g.generation == auth_info.snap_gen.wrapping_add(1)
                        && pf.matches(req, &auth_info.auth_host_key)
                    {
                        return Ok(Response::ok_fork_init_bytes(
                            pf.new_host_key.is_pq(),
                            (*pf.new_agent_pub).clone(),
                        ));
                    }
                    return Err("stale fork_init: credentials already rotated".to_string());
                }
            }
            if req.entropy.len() != FORK_ENTROPY_SIZE {
                return Err(format!(
                    "fork_init requires {FORK_ENTROPY_SIZE} bytes of entropy"
                ));
            }
            let new_host_key = if require_pq_fork {
                if req.new_host_key.len() != MLDSA87_PK_SIZE {
                    return Err(format!(
                        "fork_init requires {MLDSA87_PK_SIZE}-byte ML-DSA-87 new_host_key ({ERR_PQ_REQUIRED})"
                    ));
                }
                let vk = MlDsa87VerifyingKey::from_bytes(&req.new_host_key)
                    .map_err(|_| "fork_init invalid ML-DSA-87 new_host_key".to_string())?;
                HostKey::MlDsa87(Box::new(vk))
            } else if req.new_host_key.len() == MLDSA87_PK_SIZE {
                let vk = MlDsa87VerifyingKey::from_bytes(&req.new_host_key)
                    .map_err(|_| "fork_init invalid ML-DSA-87 new_host_key".to_string())?;
                HostKey::MlDsa87(Box::new(vk))
            } else {
                let host_arr: [u8; 32] = req
                    .new_host_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| "fork_init requires 32-byte ed25519 new_host_key".to_string())?;
                let vk = VerifyingKey::from_bytes(&host_arr)
                    .map_err(|_| "fork_init invalid ed25519 new_host_key".to_string())?;
                HostKey::Ed25519(vk)
            };
            let expected_tok_ok = req.auth_token.len() == FORK_TOKEN_SIZE
                || (new_host_key.is_pq()
                    && req.auth_token.len() == kido_auth_pq::BOOT_SECRET_V3_SIZE);
            if !expected_tok_ok {
                return Err(format!(
                    "fork_init requires {FORK_TOKEN_SIZE}-byte (or {}-byte v3) auth_token",
                    kido_auth_pq::BOOT_SECRET_V3_SIZE
                ));
            }
            let token_vec = Zeroizing::new(req.auth_token.clone());
            let tx_id_opt: Option<Zeroizing<[u8; FORK_TX_ID_SIZE]>> = if req.fork_tx_id.is_empty() {
                None
            } else {
                if req.fork_tx_id.len() != FORK_TX_ID_SIZE {
                    return Err(format!("fork_init fork_tx_id must be {FORK_TX_ID_SIZE} bytes"));
                }
                let mut tx_arr = Zeroizing::new([0u8; FORK_TX_ID_SIZE]);
                tx_arr.copy_from_slice(&req.fork_tx_id);
                Some(tx_arr)
            };

            inject_guest_entropy(&req.entropy)?;
            if linux_init::is_sane_unix_time(req.unix_time) {
                set_guest_time(req.unix_time);
            }
            let new_identity = AgentIdentity::generate_for_host_key(&new_host_key)?;
            let new_pub = new_identity.public_key_bytes();
            let new_is_pq = new_host_key.is_pq();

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
            if g.generation != auth_info.snap_gen {
                return Err("stale fork_init: credentials already rotated".to_string());
            }
            let next_gen = g.generation.wrapping_add(1);
            let old_host_key = std::mem::replace(&mut g.host_key, new_host_key.clone());
            let old_identity = std::mem::replace(&mut g.identity, new_identity);
            g.require_pq = g.require_pq || new_is_pq;
            g.boot = Some(token_vec);
            g.generation = next_gen;
            if let Some(tx_id) = tx_id_opt {
                g.pending_fork = Some(PendingForkTx {
                    tx_id,
                    prev_host_key: old_host_key,
                    prev_identity: old_identity,
                    new_host_key,
                    new_agent_pub: Zeroizing::new(new_pub.clone()),
                    generation: next_gen,
                });
                self.has_pending_fork.store(true, Ordering::Release);
            } else {
                drop(old_identity);
                g.pending_fork = None;
                self.has_pending_fork.store(false, Ordering::Release);
            }
            Ok(Response::ok_fork_init_bytes(new_is_pq, new_pub))
        })();

        req.entropy.zeroize();
        req.auth_token.zeroize();
        req.fork_tx_id.zeroize();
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

fn compute_max_conns(nofile: Option<u64>, env_override: Option<&str>) -> usize {
    let override_val = env_override
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|&n| n > 0);
    let Some(raw_nofile) = nofile else {
        return override_val.unwrap_or(MIN_MAX_CONNS);
    };
    let eff_nofile = if raw_nofile == libc::RLIM_INFINITY {
        NOFILE_INF_FALLBACK
    } else {
        raw_nofile
    };
    let safe_max = usize::try_from(eff_nofile.saturating_sub(FD_RESERVE) / FDS_PER_SESSION)
        .unwrap_or(usize::MAX)
        .max(1);
    match override_val {
        Some(n) => n.min(safe_max),
        None => safe_max,
    }
}

fn probe_max_conns() -> usize {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let nofile = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
        Some(rl.rlim_cur)
    } else {
        None
    };
    let env_val = env::var("KIDO_AGENT_MAX_CONNS").ok();
    compute_max_conns(nofile, env_val.as_deref())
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
    if flags.key_pq.is_empty() {
        flags.key_pq = ba.key_pq;
    }
    if flags.key_pq.is_empty()
        && let Ok(env_pq) = env::var("KIDO_AGENT_PQ_KEY")
    {
        flags.key_pq = env_pq;
    }
    if flags.key_pq_file.is_empty() {
        flags.key_pq_file = ba.key_pq_file;
    }
    if flags.key_pq_file.is_empty()
        && let Ok(env_file) = env::var("KIDO_AGENT_PQ_KEY_FILE")
    {
        flags.key_pq_file = env_file;
    }
    if !flags.require_pq {
        flags.require_pq = ba.require_pq
            || env::var("KIDO_AGENT_REQUIRE_PQ")
                .map(|v| parse_bool_flag(&v))
                .unwrap_or(false);
    }
    if flags.secret.is_empty() {
        *flags.secret = std::mem::take(&mut *ba.secret);
    }
    ba.secret.zeroize();

    let (host_key, require_pq) = resolve_host_key(
        &flags.key_pq,
        &flags.key_pq_file,
        &flags.key,
        flags.require_pq,
    )
    .unwrap_or_else(|e| {
        fatal(&format!(
            "host key: {e} (pass kido_key_pq / kido_key_pq_file / kido_key in boot-args; --key-pq / --key for tests)"
        ))
    });
    let boot = if flags.secret.is_empty() {
        log_line(
            "no kido_secret in the boot-args: kido will not accept this agent at its first contact",
        );
        None
    } else {
        let parsed = proto::parse_secret_bytes(&flags.secret)
            .unwrap_or_else(|e| fatal(&format!("kido_secret: {e}")));
        Some(parsed)
    };
    flags.secret.zeroize();

    let identity = AgentIdentity::generate_for_host_key(&host_key)
        .unwrap_or_else(|e| fatal(&format!("generate agent identity: {e}")));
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
    if require_pq {
        log_line(&format!(
            "listening on {addr} (protocol {VERSION_V3}, ML-KEM-1024+X25519, ML-DSA-87, HKDF-SHA512, AES-256-GCM+rekey, strict PQ)"
        ));
    } else {
        log_line(&format!(
            "listening on {addr} (protocol {VERSION}, key authentication, sealed channel)"
        ));
    }

    let max_conns = probe_max_conns();
    let server = Arc::new(Server {
        creds: RwLock::new(AgentCreds {
            host_key,
            identity,
            boot,
            require_pq,
            rekey_policy: RekeyPolicy::default(),
            generation: 0,
            pending_fork: None,
        }),
        fork_init_mu: Mutex::new(()),
        has_pending_fork: AtomicBool::new(false),
        pending: Pending::default(),
        live_pre_auth: AtomicUsize::new(0),
        active_conns: AtomicUsize::new(0),
        max_conns,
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
                .stack_size(SESSION_THREAD_STACK_BYTES)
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
    use crate::proto::MlDsa87SigningKey;
    use ed25519_dalek::SigningKey;
    use rand_core::{OsRng, RngCore};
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

    static TEST_ENV_MU: Mutex<()> = Mutex::new(());

    #[test]
    fn fork_init_rotates_keys_writes_unique_entropy_and_rejects_malformed() {
        use std::sync::atomic::AtomicUsize;

        let _env_guard = TEST_ENV_MU.lock().unwrap_or_else(|e| e.into_inner());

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
                    host_key: HostKey::Ed25519(base_host.verifying_key()),
                    identity: AgentIdentity::Ed25519(Box::new(SigningKey::from_bytes(
                        &base_ident.to_bytes(),
                    ))),
                    boot: Some(Zeroizing::new(vec![0x42u8; 32])),
                    require_pq: false,
                    rekey_policy: RekeyPolicy::default(),
                    generation: 0,
                    pending_fork: None,
                }),
                fork_init_mu: Mutex::new(()),
                has_pending_fork: AtomicBool::new(false),
                pending: Pending::default(),
                live_pre_auth: AtomicUsize::new(0),
                active_conns: AtomicUsize::new(0),
                max_conns: MIN_MAX_CONNS,
                refusals: RateLog::default(),
                halt: Once::new(),
                mounts: Arc::new(SysMounts),
                notify_conn: Mutex::new(None),
                notify_send: Mutex::new(()),
                notify_log: RateLog::default(),
            };
            let base_auth = AuthInfo {
                snap_gen: 0,
                used_prev_key: false,
                auth_host_key: HostKey::Ed25519(base_host.verifying_key()),
                is_pq: false,
            };

            // Malformed entropy length must fail without mutating credentials or generation.
            let mut bad_req = Request {
                op: OP_FORK_INIT.to_string(),
                entropy: vec![0xAA; 16],
                new_host_key: vec![0u8; 32],
                auth_token: vec![0u8; FORK_TOKEN_SIZE],
                ..Default::default()
            };
            let bad_resp = srv.handle_fork_init(&mut bad_req, &base_auth);
            assert!(!bad_resp.ok);
            assert_eq!(srv.creds.read().unwrap().generation, 0);
            assert_eq!(
                srv.creds.read().unwrap().host_key.as_bytes(),
                base_host.verifying_key().as_bytes()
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
            let resp = srv.handle_fork_init(&mut req, &base_auth);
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
            let stale_resp = srv.handle_fork_init(&mut stale_req, &base_auth);
            assert!(!stale_resp.ok);
            assert!(stale_req.entropy.iter().all(|&b| b == 0));
            assert!(stale_req.auth_token.iter().all(|&b| b == 0));

            // Request secret buffers were zeroized after handling.
            assert!(req.entropy.iter().all(|&b| b == 0));
            assert!(req.auth_token.iter().all(|&b| b == 0));

            // Credentials remain at generation 1 with new_host + new_identity intact.
            let g = srv.creds.read().unwrap();
            assert_eq!(g.generation, 1);
            assert_eq!(g.host_key.as_bytes(), new_host.verifying_key().as_bytes());
            assert_eq!(g.identity.public_key_bytes().as_slice(), new_key.as_slice());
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

    #[derive(Debug, serde::Deserialize)]
    struct WireChallenge {
        #[serde(default)]
        nonce: Option<String>,
        #[serde(default)]
        key: Option<String>,
        #[serde(default)]
        eph: Option<String>,
        #[serde(default)]
        sig: Option<String>,
        #[serde(default)]
        proof: Option<String>,
    }

    #[derive(Debug, serde::Deserialize)]
    struct WireResponse {
        ok: bool,
        #[serde(default)]
        error: String,
        #[serde(default)]
        new_agent_key: Option<String>,
    }

    #[derive(Debug)]
    enum ClientRpcErr {
        AgentIdentityMismatch,
        DroppedBeforeReply,
        #[allow(dead_code)]
        Other(String),
    }

    fn client_wire_rpc(
        addr: std::net::SocketAddr,
        host_priv: &SigningKey,
        expected_agent_pub: Option<&[u8; 32]>,
        hello_agent_key: Option<&[u8]>,
        req: &Request,
        drop_before_reply: bool,
    ) -> Result<([u8; 32], Option<String>, WireResponse), ClientRpcErr> {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;
        use ed25519_dalek::{Signature, Signer};
        use std::io::BufReader;
        use x25519_dalek::{EphemeralSecret, PublicKey as X25519Pub};

        let stream = TcpStream::connect(addr).map_err(|e| ClientRpcErr::Other(e.to_string()))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let mut reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|e| ClientRpcErr::Other(e.to_string()))?,
        );
        let mut writer = stream;

        let eph = EphemeralSecret::random_from_rng(OsRng);
        let ec = X25519Pub::from(&eph);
        let mut cn = [0u8; proto::NONCE_SIZE];
        OsRng.fill_bytes(&mut cn);

        let hello_json = match hello_agent_key {
            Some(ak) => serde_json::json!({
                "op": proto::OP_HELLO,
                "nonce": B64.encode(cn),
                "eph": B64.encode(ec.as_bytes()),
                "agent_key": B64.encode(ak),
            }),
            None => serde_json::json!({
                "op": proto::OP_HELLO,
                "nonce": B64.encode(cn),
                "eph": B64.encode(ec.as_bytes()),
            }),
        };
        proto::write_line(&mut writer, &hello_json)
            .map_err(|e| ClientRpcErr::Other(e.to_string()))?;

        let ch_line =
            proto::read_line_bounded(&mut reader).map_err(|e| ClientRpcErr::Other(e.to_string()))?;
        let ch: WireChallenge =
            serde_json::from_slice(&ch_line).map_err(|e| ClientRpcErr::Other(e.to_string()))?;
        let an = B64
            .decode(ch.nonce.as_deref().unwrap_or(""))
            .map_err(|e| ClientRpcErr::Other(e.to_string()))?;
        let key_vec = B64
            .decode(ch.key.as_deref().unwrap_or(""))
            .map_err(|e| ClientRpcErr::Other(e.to_string()))?;
        let ea_vec = B64
            .decode(ch.eph.as_deref().unwrap_or(""))
            .map_err(|e| ClientRpcErr::Other(e.to_string()))?;
        let sig_vec = B64
            .decode(ch.sig.as_deref().unwrap_or(""))
            .map_err(|e| ClientRpcErr::Other(e.to_string()))?;

        let agent_key: [u8; 32] = key_vec
            .try_into()
            .map_err(|_| ClientRpcErr::AgentIdentityMismatch)?;
        if let Some(exp) = expected_agent_pub
            && !proto::ct_eq(&agent_key, exp)
        {
            return Err(ClientRpcErr::AgentIdentityMismatch);
        }
        let ea: [u8; 32] = ea_vec
            .try_into()
            .map_err(|_| ClientRpcErr::AgentIdentityMismatch)?;
        let sig_bytes: [u8; 64] = sig_vec
            .try_into()
            .map_err(|_| ClientRpcErr::AgentIdentityMismatch)?;

        let tr = proto::transcript_hash(&cn, ec.as_bytes(), &an, &ea, &agent_key);
        let agent_vk = VerifyingKey::from_bytes(&agent_key)
            .map_err(|_| ClientRpcErr::AgentIdentityMismatch)?;
        let mut agent_msg = Vec::with_capacity(proto::AGENT_DOMAIN.len() + 32);
        agent_msg.extend_from_slice(proto::AGENT_DOMAIN);
        agent_msg.extend_from_slice(&tr);
        agent_vk
            .verify_strict(&agent_msg, &Signature::from_bytes(&sig_bytes))
            .map_err(|_| ClientRpcErr::AgentIdentityMismatch)?;

        let shared = eph.diffie_hellman(&X25519Pub::from(ea));
        assert!(shared.was_contributory());
        let (mut cw, mut cr) = proto::new_channel_pair(shared.as_bytes(), tr, true, writer, reader);

        let req_bytes =
            serde_json::to_vec(req).map_err(|e| ClientRpcErr::Other(e.to_string()))?;
        let mut sign_msg = Vec::with_capacity(proto::REQUEST_DOMAIN.len() + 32 + req_bytes.len());
        sign_msg.extend_from_slice(proto::REQUEST_DOMAIN);
        sign_msg.extend_from_slice(&tr);
        sign_msg.extend_from_slice(&req_bytes);
        let sig = host_priv.sign(&sign_msg);
        let signed = format!(
            r#"{{"sig":"{}","req":{}}}"#,
            B64.encode(sig.to_bytes()),
            std::str::from_utf8(&req_bytes).unwrap()
        );
        cw.write_frame(proto::FRAME_REQUEST, signed.as_bytes())
            .map_err(|e| ClientRpcErr::Other(e.to_string()))?;

        if drop_before_reply {
            drop(cw);
            drop(cr);
            return Err(ClientRpcErr::DroppedBeforeReply);
        }

        let (typ, payload) = cr
            .read_frame()
            .map_err(|e| ClientRpcErr::Other(e.to_string()))?;
        if typ != FRAME_RESPONSE {
            return Err(ClientRpcErr::Other(format!("unexpected frame {typ}")));
        }
        let resp: WireResponse =
            serde_json::from_slice(&payload).map_err(|e| ClientRpcErr::Other(e.to_string()))?;
        Ok((agent_key, ch.proof, resp))
    }

    #[test]
    fn fork_init_idempotency_drop_reply_security_and_post_confirm_wipe() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;

        let _env_guard = TEST_ENV_MU.lock().unwrap_or_else(|e| e.into_inner());

        let dir = std::env::temp_dir().join(format!(
            "kido-agent-rs-idempotent-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ent_path = dir.join("entropy.bin");
        std::fs::File::create(&ent_path).unwrap();
        unsafe {
            std::env::set_var("KIDO_AGENT_ENTROPY_PATH", &ent_path);
            std::env::set_var("KIDO_AGENT_TEST_MAIN", "1");
        }

        let old_host = SigningKey::generate(&mut OsRng);
        let old_ident = SigningKey::generate(&mut OsRng);
        let old_agent_pub = old_ident.verifying_key().to_bytes();

        let srv = Arc::new(Server {
            creds: RwLock::new(AgentCreds {
                host_key: HostKey::Ed25519(old_host.verifying_key()),
                identity: AgentIdentity::Ed25519(Box::new(SigningKey::from_bytes(
                    &old_ident.to_bytes(),
                ))),
                boot: Some(Zeroizing::new(vec![0x33u8; 32])),
                require_pq: false,
                rekey_policy: RekeyPolicy::default(),
                generation: 0,
                pending_fork: None,
            }),
            fork_init_mu: Mutex::new(()),
            has_pending_fork: AtomicBool::new(false),
            pending: Pending::default(),
            live_pre_auth: AtomicUsize::new(0),
            active_conns: AtomicUsize::new(0),
            max_conns: MIN_MAX_CONNS,
            refusals: RateLog::default(),
            halt: Once::new(),
            mounts: Arc::new(SysMounts),
            notify_conn: Mutex::new(None),
            notify_send: Mutex::new(()),
            notify_log: RateLog::default(),
        });

        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        ln.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv_bg = Arc::clone(&srv);
        let accept_thread = thread::spawn(move || {
            let mut cid = 1u64;
            while !stop_bg.load(Ordering::Relaxed) {
                match ln.accept() {
                    Ok((st, _)) => {
                        let _ = st.set_nonblocking(false);
                        let st = Arc::new(st);
                        srv_bg.pending.add(cid, Arc::clone(&st));
                        let permit = srv_bg.acquire_pre_auth_worker().unwrap();
                        let s = Arc::clone(&srv_bg);
                        let id = cid;
                        cid += 1;
                        thread::spawn(move || s.serve(id, st, permit));
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });

        let new_host = SigningKey::generate(&mut OsRng);
        let mut ent1 = [0u8; FORK_ENTROPY_SIZE];
        let mut tok1 = [0u8; FORK_TOKEN_SIZE];
        let mut tx_id = [0u8; FORK_TX_ID_SIZE];
        OsRng.fill_bytes(&mut ent1);
        OsRng.fill_bytes(&mut tok1);
        OsRng.fill_bytes(&mut tx_id);

        let fork_req = Request {
            op: OP_FORK_INIT.into(),
            entropy: ent1.to_vec(),
            new_host_key: new_host.verifying_key().to_bytes().to_vec(),
            auth_token: tok1.to_vec(),
            fork_tx_id: tx_id.to_vec(),
            ..Default::default()
        };

        // Test 1: Drop connection BEFORE reading reply; wait until server completed rotation.
        let drop_res = client_wire_rpc(
            addr,
            &old_host,
            Some(&old_agent_pub),
            Some(&old_agent_pub),
            &fork_req,
            true,
        );
        assert!(matches!(drop_res, Err(ClientRpcErr::DroppedBeforeReply)));

        let wait_deadline = Instant::now() + Duration::from_secs(5);
        while srv.creds.read().unwrap().generation != 1 {
            assert!(Instant::now() < wait_deadline, "timed out waiting for fork_init");
            thread::sleep(Duration::from_millis(1));
        }
        assert!(srv.has_pending_fork.load(Ordering::Acquire));
        let expected_new_agent_pub: [u8; 32] = srv
            .creds
            .read()
            .unwrap()
            .identity
            .public_key_bytes()
            .try_into()
            .unwrap();
        assert_ne!(expected_new_agent_pub, old_agent_pub);
        assert_eq!(std::fs::read(&ent_path).unwrap(), ent1);

        // Test 2 (Security rejection while pending_fork is active):
        // (2a) prev_host_key + different ForkTxID -> unauthorized, and Challenge.Proof omitted.
        let mut bad_tx = tx_id;
        bad_tx[0] ^= 0x80;
        let mut bad_tx_req = fork_req.clone();
        bad_tx_req.fork_tx_id = bad_tx.to_vec();
        let (_, proof_a, r) = client_wire_rpc(
            addr,
            &old_host,
            Some(&old_agent_pub),
            Some(&old_agent_pub),
            &bad_tx_req,
            false,
        )
        .unwrap();
        assert!(proof_a.is_none(), "prev_identity challenge must omit boot proof");
        assert!(!r.ok && r.error == ERR_UNAUTHORIZED);

        // (2b) prev_host_key + empty ForkTxID -> unauthorized.
        let mut empty_tx_req = fork_req.clone();
        empty_tx_req.fork_tx_id.clear();
        let (_, _, r) = client_wire_rpc(
            addr,
            &old_host,
            Some(&old_agent_pub),
            Some(&old_agent_pub),
            &empty_tx_req,
            false,
        )
        .unwrap();
        assert!(!r.ok && r.error == ERR_UNAUTHORIZED);

        // (2c) prev_host_key + same ForkTxID + different NewHostKey -> unauthorized.
        let other_host = SigningKey::generate(&mut OsRng);
        let mut bad_host_req = fork_req.clone();
        bad_host_req.new_host_key = other_host.verifying_key().to_bytes().to_vec();
        let (_, _, r) = client_wire_rpc(
            addr,
            &old_host,
            Some(&old_agent_pub),
            Some(&old_agent_pub),
            &bad_host_req,
            false,
        )
        .unwrap();
        assert!(!r.ok && r.error == ERR_UNAUTHORIZED);

        // (2d) prev_host_key + OpPing -> unauthorized.
        let ping_with_tx = Request {
            op: OP_PING.into(),
            fork_tx_id: tx_id.to_vec(),
            ..Default::default()
        };
        let (_, _, r) = client_wire_rpc(
            addr,
            &old_host,
            Some(&old_agent_pub),
            Some(&old_agent_pub),
            &ping_with_tx,
            false,
        )
        .unwrap();
        assert!(!r.ok && r.error == ERR_UNAUTHORIZED);

        // (2e) prev_host_key + OpExec / OpShutdown / unknown op -> unauthorized.
        let exec_with_tx = Request {
            op: OP_EXEC.into(),
            args: vec!["/bin/echo".into(), "nope".into()],
            fork_tx_id: tx_id.to_vec(),
            ..Default::default()
        };
        let (_, _, r) = client_wire_rpc(
            addr,
            &old_host,
            Some(&old_agent_pub),
            Some(&old_agent_pub),
            &exec_with_tx,
            false,
        )
        .unwrap();
        assert!(!r.ok && r.error == ERR_UNAUTHORIZED);

        let shutdown_with_tx = Request {
            op: OP_SHUTDOWN.into(),
            fork_tx_id: tx_id.to_vec(),
            ..Default::default()
        };
        let (_, _, r) = client_wire_rpc(
            addr,
            &old_host,
            Some(&old_agent_pub),
            Some(&old_agent_pub),
            &shutdown_with_tx,
            false,
        )
        .unwrap();
        assert!(!r.ok && r.error == ERR_UNAUTHORIZED);

        // (2e2) Malformed non-32-byte Hello.agent_key must not select prev_identity.
        let malformed_hello = client_wire_rpc(
            addr,
            &old_host,
            Some(&old_agent_pub),
            Some(&[0x42u8; 16]),
            &fork_req,
            false,
        );
        assert!(matches!(malformed_hello, Err(ClientRpcErr::AgentIdentityMismatch)));

        // (2f) Cross-domain mix: prev_agent_pub Hello + new_host signature -> unauthorized.
        let (_, _, r) = client_wire_rpc(
            addr,
            &new_host,
            Some(&old_agent_pub),
            Some(&old_agent_pub),
            &fork_req,
            false,
        )
        .unwrap();
        assert!(!r.ok && r.error == ERR_UNAUTHORIZED);

        // (2g) Cross-domain mix: new_agent_pub Hello + old_host signature -> unauthorized.
        let (_, _, r) = client_wire_rpc(
            addr,
            &old_host,
            Some(&expected_new_agent_pub),
            Some(&expected_new_agent_pub),
            &fork_req,
            false,
        )
        .unwrap();
        assert!(!r.ok && r.error == ERR_UNAUTHORIZED);

        // Legitimate retry with SAME ForkTxID & NewHostKey succeeds with exact cached key,
        // NO re-rotation, and NO duplicate entropy write.
        let mut retry_req = fork_req.clone();
        retry_req.entropy = vec![0xEE; FORK_ENTROPY_SIZE];
        let (_, retry_proof, retry_resp) = client_wire_rpc(
            addr,
            &old_host,
            Some(&old_agent_pub),
            Some(&old_agent_pub),
            &retry_req,
            false,
        )
        .unwrap();
        assert!(retry_proof.is_none());
        assert!(retry_resp.ok, "retry failed: {}", retry_resp.error);
        let got_new_pub = B64
            .decode(retry_resp.new_agent_key.as_deref().unwrap())
            .unwrap();
        assert_eq!(got_new_pub.as_slice(), &expected_new_agent_pub);
        assert_eq!(srv.creds.read().unwrap().generation, 1);
        assert_eq!(std::fs::read(&ent_path).unwrap(), ent1);

        // Concurrent stale-gen=0 retry with SAME ForkTxID & NewHostKey also returns cached key!
        let stale_same_auth = AuthInfo {
            snap_gen: 0,
            used_prev_key: false,
            auth_host_key: HostKey::Ed25519(old_host.verifying_key()),
            is_pq: false,
        };
        let mut same_req = retry_req.clone();
        let same_resp = srv.handle_fork_init(&mut same_req, &stale_same_auth);
        assert!(same_resp.ok);
        assert_eq!(
            same_resp.new_agent_key.as_deref(),
            Some(expected_new_agent_pub.as_slice())
        );
        assert!(same_req.fork_tx_id.iter().all(|&b| b == 0));

        // Test 3 (Post-confirmation wipe): first OpPing with new_host + new_agent_pub wipes pending_fork.
        let ping_req = Request {
            op: OP_PING.into(),
            ..Default::default()
        };
        let (_, _, ping_resp) = client_wire_rpc(
            addr,
            &new_host,
            Some(&expected_new_agent_pub),
            Some(&expected_new_agent_pub),
            &ping_req,
            false,
        )
        .unwrap();
        assert!(ping_resp.ok);
        assert!(!srv.has_pending_fork.load(Ordering::Acquire));
        assert!(srv.creds.read().unwrap().pending_fork.is_none());

        // Retrying OpForkInit with old creds + old ForkTxID AFTER confirmation MUST fail!
        let after_confirm = client_wire_rpc(
            addr,
            &old_host,
            Some(&old_agent_pub),
            Some(&old_agent_pub),
            &fork_req,
            false,
        );
        assert!(matches!(after_confirm, Err(ClientRpcErr::AgentIdentityMismatch)));

        let (_, _, after_confirm_new_hello) = client_wire_rpc(
            addr,
            &old_host,
            Some(&expected_new_agent_pub),
            Some(&expected_new_agent_pub),
            &fork_req,
            false,
        )
        .unwrap();
        assert!(!after_confirm_new_hello.ok && after_confirm_new_hello.error == ERR_UNAUTHORIZED);

        // Test 4 (Nested fork stale confirmation guard): gen 1 -> 2 pending_fork must NOT be wiped
        // by a stale confirm_pending_fork(1), and MUST be wiped by confirm_pending_fork(2).
        let nested_host = SigningKey::generate(&mut OsRng);
        let mut tx_id2 = [0u8; FORK_TX_ID_SIZE];
        OsRng.fill_bytes(&mut tx_id2);
        let nested_req = Request {
            op: OP_FORK_INIT.into(),
            entropy: vec![0x77; FORK_ENTROPY_SIZE],
            new_host_key: nested_host.verifying_key().to_bytes().to_vec(),
            auth_token: vec![0x88; FORK_TOKEN_SIZE],
            fork_tx_id: tx_id2.to_vec(),
            ..Default::default()
        };
        let (_, _, nested_resp) = client_wire_rpc(
            addr,
            &new_host,
            Some(&expected_new_agent_pub),
            Some(&expected_new_agent_pub),
            &nested_req,
            false,
        )
        .unwrap();
        assert!(nested_resp.ok);
        assert_eq!(srv.creds.read().unwrap().generation, 2);
        assert!(srv.has_pending_fork.load(Ordering::Acquire));

        srv.confirm_pending_fork(1);
        assert!(srv.has_pending_fork.load(Ordering::Acquire));
        assert!(srv.creds.read().unwrap().pending_fork.is_some());

        srv.confirm_pending_fork(2);
        assert!(!srv.has_pending_fork.load(Ordering::Acquire));
        assert!(srv.creds.read().unwrap().pending_fork.is_none());

        stop.store(true, Ordering::Relaxed);
        let _ = accept_thread.join();
        unsafe {
            std::env::remove_var("KIDO_AGENT_ENTROPY_PATH");
            std::env::remove_var("KIDO_AGENT_TEST_MAIN");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn max_conns_scales_from_nofile_and_keeps_pre_auth_guards() {
        // Pre-auth DoS guards must remain unchanged.
        assert_eq!(MAX_PRE_AUTH, 256);
        assert_eq!(MAX_PRE_AUTH_WORKERS, 512);

        // Dynamic scaling from guest RLIMIT_NOFILE reserving FD_RESERVE=320 FDs at 8 FDs/session.
        assert_eq!(compute_max_conns(None, None), 256);
        assert_eq!(compute_max_conns(None, Some("1024")), 1024);
        assert_eq!(compute_max_conns(Some(0), None), 1);
        assert_eq!(compute_max_conns(Some(256), None), 1);
        assert_eq!(compute_max_conns(Some(512), None), 24);
        assert_eq!(compute_max_conns(Some(1024), None), 88);
        assert_eq!(compute_max_conns(Some(10_240), None), 1240);
        assert_eq!(compute_max_conns(Some(65_536), None), 8152);
        assert_eq!(compute_max_conns(Some(libc::RLIM_INFINITY), None), 8152);

        // KIDO_AGENT_MAX_CONNS override: 0/invalid uses dynamic; positive clamped to safe FD headroom.
        assert_eq!(compute_max_conns(Some(10_240), Some("0")), 1240);
        assert_eq!(compute_max_conns(Some(10_240), Some("invalid")), 1240);
        assert_eq!(compute_max_conns(Some(10_240), Some("1024")), 1024);
        assert_eq!(compute_max_conns(Some(10_240), Some("5000")), 1240);
        assert_eq!(compute_max_conns(Some(512), Some("4096")), 24);
    }

    #[test]
    fn resolve_host_key_enforces_fail_closed_pq_policy() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;

        let ed_host = SigningKey::generate(&mut OsRng);
        let ed_b64 = B64_URL.encode(ed_host.verifying_key().as_bytes());
        let pq_host = MlDsa87SigningKey::generate().unwrap();
        let pq_pk = pq_host.verifying_key();
        let pq_b64 = pq_pk.encode_b64url();
        let pq_prefixed = pq_pk.encode_prefixed();

        // Classical Ed25519 rejected when require_pq=true.
        assert_eq!(
            resolve_host_key("", "", &ed_b64, true).err().as_deref(),
            Some(ERR_PQ_REQUIRED)
        );
        // Classical Ed25519 allowed only when require_pq=false and no PQ key provisioned.
        let (hk, req_pq) = resolve_host_key("", "", &ed_b64, false).unwrap();
        assert!(!hk.is_pq() && !req_pq);

        // ML-DSA-87 via --key-pq or kido_key automatically enforces require_pq=true.
        let (hk_pq, req_pq) = resolve_host_key(&pq_b64, "", "", false).unwrap();
        assert!(hk_pq.is_pq() && req_pq);
        let (hk_prefixed, req_pq) = resolve_host_key("", "", &pq_prefixed, false).unwrap();
        assert!(hk_prefixed.is_pq() && req_pq);
        let (hk_raw, req_pq) = resolve_host_key("", "", &pq_b64, false).unwrap();
        assert!(hk_raw.is_pq() && req_pq);

        // ML-DSA-87 via --key-pq-file enforces require_pq=true and trims whitespace/newlines.
        let base_tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = base_tmp.join(format!("kido-agent-pq-keyfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("host.mldsa87.pub");
        std::fs::write(&path, format!("  {pq_prefixed}\r\n")).unwrap();
        let (hk_file, req_pq) =
            resolve_host_key("", path.to_str().unwrap(), "", false).unwrap();
        assert!(hk_file.is_pq() && req_pq);
        assert_eq!(hk_file.as_bytes(), pq_pk.as_bytes().as_slice());

        // Rejects classical Ed25519 placed inside --key-pq / --key-pq-file.
        assert!(resolve_host_key(&ed_b64, "", "", false).is_err());
        let bad_path = dir.join("ed.pub");
        std::fs::write(&bad_path, &ed_b64).unwrap();
        assert!(resolve_host_key("", bad_path.to_str().unwrap(), "", false).is_err());

        // Rejects relative paths, traversal components, leaf symlinks, symlinked parent dirs,
        // directories, FIFOs, oversized files, empty files, and invalid UTF-8.
        assert!(resolve_host_key("", "run/kido/host.pub", "", false).is_err());
        let trav = format!("{}/../{}/host.mldsa87.pub", dir.display(), dir.file_name().unwrap().to_str().unwrap());
        assert!(resolve_host_key("", &trav, "", false).is_err());

        let leaf_sym = dir.join("host.sym.pub");
        std::os::unix::fs::symlink(&path, &leaf_sym).unwrap();
        assert!(resolve_host_key("", leaf_sym.to_str().unwrap(), "", false).is_err());

        let real_sub = dir.join("real_kido");
        std::fs::create_dir_all(&real_sub).unwrap();
        let real_pub = real_sub.join("host.pub");
        std::fs::write(&real_pub, format!("{pq_prefixed}\n")).unwrap();
        let sym_sub = dir.join("sym_kido");
        std::os::unix::fs::symlink(&real_sub, &sym_sub).unwrap();
        assert!(resolve_host_key("", sym_sub.join("host.pub").to_str().unwrap(), "", false).is_err());

        // Directory path rejected.
        assert!(resolve_host_key("", dir.to_str().unwrap(), "", false).is_err());

        // FIFO (named pipe) rejected immediately without blocking.
        let fifo_path = dir.join("host.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(resolve_host_key("", fifo_path.to_str().unwrap(), "", false).is_err());

        // Oversized (> MAX_KEY_FILE_BYTES), empty/whitespace, and invalid UTF-8 rejected.
        let big_path = dir.join("big.pub");
        std::fs::write(&big_path, vec![b'A'; (MAX_KEY_FILE_BYTES as usize) + 1]).unwrap();
        assert!(resolve_host_key("", big_path.to_str().unwrap(), "", false).is_err());

        let empty_path = dir.join("empty.pub");
        std::fs::write(&empty_path, "  \n\t  ").unwrap();
        assert!(resolve_host_key("", empty_path.to_str().unwrap(), "", false).is_err());

        let non_utf8 = dir.join("bin.pub");
        std::fs::write(&non_utf8, [0xffu8, 0xfe, 0x00]).unwrap();
        assert!(resolve_host_key("", non_utf8.to_str().unwrap(), "", false).is_err());

        // Bootargs extraction for kido_key_pq, kido_key_pq_file, and kido_require_pq.
        let ba = parse_bootargs_bytes(
            b"kido_key_pq_file=/run/kido/host.pub kido_require_pq=1 kido_key_pq=abc",
        );
        assert_eq!(ba.key_pq, "abc");
        assert_eq!(ba.key_pq_file, "/run/kido/host.pub");
        assert!(ba.require_pq);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kido_auth_v3_end_to_end_ping_fork_init_and_classical_downgrade_rejection() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;
        use std::io::BufReader;

        let _env_guard = TEST_ENV_MU.lock().unwrap_or_else(|e| e.into_inner());

        let dir = std::env::temp_dir().join(format!(
            "kido-agent-rs-v3-e2e-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ent_path = dir.join("entropy.bin");
        std::fs::File::create(&ent_path).unwrap();
        unsafe {
            std::env::set_var("KIDO_AGENT_ENTROPY_PATH", &ent_path);
            std::env::set_var("KIDO_AGENT_TEST_MAIN", "1");
        }

        let host_sk = MlDsa87SigningKey::generate().unwrap();
        let agent_sk = MlDsa87SigningKey::generate().unwrap();
        let agent_pk = agent_sk.verifying_key();
        let boot = host_sk.boot_secret();

        let srv = Arc::new(Server {
            creds: RwLock::new(AgentCreds {
                host_key: HostKey::MlDsa87(Box::new(host_sk.verifying_key())),
                identity: AgentIdentity::MlDsa87(Box::new(agent_sk)),
                boot: Some(Zeroizing::new(boot.to_vec())),
                require_pq: true,
                rekey_policy: RekeyPolicy::new(4, 1024),
                generation: 0,
                pending_fork: None,
            }),
            fork_init_mu: Mutex::new(()),
            has_pending_fork: AtomicBool::new(false),
            pending: Pending::default(),
            live_pre_auth: AtomicUsize::new(0),
            active_conns: AtomicUsize::new(0),
            max_conns: MIN_MAX_CONNS,
            refusals: RateLog::default(),
            halt: Once::new(),
            mounts: Arc::new(SysMounts),
            notify_conn: Mutex::new(None),
            notify_send: Mutex::new(()),
            notify_log: RateLog::default(),
        });

        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        ln.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv_bg = Arc::clone(&srv);
        let accept_thread = thread::spawn(move || {
            let mut cid = 1u64;
            while !stop_bg.load(Ordering::Relaxed) {
                match ln.accept() {
                    Ok((st, _)) => {
                        let _ = st.set_nonblocking(false);
                        let st = Arc::new(st);
                        srv_bg.pending.add(cid, Arc::clone(&st));
                        let permit = srv_bg.acquire_pre_auth_worker().unwrap();
                        let s = Arc::clone(&srv_bg);
                        let id = cid;
                        cid += 1;
                        thread::Builder::new()
                            .stack_size(SESSION_THREAD_STACK_BYTES)
                            .spawn(move || s.serve(id, st, permit))
                            .unwrap();
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });

        // 1. Classical kido-auth-v2 hello is rejected immediately with ERR_PQ_REQUIRED.
        {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            let mut br = BufReader::new(s.try_clone().unwrap());
            let v2_hello = serde_json::json!({
                "op": proto::OP_HELLO,
                "nonce": B64.encode([0x41u8; proto::NONCE_SIZE]),
                "eph": B64.encode([0x42u8; 32]),
            });
            proto::write_line(&mut s, &v2_hello).unwrap();
            let line = proto::read_line_bounded(&mut br).unwrap();
            let ch: proto::ChallengeV3 = serde_json::from_slice(&line).unwrap();
            assert!(!ch.ok);
            assert_eq!(ch.error.as_deref(), Some(ERR_PQ_REQUIRED));
        }

        // 2. First-contact kido-auth-v3 OP_PING verifies HMAC-SHA512 boot proof and returns version "3".
        {
            let s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            let br = BufReader::new(s.try_clone().unwrap());
            let ping = Request {
                op: OP_PING.into(),
                ..Default::default()
            };
            let (got_pk, _cw, mut cr) = kido_auth_pq::client_handshake_v3(
                s,
                br,
                &host_sk,
                Some(boot.as_slice()),
                None,
                &ping,
                RekeyPolicy::new(4, 1024),
            )
            .unwrap();
            assert_eq!(got_pk, agent_pk);
            let (typ, payload) = cr.read_frame().unwrap();
            assert_eq!(typ, FRAME_RESPONSE);
            let resp: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(resp["ok"], true);
            assert_eq!(resp["version"], VERSION_V3);
        }

        // 3. OP_FORK_INIT attempting to downgrade to a 32-byte Ed25519 host key MUST fail closed.
        {
            let s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            let br = BufReader::new(s.try_clone().unwrap());
            let downgrade_req = Request {
                op: OP_FORK_INIT.into(),
                entropy: vec![0xAA; FORK_ENTROPY_SIZE],
                new_host_key: SigningKey::generate(&mut OsRng)
                    .verifying_key()
                    .to_bytes()
                    .to_vec(),
                auth_token: vec![0xBB; FORK_TOKEN_SIZE],
                ..Default::default()
            };
            let (_, _cw, mut cr) = kido_auth_pq::client_handshake_v3(
                s,
                br,
                &host_sk,
                None,
                Some(&agent_pk),
                &downgrade_req,
                RekeyPolicy::default(),
            )
            .unwrap();
            let (typ, payload) = cr.read_frame().unwrap();
            assert_eq!(typ, FRAME_RESPONSE);
            let resp: WireResponse = serde_json::from_slice(&payload).unwrap();
            assert!(!resp.ok);
            assert!(resp.error.contains(ERR_PQ_REQUIRED));
            assert_eq!(srv.creds.read().unwrap().generation, 0);
        }

        // 4. Valid PQ OP_FORK_INIT rotates to a new 2592-byte ML-DSA-87 host & agent key pair
        //    with drop-before-reply idempotency and post-confirmation wipe.
        let new_host_sk = MlDsa87SigningKey::generate().unwrap();
        let new_boot = new_host_sk.boot_secret();
        let mut ent = [0u8; FORK_ENTROPY_SIZE];
        let mut tx_id = [0u8; FORK_TX_ID_SIZE];
        OsRng.fill_bytes(&mut ent);
        OsRng.fill_bytes(&mut tx_id);
        let pq_fork_req = Request {
            op: OP_FORK_INIT.into(),
            entropy: ent.to_vec(),
            new_host_key: new_host_sk.verifying_key().as_bytes().to_vec(),
            auth_token: new_boot.to_vec(),
            fork_tx_id: tx_id.to_vec(),
            ..Default::default()
        };

        // Drop before reading reply, then wait for generation == 1.
        {
            let s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            let br = BufReader::new(s.try_clone().unwrap());
            let _ = kido_auth_pq::client_handshake_v3(
                s,
                br,
                &host_sk,
                None,
                Some(&agent_pk),
                &pq_fork_req,
                RekeyPolicy::default(),
            )
            .unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while srv.creds.read().unwrap().generation != 1 {
            assert!(Instant::now() < deadline, "timed out waiting for PQ fork_init");
            thread::sleep(Duration::from_millis(1));
        }
        let expected_new_agent_bytes = srv.creds.read().unwrap().identity.public_key_bytes();
        assert_eq!(expected_new_agent_bytes.len(), MLDSA87_PK_SIZE);
        assert_ne!(expected_new_agent_bytes.as_slice(), agent_pk.as_bytes().as_slice());

        // Idempotent retry with old host key + old pinned agent key + same fork_tx_id succeeds!
        {
            let s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            let br = BufReader::new(s.try_clone().unwrap());
            let (_, _cw, mut cr) = kido_auth_pq::client_handshake_v3(
                s,
                br,
                &host_sk,
                None,
                Some(&agent_pk),
                &pq_fork_req,
                RekeyPolicy::default(),
            )
            .unwrap();
            let (typ, payload) = cr.read_frame().unwrap();
            assert_eq!(typ, FRAME_RESPONSE);
            let resp: WireResponse = serde_json::from_slice(&payload).unwrap();
            assert!(resp.ok, "PQ fork_init retry failed: {}", resp.error);
            let got_new_pk = B64.decode(resp.new_agent_key.as_deref().unwrap()).unwrap();
            assert_eq!(got_new_pk, expected_new_agent_bytes);
        }

        // First OP_PING with new ML-DSA-87 host & agent keys confirms rotation and wipes pending_fork.
        let new_agent_pk = MlDsa87VerifyingKey::from_bytes(&expected_new_agent_bytes).unwrap();
        {
            let s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            let br = BufReader::new(s.try_clone().unwrap());
            let (_, _cw, mut cr) = kido_auth_pq::client_handshake_v3(
                s,
                br,
                &new_host_sk,
                None,
                Some(&new_agent_pk),
                &Request {
                    op: OP_PING.into(),
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .unwrap();
            let (typ, payload) = cr.read_frame().unwrap();
            assert_eq!(typ, FRAME_RESPONSE);
            let resp: WireResponse = serde_json::from_slice(&payload).unwrap();
            assert!(resp.ok);
        }
        assert!(!srv.has_pending_fork.load(Ordering::Acquire));
        assert!(srv.creds.read().unwrap().pending_fork.is_none());

        stop.store(true, Ordering::Relaxed);
        let _ = accept_thread.join();
        unsafe {
            std::env::remove_var("KIDO_AGENT_ENTROPY_PATH");
            std::env::remove_var("KIDO_AGENT_TEST_MAIN");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
