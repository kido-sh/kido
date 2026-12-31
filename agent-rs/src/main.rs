mod auth;
mod exec;
mod linux_init;
mod notify;
mod proto;
mod session;
mod transport;
mod tunnel;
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
use std::sync::{Arc, Condvar, Mutex, Once, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::auth::{
    AuthBackend, AuthInfo, ForkAuthOutcome, MAX_PRE_AUTH, PRE_AUTH_TIMEOUT, Pending,
    PrevRetryExpect, RateLog, ResumeAuthOutcome, SelectedAuthCreds,
};
use crate::notify::{MountTable, SysMounts};
use crate::proto::{
    AgentIdentity, ChannelWriter, DEFAULT_PORT, DeadlineStream, ERR_PQ_REQUIRED, ERR_UNAUTHORIZED,
    FORK_ENTROPY_SIZE, FORK_SALT_SIZE, FORK_TOKEN_SIZE, FORK_TX_ID_SIZE, FRAME_RESPONSE, Hello,
    HelloForkV3, HelloResumeV3, HostKey, MIGRATE_NONCE_SIZE, MLDSA87_PK_SIZE, MlDsa87SigningKey,
    MlDsa87VerifyingKey, OP_EXEC, OP_FORK_INIT, OP_MIGRATE_REKEY, OP_NOTIFY, OP_PING,
    OP_SESSION_ATTACH, OP_SHUTDOWN, OP_TCP_TUNNEL, RESUME_KEY_SIZE, RESUME_TICKET_ID_SIZE,
    RekeyPolicy, Request, Response, ResumeError, ResumeKeyMaterial, ResumePolicy,
    ResumeSessionState, VERSION, VERSION_V3,
};
use crate::session::SessionRegistry;
use crate::transport::{
    AgentStream, DEFAULT_VSOCK_PORT, VsockListener, is_privileged_vsock_port,
};

const MIN_MAX_CONNS: usize = 256;
const FD_RESERVE: u64 = (MAX_PRE_AUTH as u64) + 64;
const FDS_PER_SESSION: u64 = 8;
const NOFILE_INF_FALLBACK: u64 = 65_536;
const MAX_PRE_AUTH_WORKERS: usize = MAX_PRE_AUTH * 2;
const SESSION_THREAD_STACK_BYTES: usize = 1024 * 1024;
const ASYNC_KEYGEN_STACK_BYTES: usize = SESSION_THREAD_STACK_BYTES;
const MAX_KEY_FILE_BYTES: u64 = 16 * 1024;
const DEFAULT_HOST_PUB_FILE: &str = "/run/kido/host.pub";
const DEFAULT_BOOT_SECRET_FILE: &str = "/run/kido/boot.secret";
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
    pub strict_isolation: bool,
    pub secret: Zeroizing<String>,
    pub secret_file: String,
    pub ip: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub gw: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub dns: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub mask: String,
    pub port: u16,
    pub vsock_port: u32,
    pub default_user: String,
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
        strict_isolation: false,
        secret: Zeroizing::new(String::new()),
        secret_file: String::new(),
        ip: String::new(),
        gw: String::new(),
        dns: String::new(),
        mask: String::new(),
        port: DEFAULT_PORT,
        vsock_port: DEFAULT_VSOCK_PORT,
        default_user: String::new(),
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
            "kido_strict" => c.strict_isolation = parse_bool_flag(v),
            "kido_isolation" => {
                if v.trim().eq_ignore_ascii_case("strict") {
                    c.strict_isolation = true;
                }
            }
            "kido_secret" => {
                c.secret.zeroize();
                *c.secret = v.to_string();
            }
            "kido_secret_file" => c.secret_file = v.to_string(),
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
            "kido_vsock_port" => {
                if let Ok(p) = v.parse::<u32>() {
                    c.vsock_port = p;
                }
            }
            "kido_default_user" => {
                let u = v.trim();
                if !u.is_empty() && !u.as_bytes().contains(&0) {
                    c.default_user = u.to_string();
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
    vsock_port: Option<u32>,
    default_user: String,
    key: String,
    key_pq: String,
    key_pq_file: String,
    require_pq: bool,
    strict_isolation: bool,
    secret: Zeroizing<String>,
    secret_file: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    init: bool,
}

fn parse_flags() -> CliFlags {
    let mut flags = CliFlags {
        listen: String::new(),
        vsock_port: None,
        default_user: String::new(),
        key: String::new(),
        key_pq: String::new(),
        key_pq_file: String::new(),
        require_pq: false,
        strict_isolation: false,
        secret: Zeroizing::new(String::new()),
        secret_file: String::new(),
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
        if !tolerant && (stripped == "version" || stripped == "V") {
            println!("kido-agent {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        if !tolerant && (stripped == "help" || stripped == "h") {
            println!(
                "usage: kido-agent [--listen ADDR] [--vsock-port PORT] [--default-user USER] [--init] [--require-pq] [--strict] [--version]"
            );
            std::process::exit(0);
        }
        if stripped == "init" {
            flags.init = true;
            continue;
        }
        if stripped == "require-pq" {
            flags.require_pq = true;
            continue;
        }
        if stripped == "strict" {
            flags.strict_isolation = true;
            continue;
        }
        let (name, val) = if let Some((n, v)) = stripped.split_once('=') {
            (n, v.to_string())
        } else {
            match stripped {
                "listen" | "vsock-port" | "default-user" | "key" | "key-pq" | "key-pq-file"
                | "secret" | "secret-file" => {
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
            "vsock-port" => {
                flags.vsock_port = Some(
                    val.parse::<u32>()
                        .unwrap_or_else(|_| fatal(&format!("invalid --vsock-port value: {val:?}"))),
                );
            }
            "default-user" => flags.default_user = val.trim().to_string(),
            "key" => flags.key = val,
            "key-pq" => flags.key_pq = val,
            "key-pq-file" => flags.key_pq_file = val,
            "require-pq" => flags.require_pq = parse_bool_flag(&val),
            "strict" => flags.strict_isolation = parse_bool_flag(&val),
            "secret" => {
                flags.secret.zeroize();
                *flags.secret = val;
            }
            "secret-file" => flags.secret_file = val,
            "init" => flags.init = parse_bool_flag(&val),
            _ if tolerant => {}
            _ => fatal(&format!("unknown flag: {arg}")),
        }
    }
    flags
}

fn open_parent_dir_no_symlinks(path: &str) -> Result<(OwnedFd, CString), (Option<i32>, String)> {
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err((None, format!("invalid key file path {path:?}")));
    }
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err((None, format!("key file path {path:?} must be absolute")));
    }
    let mut components: Vec<CString> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => {
                let c_seg = CString::new(seg.as_bytes())
                    .map_err(|_| (None, format!("invalid key file path component in {path:?}")))?;
                components.push(c_seg);
            }
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err((
                    None,
                    format!("key file path {path:?} must not contain traversal components"),
                ));
            }
        }
    }
    if components.is_empty() {
        return Err((None, format!("key file path {path:?} is a directory")));
    }

    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        let err = io::Error::last_os_error();
        return Err((err.raw_os_error(), format!("open /: {err}")));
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
            let err = io::Error::last_os_error();
            return Err((
                err.raw_os_error(),
                format!("open key file directory for {path}: {err}"),
            ));
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
    }

    let leaf = components.pop().expect("non-empty components");
    Ok((dir_fd, leaf))
}

fn open_regular_file_in_dir_no_symlinks(
    path: &str,
) -> Result<(OwnedFd, CString, std::fs::File), (Option<i32>, String)> {
    let (dir_fd, leaf) = open_parent_dir_no_symlinks(path)?;
    let raw_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = io::Error::last_os_error();
        return Err((err.raw_os_error(), format!("open {path}: {err}")));
    }
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw_fd) });
    let meta = file
        .metadata()
        .map_err(|e| (e.raw_os_error(), format!("stat {path}: {e}")))?;
    if !meta.is_file() {
        return Err((None, format!("key file {path} is not a regular file")));
    }
    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err((
            None,
            format!("key file {path} exceeds {MAX_KEY_FILE_BYTES} bytes"),
        ));
    }
    Ok((dir_fd, leaf, file))
}

fn open_regular_key_file_no_symlinks(path: &str) -> Result<std::fs::File, String> {
    open_regular_file_in_dir_no_symlinks(path)
        .map(|(_, _, file)| file)
        .map_err(|(_, msg)| msg)
}

fn unlink_regular_file_no_symlinks(path: &str) -> bool {
    let Ok((dir_fd, leaf)) = open_parent_dir_no_symlinks(path) else {
        return false;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return false;
    }
    unsafe { libc::unlinkat(dir_fd.as_raw_fd(), leaf.as_ptr(), 0) == 0 }
}

fn read_bounded_secret_file_and_unlink(
    path: &str,
) -> Result<Zeroizing<String>, (Option<i32>, String)> {
    use std::io::Read;
    let (dir_fd, leaf, f) = open_regular_file_in_dir_no_symlinks(path)?;
    let mut buf = Zeroizing::new(Vec::new());
    f.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| (e.raw_os_error(), format!("read {path}: {e}")))?;
    if buf.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err((
            None,
            format!("secret file {path} exceeds {MAX_KEY_FILE_BYTES} bytes"),
        ));
    }
    let raw_bytes = std::mem::take(&mut *buf);
    let text = match String::from_utf8(raw_bytes) {
        Ok(s) => Zeroizing::new(s),
        Err(e) => {
            let mut bad = e.into_bytes();
            bad.zeroize();
            return Err((None, format!("secret file {path} is not valid UTF-8")));
        }
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err((None, format!("secret file {path} is empty")));
    }
    let result = Zeroizing::new(trimmed.to_string());
    // Immediately unlink the single-use boot secret file before returning it.
    let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), leaf.as_ptr(), 0) };
    Ok(result)
}

fn resolve_boot_secret_from_sources(
    cli_secret: &str,
    secret_file: &str,
    default_secret_file: &str,
    cmdline_secret: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    if !cli_secret.trim().is_empty() {
        let parsed = proto::parse_secret_bytes(cli_secret.trim())?;
        return Ok(Some(parsed));
    }
    let trimmed_file = secret_file.trim();
    if !trimmed_file.is_empty() {
        match read_bounded_secret_file_and_unlink(trimmed_file) {
            Ok(secret_text) => {
                let parsed = proto::parse_secret_bytes(&secret_text)?;
                return Ok(Some(parsed));
            }
            Err((Some(errno), _)) if errno == libc::ENOENT && !cmdline_secret.trim().is_empty() => {
                let parsed = proto::parse_secret_bytes(cmdline_secret.trim())?;
                return Ok(Some(parsed));
            }
            Err((_, msg)) => return Err(msg),
        }
    }
    if !default_secret_file.is_empty() {
        match read_bounded_secret_file_and_unlink(default_secret_file) {
            Ok(secret_text) => {
                let parsed = proto::parse_secret_bytes(&secret_text)?;
                return Ok(Some(parsed));
            }
            Err((Some(errno), _)) if errno == libc::ENOENT => {}
            Err((_, msg)) => return Err(msg),
        }
    }
    if !cmdline_secret.trim().is_empty() {
        let parsed = proto::parse_secret_bytes(cmdline_secret.trim())?;
        return Ok(Some(parsed));
    }
    Ok(None)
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
    prev_resume: Option<ResumeKeyMaterial>,
    fork_salt: Option<[u8; FORK_SALT_SIZE]>,
    child_ticket_id: Option<[u8; RESUME_TICKET_ID_SIZE]>,
    new_host_key: HostKey,
    new_agent_pub: Zeroizing<Vec<u8>>,
    key_rotation_pending: bool,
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

    fn cached_response(&self) -> Response {
        let pub_opt = if self.new_agent_pub.is_empty() {
            None
        } else {
            Some((*self.new_agent_pub).clone())
        };
        Response::ok_fork_init_fast(
            self.new_host_key.is_pq(),
            pub_opt,
            self.key_rotation_pending,
            self.child_ticket_id.map(|t| t.to_vec()),
        )
    }
}

struct AsyncKeygenWaiter {
    generation: u64,
    result: Mutex<Option<Result<(), String>>>,
    cvar: Condvar,
}

impl AsyncKeygenWaiter {
    fn new(generation: u64) -> Self {
        Self {
            generation,
            result: Mutex::new(None),
            cvar: Condvar::new(),
        }
    }

    fn wait(&self) -> Result<(), String> {
        let mut g = self.result.lock().unwrap_or_else(|e| e.into_inner());
        while g.is_none() {
            g = self.cvar.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        g.as_ref().expect("result populated").clone()
    }

    fn complete(&self, res: Result<(), String>) {
        let mut g = self.result.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(res);
        self.cvar.notify_all();
    }
}

struct AgentCreds {
    host_key: HostKey,
    identity: AgentIdentity,
    boot: Option<Zeroizing<Vec<u8>>>,
    require_pq: bool,
    strict_isolation: bool,
    rekey_policy: RekeyPolicy,
    resume_policy: ResumePolicy,
    generation: u64,
    pending_fork: Option<PendingForkTx>,
    async_keygen: Option<Arc<AsyncKeygenWaiter>>,
}

struct Server {
    creds: RwLock<AgentCreds>,
    resume_state: Mutex<Option<ResumeSessionState>>,
    fork_init_mu: Mutex<()>,
    has_pending_fork: AtomicBool,
    pending: Pending,
    live_pre_auth: AtomicUsize,
    active_conns: AtomicUsize,
    active_tunnels: AtomicUsize,
    max_conns: usize,
    agent_tcp_port: u16,
    default_exec_user: Option<String>,
    refusals: RateLog,
    halt: Once,
    mounts: Arc<dyn MountTable>,
    sessions: Arc<SessionRegistry>,
    notify_conn: Mutex<Option<Arc<AgentStream>>>,
    notify_send: Mutex<()>,
    notify_log: RateLog,
}

fn current_wall_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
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

impl AuthBackend for Server {
    fn select_creds(&self, h: &Hello) -> Result<SelectedAuthCreds, String> {
        loop {
            let waiter_to_join = {
                let g = self.creds.read().unwrap_or_else(|e| e.into_inner());
                let require_pq = g.require_pq || g.host_key.is_pq();
                if let Some(ref pf) = g.pending_fork {
                    let cur_pub = g.identity.public_key_bytes();
                    let prev_pub = pf.prev_identity.public_key_bytes();
                    let is_prev_match = h.agent_key.len() == prev_pub.len()
                        && (g.async_keygen.is_some() || !proto::ct_eq(&h.agent_key, &cur_pub))
                        && proto::ct_eq(&h.agent_key, &prev_pub);
                    if is_prev_match {
                        return Ok(SelectedAuthCreds {
                            identity: pf.prev_identity.clone_key(),
                            boot: None,
                            host_key: pf.prev_host_key.clone(),
                            require_pq: require_pq || pf.prev_host_key.is_pq(),
                            strict_isolation: g.strict_isolation,
                            rekey_policy: g.rekey_policy,
                            snap_gen: g.generation,
                            prev_retry: Some(PrevRetryExpect {
                                tx_id: Zeroizing::new(*pf.tx_id),
                                new_host_key: pf.new_host_key.clone(),
                            }),
                        });
                    }
                }
                if let Some(ref waiter) = g.async_keygen
                    && waiter.generation == g.generation
                {
                    Arc::clone(waiter)
                } else {
                    return Ok(SelectedAuthCreds {
                        identity: g.identity.clone_key(),
                        boot: g.boot.as_ref().map(|b| Zeroizing::new((**b).clone())),
                        host_key: g.host_key.clone(),
                        require_pq,
                        strict_isolation: g.strict_isolation,
                        rekey_policy: g.rekey_policy,
                        snap_gen: g.generation,
                        prev_retry: None,
                    });
                }
            };
            waiter_to_join
                .wait()
                .map_err(|e| format!("async guest ML-DSA-87 rotation failed: {e}"))?;
        }
    }

    fn accept_v3_resume(&self, hello: &HelloResumeV3) -> Result<ResumeAuthOutcome, ResumeError> {
        let (policy, rekey_policy, host_key, cur_gen) = {
            let g = self.creds.read().unwrap_or_else(|e| e.into_inner());
            if g.strict_isolation {
                return Err(ResumeError::StrictRequired);
            }
            if !(g.require_pq || g.host_key.is_pq()) {
                return Err(ResumeError::Protocol(ERR_PQ_REQUIRED.to_owned()));
            }
            (
                g.resume_policy,
                g.rekey_policy,
                g.host_key.clone(),
                g.generation,
            )
        };

        let mut slot = self.resume_state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(state) = slot.as_mut() else {
            return Err(ResumeError::InvalidTicket);
        };
        if state.generation() != cur_gen {
            *slot = None;
            return Err(ResumeError::InvalidTicket);
        }
        match kido_auth_pq::agent_accept_resume_v3(
            state,
            policy,
            hello,
            Instant::now(),
            current_wall_secs(),
        ) {
            Ok(parts) => Ok(ResumeAuthOutcome {
                parts,
                rekey_policy,
                byte_budget: state.bytes_counter(),
                snap_gen: state.generation(),
                host_key,
            }),
            Err(ResumeError::ReKemRequired) => {
                *slot = None;
                Err(ResumeError::ReKemRequired)
            }
            Err(e) => Err(e),
        }
    }

    fn accept_v3_fork(&self, hello: &HelloForkV3) -> Result<ForkAuthOutcome, ResumeError> {
        let (policy, rekey_policy, cur_gen, cur_host_key, prev_retry_match) = {
            let g = self.creds.read().unwrap_or_else(|e| e.into_inner());
            if g.strict_isolation {
                return Err(ResumeError::StrictRequired);
            }
            if !(g.require_pq || g.host_key.is_pq()) {
                return Err(ResumeError::Protocol(ERR_PQ_REQUIRED.to_owned()));
            }
            let retry = g.pending_fork.as_ref().and_then(|pf| {
                let prev_res = pf.prev_resume.as_ref()?;
                let prev_salt = pf.fork_salt.as_ref()?;
                if hello.ticket_id.len() == RESUME_TICKET_ID_SIZE
                    && hello.fork_salt.len() == FORK_SALT_SIZE
                    && proto::ct_eq(&hello.ticket_id, &prev_res.ticket_id)
                    && proto::ct_eq(&hello.fork_salt, prev_salt)
                {
                    Some((
                        prev_res.clone(),
                        pf.prev_host_key.clone(),
                        PrevRetryExpect {
                            tx_id: Zeroizing::new(*pf.tx_id),
                            new_host_key: pf.new_host_key.clone(),
                        },
                    ))
                } else {
                    None
                }
            });
            (
                g.resume_policy,
                g.rekey_policy,
                g.generation,
                g.host_key.clone(),
                retry,
            )
        };

        if let Some((prev_res, prev_host, expect)) = prev_retry_match {
            let parts = kido_auth_pq::agent_accept_fork_v3(&prev_res, hello)?;
            return Ok(ForkAuthOutcome {
                parts,
                rekey_policy,
                snap_gen: cur_gen,
                host_key: prev_host,
                used_prev_key: true,
                prev_retry: Some(expect),
            });
        }

        let mut slot = self.resume_state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(state) = slot.as_ref() else {
            return Err(ResumeError::InvalidTicket);
        };
        if state.generation() != cur_gen {
            *slot = None;
            return Err(ResumeError::InvalidTicket);
        }
        if state.is_rekem_required(policy, Instant::now(), current_wall_secs()) {
            *slot = None;
            return Err(ResumeError::ReKemRequired);
        }
        let parts = kido_auth_pq::agent_accept_fork_v3(state.ticket(), hello)?;
        Ok(ForkAuthOutcome {
            parts,
            rekey_policy,
            snap_gen: state.generation(),
            host_key: cur_host_key,
            used_prev_key: false,
            prev_retry: None,
        })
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

    fn install_established_resume(&self, resume_key: ResumeKeyMaterial, snap_gen: u64) {
        let g = self.creds.read().unwrap_or_else(|e| e.into_inner());
        if g.strict_isolation || g.generation != snap_gen {
            return;
        }
        let mut slot = self.resume_state.lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some(ResumeSessionState::new(resume_key, snap_gen));
    }

    fn spawn_async_mldsa87_rotation(
        self: &Arc<Self>,
        target_gen: u64,
        waiter: Arc<AsyncKeygenWaiter>,
    ) {
        let srv = Arc::clone(self);
        let waiter_bg = Arc::clone(&waiter);
        let spawn_res = thread::Builder::new()
            .stack_size(ASYNC_KEYGEN_STACK_BYTES)
            .spawn(move || {
                let res = match MlDsa87SigningKey::generate() {
                    Ok(sk) => {
                        let mut g = srv.creds.write().unwrap_or_else(|e| e.into_inner());
                        if g.generation == target_gen {
                            g.identity = AgentIdentity::MlDsa87(Box::new(sk));
                            // Keep PendingForkTx.new_agent_pub and key_rotation_pending frozen
                            // so fork retries always reproduce the initial response payload.
                        }
                        if let Some(ref cur_w) = g.async_keygen
                            && cur_w.generation == target_gen
                        {
                            g.async_keygen = None;
                        }
                        Ok(())
                    }
                    Err(e) => {
                        let mut g = srv.creds.write().unwrap_or_else(|e| e.into_inner());
                        if let Some(ref cur_w) = g.async_keygen
                            && cur_w.generation == target_gen
                        {
                            g.async_keygen = None;
                        }
                        Err(e)
                    }
                };
                waiter_bg.complete(res);
            });
        if let Err(e) = spawn_res {
            let msg = format!("spawn async ML-DSA-87 rotation thread failed: {e}");
            log_line(&msg);
            let mut g = self.creds.write().unwrap_or_else(|e| e.into_inner());
            if let Some(ref cur_w) = g.async_keygen
                && cur_w.generation == target_gen
            {
                g.async_keygen = None;
            }
            drop(g);
            waiter.complete(Err(msg));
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

    fn handle_ping(&self, req: &Request, is_pq: bool) -> Response {
        let mut resp = Response::ok_version_for(is_pq);
        if req.fetch_agent_key {
            let g = self.creds.read().unwrap_or_else(|e| e.into_inner());
            if g.async_keygen.is_some() {
                resp.key_rotation_pending = true;
            } else {
                resp.new_agent_key = Some(g.identity.public_key_bytes());
            }
        }
        resp
    }

    fn serve(
        self: Arc<Self>,
        conn_id: u64,
        stream: Arc<AgentStream>,
        pre_auth_permit: OwnedPreAuthPermit,
    ) {
        let _ = stream.set_nodelay(true);
        let deadline = Instant::now() + PRE_AUTH_TIMEOUT;

        let peer = stream.peer_label();
        let auth_res = auth::authenticate(
            self.as_ref(),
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
        if let Some(ref rk) = auth_info.established_resume
            && req.op != OP_FORK_INIT
            && req.op != OP_MIGRATE_REKEY
        {
            self.install_established_resume(rk.clone(), auth_info.snap_gen);
        }

        let limit = self.max_conns.max(1);
        let Some(_permit) = CounterPermit::try_acquire(&self.active_conns, limit) else {
            req.zeroize_secrets();
            self.refusals
                .log(&format!("refusing {peer}: {limit} sessions open"));
            let _ = cw.write_message(FRAME_RESPONSE, &Response::err("too many sessions"));
            let _ = stream.shutdown(Shutdown::Both);
            return;
        };
        cw.writer_mut().set_deadline(None);

        match req.op.as_str() {
            OP_PING => {
                let resp = self.handle_ping(&req, auth_info.is_pq);
                let _ = cw.write_message(FRAME_RESPONSE, &resp);
            }
            OP_FORK_INIT => {
                let resp = self.handle_fork_init(&mut req, &auth_info);
                let _ = cw.write_message(FRAME_RESPONSE, &resp);
            }
            OP_EXEC => {
                exec::apply_default_exec_user(&mut req, self.default_exec_user.as_deref());
                exec::handle_exec_with_sessions(
                    Arc::clone(&stream),
                    cw,
                    cr,
                    &req,
                    Arc::clone(&self.sessions),
                );
            }
            OP_SESSION_ATTACH => {
                session::handle_session_attach(
                    &self.sessions,
                    Arc::clone(&stream),
                    cw,
                    cr,
                    &req,
                    auth_info.is_pq,
                );
            }
            OP_TCP_TUNNEL => {
                tunnel::handle_tcp_tunnel(
                    Arc::clone(&stream),
                    cw,
                    cr,
                    &req,
                    auth_info.is_pq,
                    self.agent_tcp_port,
                    &self.active_tunnels,
                );
            }
            OP_MIGRATE_REKEY => {
                let resp = self.handle_migrate_rekey(&mut req, &mut cw, &auth_info);
                let _ = cw.write_message(FRAME_RESPONSE, &resp);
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

    fn handle_fork_init(self: &Arc<Self>, req: &mut Request, auth_info: &AuthInfo) -> Response {
        let _fork_guard = self.fork_init_mu.lock().unwrap_or_else(|e| e.into_inner());
        let res = (|| -> Result<Response, String> {
            let require_pq_fork: bool;
            let strict_isolation: bool;
            {
                let g = self.creds.read().unwrap_or_else(|e| e.into_inner());
                require_pq_fork = g.require_pq || g.host_key.is_pq() || auth_info.is_pq;
                strict_isolation = g.strict_isolation;
                if auth_info.used_prev_key {
                    if let Some(ref pf) = g.pending_fork
                        && pf.generation == auth_info.snap_gen
                        && pf.matches(req, &auth_info.auth_host_key)
                    {
                        return Ok(pf.cached_response());
                    }
                    return Err(ERR_UNAUTHORIZED.to_string());
                }
                if g.generation != auth_info.snap_gen {
                    if let Some(ref pf) = g.pending_fork
                        && pf.generation == g.generation
                        && g.generation == auth_info.snap_gen.wrapping_add(1)
                        && pf.matches(req, &auth_info.auth_host_key)
                    {
                        return Ok(pf.cached_response());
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
            let extra_child_resume: Option<Zeroizing<[u8; RESUME_KEY_SIZE]>> =
                if req.child_resume_key.is_empty() {
                    None
                } else {
                    let arr: [u8; RESUME_KEY_SIZE] = req
                        .child_resume_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| {
                            format!("fork_init child_resume_key must be {RESUME_KEY_SIZE} bytes")
                        })?;
                    Some(Zeroizing::new(arr))
                };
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
            #[cfg(target_os = "linux")]
            if let Some(mid_path) = resolve_machine_id_path() {
                linux_init::rotate_machine_id_at(&mid_path)
                    .map_err(|e| format!("fork_init machine-id rotation: {e}"))?;
            }
            if linux_init::is_sane_unix_time(req.unix_time) {
                set_guest_time(req.unix_time);
            }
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

            let new_is_pq = new_host_key.is_pq();
            let do_async_rotation = !strict_isolation && req.async_key_rotation && new_is_pq;

            let child_resume: Option<ResumeKeyMaterial> = if strict_isolation || !new_is_pq {
                None
            } else {
                match (&auth_info.fork_derived_resume, &extra_child_resume) {
                    (Some(derived), Some(extra)) => {
                        Some(kido_auth_pq::mix_child_resume_key(derived, extra))
                    }
                    (Some(derived), None) => Some(derived.clone()),
                    (None, Some(extra)) => {
                        let mut nonce = [0u8; MIGRATE_NONCE_SIZE];
                        nonce.copy_from_slice(&req.entropy[..MIGRATE_NONCE_SIZE]);
                        Some(kido_auth_pq::derive_v3_migrate_resume_key(
                            &**extra,
                            &nonce,
                            new_host_key.as_bytes(),
                        ))
                    }
                    (None, None) => None,
                }
            };
            let child_ticket_id = child_resume.as_ref().map(|r| r.ticket_id);

            let sync_identity = if do_async_rotation {
                None
            } else {
                Some(AgentIdentity::generate_for_host_key(&new_host_key)?)
            };

            let (spawn_waiter, resp) = {
                let mut g = self.creds.write().unwrap_or_else(|e| e.into_inner());
                if g.generation != auth_info.snap_gen {
                    return Err("stale fork_init: credentials already rotated".to_string());
                }
                let next_gen = g.generation.wrapping_add(1);
                let old_host_key = std::mem::replace(&mut g.host_key, new_host_key.clone());
                let prev_resume = {
                    let mut rslot = self.resume_state.lock().unwrap_or_else(|e| e.into_inner());
                    let prev = rslot.take().map(|s| s.ticket().clone());
                    if let Some(child_rk) = child_resume {
                        *rslot = Some(ResumeSessionState::new(child_rk, next_gen));
                    }
                    prev
                };

                let (old_identity, new_pub_opt, key_pending, waiter_opt) =
                    if let Some(new_id) = sync_identity {
                        let new_pub = new_id.public_key_bytes();
                        let old_id = std::mem::replace(&mut g.identity, new_id);
                        g.async_keygen = None;
                        (old_id, Some(new_pub), false, None)
                    } else {
                        let old_id = g.identity.clone_key();
                        let waiter = Arc::new(AsyncKeygenWaiter::new(next_gen));
                        g.async_keygen = Some(Arc::clone(&waiter));
                        (old_id, None, true, Some((next_gen, waiter)))
                    };

                g.require_pq = g.require_pq || new_is_pq;
                g.boot = Some(token_vec);
                g.generation = next_gen;

                if let Some(tx_id) = tx_id_opt {
                    g.pending_fork = Some(PendingForkTx {
                        tx_id,
                        prev_host_key: old_host_key,
                        prev_identity: old_identity,
                        prev_resume,
                        fork_salt: auth_info.fork_salt,
                        child_ticket_id,
                        new_host_key,
                        new_agent_pub: Zeroizing::new(new_pub_opt.clone().unwrap_or_default()),
                        key_rotation_pending: key_pending,
                        generation: next_gen,
                    });
                    self.has_pending_fork.store(true, Ordering::Release);
                } else {
                    drop(old_identity);
                    drop(prev_resume);
                    g.pending_fork = None;
                    self.has_pending_fork.store(false, Ordering::Release);
                }

                let resp = Response::ok_fork_init_fast(
                    new_is_pq,
                    new_pub_opt,
                    key_pending,
                    child_ticket_id.map(|t| t.to_vec()),
                );
                (waiter_opt, resp)
            };

            if let Some((target_gen, waiter)) = spawn_waiter {
                self.spawn_async_mldsa87_rotation(target_gen, waiter);
            }
            Ok(resp)
        })();

        req.zeroize_secrets();
        match res {
            Ok(r) => r,
            Err(e) => Response::err(e),
        }
    }

    fn handle_migrate_rekey(
        self: &Arc<Self>,
        req: &mut Request,
        cw: &mut ChannelWriter<DeadlineStream>,
        auth_info: &AuthInfo,
    ) -> Response {
        let _fork_guard = self.fork_init_mu.lock().unwrap_or_else(|e| e.into_inner());
        let res = (|| -> Result<Response, String> {
            let migrate_nonce: [u8; MIGRATE_NONCE_SIZE] = req
                .migrate_nonce
                .as_slice()
                .try_into()
                .map_err(|_| {
                    format!("migrate_rekey requires {MIGRATE_NONCE_SIZE}-byte migrate_nonce")
                })?;
            if migrate_nonce.iter().all(|&b| b == 0) {
                return Err("migrate_rekey migrate_nonce must be non-zero".to_owned());
            }

            if !req.entropy.is_empty() {
                if req.entropy.len() != FORK_ENTROPY_SIZE {
                    return Err(format!(
                        "migrate_rekey entropy must be {FORK_ENTROPY_SIZE} bytes when provided"
                    ));
                }
                inject_guest_entropy(&req.entropy)?;
            }
            if linux_init::is_sane_unix_time(req.unix_time) {
                set_guest_time(req.unix_time);
            }

            let explicit_resume_seed: Option<Zeroizing<[u8; RESUME_KEY_SIZE]>> =
                if req.new_resume_key.is_empty() {
                    None
                } else {
                    let arr: [u8; RESUME_KEY_SIZE] = req
                        .new_resume_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| {
                            format!(
                                "migrate_rekey new_resume_key must be {RESUME_KEY_SIZE} bytes"
                            )
                        })?;
                    Some(Zeroizing::new(arr))
                };

            let (require_pq, strict_isolation, cur_host_key) = {
                let g = self.creds.read().unwrap_or_else(|e| e.into_inner());
                (
                    g.require_pq || g.host_key.is_pq() || auth_info.is_pq,
                    g.strict_isolation,
                    g.host_key.clone(),
                )
            };

            let dest_host_key = if req.new_host_key.is_empty() {
                cur_host_key
            } else if require_pq {
                if req.new_host_key.len() != MLDSA87_PK_SIZE {
                    return Err(format!(
                        "migrate_rekey requires {MLDSA87_PK_SIZE}-byte ML-DSA-87 new_host_key ({ERR_PQ_REQUIRED})"
                    ));
                }
                let vk = MlDsa87VerifyingKey::from_bytes(&req.new_host_key)
                    .map_err(|_| "migrate_rekey invalid ML-DSA-87 new_host_key".to_string())?;
                HostKey::MlDsa87(Box::new(vk))
            } else if req.new_host_key.len() == MLDSA87_PK_SIZE {
                let vk = MlDsa87VerifyingKey::from_bytes(&req.new_host_key)
                    .map_err(|_| "migrate_rekey invalid ML-DSA-87 new_host_key".to_string())?;
                HostKey::MlDsa87(Box::new(vk))
            } else {
                let arr: [u8; 32] = req
                    .new_host_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| "migrate_rekey requires 32-byte ed25519 new_host_key".to_string())?;
                let vk = VerifyingKey::from_bytes(&arr)
                    .map_err(|_| "migrate_rekey invalid ed25519 new_host_key".to_string())?;
                HostKey::Ed25519(vk)
            };

            let new_boot: Option<Zeroizing<Vec<u8>>> = if req.auth_token.is_empty() {
                None
            } else {
                let tok_ok = req.auth_token.len() == FORK_TOKEN_SIZE
                    || (dest_host_key.is_pq()
                        && req.auth_token.len() == kido_auth_pq::BOOT_SECRET_V3_SIZE);
                if !tok_ok {
                    return Err(format!(
                        "migrate_rekey auth_token must be {FORK_TOKEN_SIZE} or {} bytes",
                        kido_auth_pq::BOOT_SECRET_V3_SIZE
                    ));
                }
                Some(Zeroizing::new(req.auth_token.clone()))
            };

            let rotate_agent = req.rotate_agent_key;
            let do_async_rotation =
                rotate_agent && !strict_isolation && req.async_key_rotation && dest_host_key.is_pq();
            let sync_identity = if rotate_agent && !do_async_rotation {
                Some(AgentIdentity::generate_for_host_key(&dest_host_key)?)
            } else {
                None
            };

            let (spawn_waiter, new_pub_opt, key_pending, next_ticket_id) = {
                let mut g = self.creds.write().unwrap_or_else(|e| e.into_inner());
                if g.generation != auth_info.snap_gen {
                    return Err("stale migrate_rekey: credentials already rotated".to_string());
                }
                let next_gen = g.generation.wrapping_add(1);
                g.host_key = dest_host_key.clone();
                g.require_pq = g.require_pq || dest_host_key.is_pq();
                if let Some(tok) = new_boot {
                    g.boot = Some(tok);
                } else if !req.new_host_key.is_empty() {
                    g.boot = None;
                }
                g.pending_fork = None;
                self.has_pending_fork.store(false, Ordering::Release);
                g.generation = next_gen;

                let (new_pub_opt, key_pending, waiter_opt) = if let Some(new_id) = sync_identity {
                    let pub_bytes = new_id.public_key_bytes();
                    g.identity = new_id;
                    g.async_keygen = None;
                    (Some(pub_bytes), false, None)
                } else if do_async_rotation {
                    let waiter = Arc::new(AsyncKeygenWaiter::new(next_gen));
                    g.async_keygen = Some(Arc::clone(&waiter));
                    (None, true, Some((next_gen, waiter)))
                } else {
                    g.async_keygen = None;
                    (None, false, None)
                };

                let next_ticket_id = {
                    let mut rslot = self.resume_state.lock().unwrap_or_else(|e| e.into_inner());
                    let prev = rslot.take();
                    if strict_isolation || !dest_host_key.is_pq() {
                        None
                    } else {
                        let base_secret: Zeroizing<Vec<u8>> =
                            if let Some(ref explicit) = explicit_resume_seed {
                                Zeroizing::new(explicit.to_vec())
                            } else if let Some(ref est) = auth_info.established_resume {
                                Zeroizing::new(est.master_key.to_vec())
                            } else if let Some(ref prev_st) = prev {
                                Zeroizing::new(prev_st.master_key().to_vec())
                            } else {
                                let mut rnd = Zeroizing::new([0u8; RESUME_KEY_SIZE]);
                                OsRng.fill_bytes(&mut *rnd);
                                Zeroizing::new(rnd.to_vec())
                            };
                        let next_rk = kido_auth_pq::derive_v3_migrate_resume_key(
                            &base_secret,
                            &migrate_nonce,
                            dest_host_key.as_bytes(),
                        );
                        let tid = next_rk.ticket_id;
                        *rslot = Some(ResumeSessionState::new(next_rk, next_gen));
                        Some(tid.to_vec())
                    }
                };
                (waiter_opt, new_pub_opt, key_pending, next_ticket_id)
            };

            if let Some((target_gen, waiter)) = spawn_waiter {
                self.spawn_async_mldsa87_rotation(target_gen, waiter);
            }

            // Fence all pre-cutover source-node session attachments while preserving every
            // resumable PTY/exec process and its 256 KiB output ring buffer for destination attach.
            let active_sessions = self.sessions.fence_all_attachments();

            // Ratchet the active v3 channel AEAD key forward cleanly before sending response.
            let rekey_epoch = if auth_info.is_pq {
                cw.rekey()
                    .map_err(|e| format!("migrate_rekey channel AEAD ratchet failed: {e}"))?
            } else {
                cw.epoch()
            };

            Ok(Response::ok_migrate_rekey(
                dest_host_key.is_pq(),
                new_pub_opt,
                key_pending,
                next_ticket_id,
                rekey_epoch,
                active_sessions,
            ))
        })();

        req.zeroize_secrets();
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

#[cfg(target_os = "linux")]
fn resolve_machine_id_path() -> Option<std::path::PathBuf> {
    if let Some(p) = env::var_os("KIDO_AGENT_MACHINE_ID_PATH") {
        if p.is_empty() {
            return None;
        }
        return Some(std::path::PathBuf::from(p));
    }
    // Never touch the host's /etc/machine-id when running tests.
    if cfg!(test) || env::var_os("KIDO_AGENT_TEST_MAIN").is_some() {
        return None;
    }
    Some(std::path::PathBuf::from("/etc/machine-id"))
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

fn dispatch_accepted(server: &Arc<Server>, next_id: &AtomicU64, stream: Arc<AgentStream>) {
    let id = next_id.fetch_add(1, Ordering::Relaxed);
    if let Some(old) = server.pending.add(id, Arc::clone(&stream)) {
        let old_peer = old.peer_label();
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
        return;
    };
    let srv = Arc::clone(server);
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

fn validate_boot_vsock_port(port: u32) -> Result<(), String> {
    if port == 0 || is_privileged_vsock_port(port) {
        return Ok(());
    }
    Err(format!(
        "kido_vsock_port={port}: the guest vsock port must be 0 (disabled) or below 1024 so unprivileged guest users cannot bind it"
    ))
}

fn main() {
    let mut flags = parse_flags();
    #[cfg(target_os = "linux")]
    {
        let argv0 = env::args().next().unwrap_or_default();
        if flags.init || std::process::id() == 1 || linux_init::is_kido_init_argv0(&argv0) {
            linux_init::bootstrap_and_supervise();
            let secret_env_keys: Vec<String> = env::vars_os()
                .filter_map(|(k, _)| {
                    k.to_str()
                        .filter(|s| s.starts_with("kido_secret"))
                        .map(str::to_string)
                })
                .collect();
            unsafe {
                env::remove_var("kido_secret");
                env::remove_var("kido_secret_file");
                for k in secret_env_keys {
                    env::remove_var(k);
                }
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
    let key_pq_from_boot = flags.key_pq_file.is_empty() && !ba.key_pq_file.is_empty();
    if flags.key_pq_file.is_empty() {
        flags.key_pq_file = ba.key_pq_file;
    }
    if flags.key_pq_file.is_empty()
        && let Ok(env_file) = env::var("KIDO_AGENT_PQ_KEY_FILE")
    {
        flags.key_pq_file = env_file;
    }
    if flags.secret_file.is_empty() {
        flags.secret_file = ba.secret_file;
    }
    if flags.secret_file.is_empty()
        && let Ok(env_secret_file) = env::var("KIDO_AGENT_SECRET_FILE")
    {
        flags.secret_file = env_secret_file;
    }
    if !flags.require_pq {
        flags.require_pq = ba.require_pq
            || env::var("KIDO_AGENT_REQUIRE_PQ")
                .map(|v| parse_bool_flag(&v))
                .unwrap_or(false);
    }
    if !flags.strict_isolation {
        flags.strict_isolation = ba.strict_isolation
            || env::var("KIDO_AGENT_STRICT")
                .map(|v| parse_bool_flag(&v))
                .unwrap_or(false);
    }
    let vsock_port_from_boot = flags.vsock_port.is_none();
    let vsock_port = flags.vsock_port.unwrap_or_else(|| {
        env::var("KIDO_AGENT_VSOCK_PORT")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(ba.vsock_port)
    });
    if flags.default_user.is_empty() {
        flags.default_user = ba.default_user;
    }
    if flags.default_user.is_empty()
        && let Ok(env_user) = env::var("KIDO_AGENT_DEFAULT_USER")
    {
        flags.default_user = env_user.trim().to_string();
    }
    let default_exec_user = (!flags.default_user.is_empty()).then_some(flags.default_user.clone());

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
    let boot = resolve_boot_secret_from_sources(
        &flags.secret,
        &flags.secret_file,
        DEFAULT_BOOT_SECRET_FILE,
        &ba.secret,
    )
    .unwrap_or_else(|e| fatal(&format!("kido_secret: {e}")));
    flags.secret.zeroize();
    ba.secret.zeroize();
    if key_pq_from_boot
        || flags.key_pq_file.trim() == DEFAULT_HOST_PUB_FILE
        || flags.key_pq_file.trim().starts_with("/run/kido/")
    {
        let _ = unlink_regular_file_no_symlinks(flags.key_pq_file.trim());
    }
    let _ = unlink_regular_file_no_symlinks(DEFAULT_HOST_PUB_FILE);
    let _ = unlink_regular_file_no_symlinks(DEFAULT_BOOT_SECRET_FILE);
    if boot.is_none() {
        log_line(
            "no kido_secret or boot.secret file found: kido will not accept this agent at its first contact",
        );
    }

    let identity = AgentIdentity::generate_for_host_key(&host_key)
        .unwrap_or_else(|e| fatal(&format!("generate agent identity: {e}")));
    if flags.listen.is_empty() {
        if ba.port >= 1024 {
            fatal(&format!(
                "kido_port={}: the agent port must be below 1024, so that guest users cannot bind it next to the agent",
                ba.port
            ));
        }
        if vsock_port_from_boot
            && let Err(msg) = validate_boot_vsock_port(vsock_port)
        {
            fatal(&msg);
        }
        let host = listen_host(&ba.ip).unwrap_or_else(|e| fatal(&e));
        flags.listen = format!("{host}:{}", ba.port);
    }

    let ln = listen_when_up(&flags.listen).unwrap_or_else(|e| fatal(&e.to_string()));
    ln.set_nonblocking(true)
        .unwrap_or_else(|e| fatal(&e.to_string()));
    let addr = ln.local_addr().unwrap_or_else(|e| fatal(&e.to_string()));
    let vsock_ln = match VsockListener::bind(vsock_port) {
        Ok(Some(vln)) => {
            log_line(&format!(
                "listening on vsock:cid=any:port={} (AF_VSOCK virtio-vsock)",
                vln.port()
            ));
            Some(vln)
        }
        Ok(None) => None,
        Err(e) => {
            log_line(&format!(
                "vsock bind port {vsock_port} skipped: {e}; continuing with TCP"
            ));
            None
        }
    };

    if require_pq {
        let mode_label = if flags.strict_isolation {
            "strict isolation, full v3 mandatory"
        } else {
            "strict PQ, v3-resume/v3-fork enabled"
        };
        log_line(&format!(
            "listening on {addr} (protocol {VERSION_V3}, ML-KEM-1024+X25519, ML-DSA-87, HKDF-SHA512, AES-256-GCM+rekey, {mode_label})"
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
            strict_isolation: flags.strict_isolation,
            rekey_policy: RekeyPolicy::default(),
            resume_policy: ResumePolicy::default(),
            generation: 0,
            pending_fork: None,
            async_keygen: None,
        }),
        resume_state: Mutex::new(None),
        fork_init_mu: Mutex::new(()),
        has_pending_fork: AtomicBool::new(false),
        pending: Pending::default(),
        live_pre_auth: AtomicUsize::new(0),
        active_conns: AtomicUsize::new(0),
        active_tunnels: AtomicUsize::new(0),
        max_conns,
        agent_tcp_port: addr.port(),
        default_exec_user,
        refusals: RateLog::default(),
        halt: Once::new(),
        mounts: Arc::new(SysMounts),
        sessions: Arc::new(SessionRegistry::default()),
        notify_conn: Mutex::new(None),
        notify_send: Mutex::new(()),
        notify_log: RateLog::default(),
    });

    let ln_fd = ln.as_raw_fd();
    let next_id = AtomicU64::new(1);
    let mut pfds = Vec::with_capacity(2);
    pfds.push(libc::pollfd {
        fd: ln_fd,
        events: libc::POLLIN,
        revents: 0,
    });
    if let Some(ref vln) = vsock_ln {
        pfds.push(libc::pollfd {
            fd: vln.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
    }
    loop {
        for p in &mut pfds {
            p.revents = 0;
        }
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            log_line(&format!("poll: {e}"));
            thread::sleep(Duration::from_millis(100));
            continue;
        }
        if pfds[0].revents & libc::POLLIN != 0 {
            loop {
                match accept_cloexec(ln_fd) {
                    Ok(Some(s)) => {
                        dispatch_accepted(&server, &next_id, Arc::new(AgentStream::Tcp(s)));
                    }
                    Ok(None) => break,
                    Err(e) => {
                        log_line(&format!("accept tcp: {e}"));
                        thread::sleep(Duration::from_millis(100));
                        break;
                    }
                }
            }
        }
        if let Some(ref vln) = vsock_ln
            && pfds.len() > 1
            && pfds[1].revents & libc::POLLIN != 0
        {
            loop {
                match vln.accept_cloexec() {
                    Ok(Some(s)) => {
                        dispatch_accepted(&server, &next_id, Arc::new(AgentStream::Vsock(s)));
                    }
                    Ok(None) => break,
                    Err(e) => {
                        log_line(&format!("accept vsock: {e}"));
                        thread::sleep(Duration::from_millis(100));
                        break;
                    }
                }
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
        #[cfg(target_os = "linux")]
        let mut seen_machine_ids: HashSet<String> = HashSet::new();

        for i in 0..10u8 {
            let ent_path = dir.join(format!("entropy-{i}.bin"));
            std::fs::File::create(&ent_path).unwrap();
            #[cfg(target_os = "linux")]
            let mid_path = dir.join(format!("machine-id-{i}"));
            #[cfg(target_os = "linux")]
            std::fs::write(&mid_path, "00000000000000000000000000000000\n").unwrap();
            unsafe {
                std::env::set_var("KIDO_AGENT_ENTROPY_PATH", &ent_path);
                #[cfg(target_os = "linux")]
                std::env::set_var("KIDO_AGENT_MACHINE_ID_PATH", &mid_path);
            }

            let srv = Arc::new(Server {
                creds: RwLock::new(AgentCreds {
                    host_key: HostKey::Ed25519(base_host.verifying_key()),
                    identity: AgentIdentity::Ed25519(Box::new(SigningKey::from_bytes(
                        &base_ident.to_bytes(),
                    ))),
                    boot: Some(Zeroizing::new(vec![0x42u8; 32])),
                    require_pq: false,
                    strict_isolation: false,
                    rekey_policy: RekeyPolicy::default(),
                    resume_policy: ResumePolicy::default(),
                    generation: 0,
                    pending_fork: None,
                    async_keygen: None,
                }),
                resume_state: Mutex::new(None),
                fork_init_mu: Mutex::new(()),
                has_pending_fork: AtomicBool::new(false),
                pending: Pending::default(),
                live_pre_auth: AtomicUsize::new(0),
                active_conns: AtomicUsize::new(0),
                active_tunnels: AtomicUsize::new(0),
                max_conns: MIN_MAX_CONNS,
                agent_tcp_port: DEFAULT_PORT,
                default_exec_user: None,
                refusals: RateLog::default(),
                halt: Once::new(),
                mounts: Arc::new(SysMounts),
                sessions: Arc::new(SessionRegistry::default()),
                notify_conn: Mutex::new(None),
                notify_send: Mutex::new(()),
                notify_log: RateLog::default(),
            });
            let base_auth = AuthInfo {
                snap_gen: 0,
                used_prev_key: false,
                auth_host_key: HostKey::Ed25519(base_host.verifying_key()),
                is_pq: false,
                established_resume: None,
                fork_derived_resume: None,
                fork_salt: None,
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

            // Linux machine-id rotated atomically to a distinct 32-hex-char v4 ID.
            #[cfg(target_os = "linux")]
            {
                let mid_val = std::fs::read_to_string(&mid_path).unwrap();
                assert_eq!(mid_val.len(), 33);
                assert!(mid_val.ends_with('\n'));
                assert_ne!(mid_val, "00000000000000000000000000000000\n");
                assert!(seen_machine_ids.insert(mid_val));
            }
        }
        unsafe {
            std::env::remove_var("KIDO_AGENT_ENTROPY_PATH");
            #[cfg(target_os = "linux")]
            std::env::remove_var("KIDO_AGENT_MACHINE_ID_PATH");
        }
        assert_eq!(seen_entropy.len(), 10);
        assert_eq!(seen_agent_keys.len(), 10);
        #[cfg(target_os = "linux")]
        assert_eq!(seen_machine_ids.len(), 10);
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
                strict_isolation: false,
                rekey_policy: RekeyPolicy::default(),
                resume_policy: ResumePolicy::default(),
                generation: 0,
                pending_fork: None,
                async_keygen: None,
            }),
            resume_state: Mutex::new(None),
            fork_init_mu: Mutex::new(()),
            has_pending_fork: AtomicBool::new(false),
            pending: Pending::default(),
            live_pre_auth: AtomicUsize::new(0),
            active_conns: AtomicUsize::new(0),
            active_tunnels: AtomicUsize::new(0),
            max_conns: MIN_MAX_CONNS,
            agent_tcp_port: DEFAULT_PORT,
            default_exec_user: None,
            refusals: RateLog::default(),
            halt: Once::new(),
            mounts: Arc::new(SysMounts),
            sessions: Arc::new(SessionRegistry::default()),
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
                        let st = Arc::new(AgentStream::Tcp(st));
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
            established_resume: None,
            fork_derived_resume: None,
            fork_salt: None,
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
                strict_isolation: false,
                rekey_policy: RekeyPolicy::new(4, 1024),
                resume_policy: ResumePolicy::default(),
                generation: 0,
                pending_fork: None,
                async_keygen: None,
            }),
            resume_state: Mutex::new(None),
            fork_init_mu: Mutex::new(()),
            has_pending_fork: AtomicBool::new(false),
            pending: Pending::default(),
            live_pre_auth: AtomicUsize::new(0),
            active_conns: AtomicUsize::new(0),
            active_tunnels: AtomicUsize::new(0),
            max_conns: MIN_MAX_CONNS,
            agent_tcp_port: DEFAULT_PORT,
            default_exec_user: None,
            refusals: RateLog::default(),
            halt: Once::new(),
            mounts: Arc::new(SysMounts),
            sessions: Arc::new(SessionRegistry::default()),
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
                        let st = Arc::new(AgentStream::Tcp(st));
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

    fn spawn_test_v3_server(
        host_sk: &MlDsa87SigningKey,
        agent_sk: MlDsa87SigningKey,
        strict_isolation: bool,
        resume_policy: ResumePolicy,
    ) -> (
        Arc<Server>,
        std::net::SocketAddr,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let boot = host_sk.boot_secret();
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        ln.set_nonblocking(true).unwrap();

        let srv = Arc::new(Server {
            creds: RwLock::new(AgentCreds {
                host_key: HostKey::MlDsa87(Box::new(host_sk.verifying_key())),
                identity: AgentIdentity::MlDsa87(Box::new(agent_sk)),
                boot: Some(Zeroizing::new(boot.to_vec())),
                require_pq: true,
                strict_isolation,
                rekey_policy: RekeyPolicy::default(),
                resume_policy,
                generation: 0,
                pending_fork: None,
                async_keygen: None,
            }),
            resume_state: Mutex::new(None),
            fork_init_mu: Mutex::new(()),
            has_pending_fork: AtomicBool::new(false),
            pending: Pending::default(),
            live_pre_auth: AtomicUsize::new(0),
            active_conns: AtomicUsize::new(0),
            active_tunnels: AtomicUsize::new(0),
            max_conns: MIN_MAX_CONNS,
            agent_tcp_port: addr.port(),
            default_exec_user: None,
            refusals: RateLog::default(),
            halt: Once::new(),
            mounts: Arc::new(SysMounts),
            sessions: Arc::new(SessionRegistry::default()),
            notify_conn: Mutex::new(None),
            notify_send: Mutex::new(()),
            notify_log: RateLog::default(),
        });

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv_bg = Arc::clone(&srv);
        let accept_thread = thread::spawn(move || {
            let mut cid = 1u64;
            while !stop_bg.load(Ordering::Relaxed) {
                match ln.accept() {
                    Ok((st, _)) => {
                        let _ = st.set_nonblocking(false);
                        let st = Arc::new(AgentStream::Tcp(st));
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
        (srv, addr, stop, accept_thread)
    }

    #[test]
    fn bootargs_parses_vsock_port_default_user_and_strict_isolation() {
        let ba = parse_bootargs_bytes(
            b"kido_isolation=strict kido_vsock_port=1022 kido_default_user=sandbox",
        );
        assert!(ba.strict_isolation);
        assert_eq!(ba.vsock_port, 1022);
        assert_eq!(ba.default_user, "sandbox");
        assert!(validate_boot_vsock_port(ba.vsock_port).is_ok());

        let ba_default = parse_bootargs_bytes(b"kido_port=1023");
        assert!(!ba_default.strict_isolation);
        assert_eq!(ba_default.vsock_port, DEFAULT_VSOCK_PORT);
        assert_eq!(ba_default.vsock_port, 1023);
        assert!(ba_default.default_user.is_empty());
        assert!(validate_boot_vsock_port(ba_default.vsock_port).is_ok());

        let ba_off = parse_bootargs_bytes(b"kido_strict=1 kido_vsock_port=0");
        assert!(ba_off.strict_isolation);
        assert_eq!(ba_off.vsock_port, 0);
        assert!(validate_boot_vsock_port(0).is_ok());

        assert!(validate_boot_vsock_port(1024).is_err());
        assert!(validate_boot_vsock_port(2048).is_err());
    }

    #[test]
    fn v3_resume_end_to_end_strict_rejection_replay_and_rekem_budget() {
        use std::io::BufReader;

        let host_sk = MlDsa87SigningKey::generate().unwrap();
        let boot = host_sk.boot_secret();

        // 1. Strict isolation server MUST reject v3-resume fail-closed and never cache resume key.
        {
            let agent_sk = MlDsa87SigningKey::generate().unwrap();
            let agent_pk = agent_sk.verifying_key();
            let (srv, addr, stop, th) =
                spawn_test_v3_server(&host_sk, agent_sk, true, ResumePolicy::default());

            let s = TcpStream::connect(addr).unwrap();
            let br = BufReader::new(s.try_clone().unwrap());
            let (got_pk, derived_rk, _cw, mut cr) = kido_auth_pq::client_handshake_v3_with_resume(
                s,
                br,
                &host_sk,
                Some(boot.as_slice()),
                None,
                &Request {
                    op: OP_PING.into(),
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .unwrap();
            assert_eq!(got_pk, agent_pk);
            let (typ, payload) = cr.read_frame().unwrap();
            assert_eq!(typ, FRAME_RESPONSE);
            let resp: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(resp["ok"], true);
            assert!(srv.resume_state.lock().unwrap().is_none());

            // Attempting 0-RTT v3-resume on strict server MUST be refused with strict error.
            let mut ticket =
                kido_auth_pq::ResumeClientTicket::new(derived_rk, ResumePolicy::default());
            let s2 = TcpStream::connect(addr).unwrap();
            let br2 = BufReader::new(s2.try_clone().unwrap());
            let err = kido_auth_pq::client_handshake_v3_resume(
                s2,
                br2,
                &mut ticket,
                &Request {
                    op: OP_PING.into(),
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .err()
            .unwrap();
            assert!(
                err.to_string()
                    .contains(kido_auth_pq::ERR_STRICT_FULL_V3_REQUIRED),
                "unexpected strict error: {err}"
            );

            stop.store(true, Ordering::Relaxed);
            let _ = th.join();
        }

        // 2. Non-strict server: full v3 boot establishes resume key -> 0-RTT resume works ->
        //    exact replay rejected -> exceeding byte budget forces full v3 re-KEM.
        {
            let agent_sk = MlDsa87SigningKey::generate().unwrap();
            let agent_pk = agent_sk.verifying_key();
            let tight_policy = ResumePolicy::new(Duration::from_secs(3600), 256);
            let (_srv, addr, stop, th) =
                spawn_test_v3_server(&host_sk, agent_sk, false, tight_policy);

            let s = TcpStream::connect(addr).unwrap();
            let br = BufReader::new(s.try_clone().unwrap());
            let (got_pk, rk, _cw, mut cr) = kido_auth_pq::client_handshake_v3_with_resume(
                s,
                br,
                &host_sk,
                Some(boot.as_slice()),
                None,
                &Request {
                    op: OP_PING.into(),
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .unwrap();
            assert_eq!(got_pk, agent_pk);
            let (_, payload) = cr.read_frame().unwrap();
            let resp: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(resp["ok"], true);

            // Capture a valid HelloResumeV3 and execute it once (succeeds), then replay it (rejected).
            let mut cli_ticket =
                kido_auth_pq::ResumeClientTicket::new(rk, ResumePolicy::default());
            let ping = Request {
                op: OP_PING.into(),
                ..Default::default()
            };
            let (hello1, st1) = cli_ticket.initiate(&ping).unwrap();
            {
                let mut s1 = TcpStream::connect(addr).unwrap();
                let mut br1 = BufReader::new(s1.try_clone().unwrap());
                proto::write_line(&mut s1, &hello1).unwrap();
                let ch_line = proto::read_line_bounded(&mut br1).unwrap();
                let ch: proto::ChallengeV3 = serde_json::from_slice(&ch_line).unwrap();
                let (_cw, mut cr1) = st1.finish(&ch, RekeyPolicy::default(), s1, br1).unwrap();
                let (t, p) = cr1.read_frame().unwrap();
                assert_eq!(t, FRAME_RESPONSE);
                let r: serde_json::Value = serde_json::from_slice(&p).unwrap();
                assert_eq!(r["ok"], true);
                assert_eq!(r["version"], VERSION_V3);
            }
            // Replay exact same HelloResumeV3 -> MUST be rejected with ERR_REPLAY_DETECTED.
            {
                let mut s_rep = TcpStream::connect(addr).unwrap();
                let mut br_rep = BufReader::new(s_rep.try_clone().unwrap());
                proto::write_line(&mut s_rep, &hello1).unwrap();
                let ch_line = proto::read_line_bounded(&mut br_rep).unwrap();
                let ch: proto::ChallengeV3 = serde_json::from_slice(&ch_line).unwrap();
                assert!(!ch.ok);
                assert_eq!(
                    ch.error.as_deref(),
                    Some(kido_auth_pq::ERR_REPLAY_DETECTED)
                );
            }

            // Drive byte usage past tight 256-byte re-KEM ceiling -> agent forces full v3 re-KEM.
            let mut hit_rekem = false;
            for _ in 0..8 {
                let s_n = TcpStream::connect(addr).unwrap();
                let br_n = BufReader::new(s_n.try_clone().unwrap());
                let big_ping = Request {
                    op: OP_PING.into(),
                    dir: "/".repeat(80),
                    ..Default::default()
                };
                match kido_auth_pq::client_handshake_v3_resume(
                    s_n,
                    br_n,
                    &mut cli_ticket,
                    &big_ping,
                    RekeyPolicy::default(),
                ) {
                    Ok((_cw, mut cr_n)) => {
                        let _ = cr_n.read_frame();
                    }
                    Err(e) => {
                        assert!(
                            e.to_string().contains(kido_auth_pq::ERR_REKEM_REQUIRED),
                            "expected re-KEM error, got: {e}"
                        );
                        hit_rekem = true;
                        break;
                    }
                }
            }
            assert!(hit_rekem, "byte budget ceiling never triggered re-KEM");

            // Full v3 re-KEM recovers cleanly and issues a brand-new working resume ticket.
            let s_full = TcpStream::connect(addr).unwrap();
            let br_full = BufReader::new(s_full.try_clone().unwrap());
            let (_, rk_new, _cw, mut cr_full) = kido_auth_pq::client_handshake_v3_with_resume(
                s_full,
                br_full,
                &host_sk,
                None,
                Some(&agent_pk),
                &ping,
                RekeyPolicy::default(),
            )
            .unwrap();
            let (_, p_full) = cr_full.read_frame().unwrap();
            let r_full: serde_json::Value = serde_json::from_slice(&p_full).unwrap();
            assert_eq!(r_full["ok"], true);

            let mut cli_ticket_new =
                kido_auth_pq::ResumeClientTicket::new(rk_new, ResumePolicy::default());
            let s_after = TcpStream::connect(addr).unwrap();
            let br_after = BufReader::new(s_after.try_clone().unwrap());
            let (_cw, mut cr_after) = kido_auth_pq::client_handshake_v3_resume(
                s_after,
                br_after,
                &mut cli_ticket_new,
                &ping,
                RekeyPolicy::default(),
            )
            .unwrap();
            let (_, p_after) = cr_after.read_frame().unwrap();
            let r_after: serde_json::Value = serde_json::from_slice(&p_after).unwrap();
            assert_eq!(r_after["ok"], true);

            stop.store(true, Ordering::Relaxed);
            let _ = th.join();
        }
    }

    #[test]
    fn v3_fork_end_to_end_async_mldsa87_rotation_and_sibling_isolation() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;
        use std::io::BufReader;

        let _env_guard = TEST_ENV_MU.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "kido-agent-rs-v3-fork-async-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ent_path = dir.join("entropy.bin");
        std::fs::File::create(&ent_path).unwrap();
        unsafe {
            std::env::set_var("KIDO_AGENT_ENTROPY_PATH", &ent_path);
            std::env::set_var("KIDO_AGENT_TEST_MAIN", "1");
        }

        let parent_host_sk = MlDsa87SigningKey::generate().unwrap();
        let parent_agent_sk = MlDsa87SigningKey::generate().unwrap();
        let parent_agent_pk = parent_agent_sk.verifying_key();
        let parent_boot = parent_host_sk.boot_secret();
        let (srv, addr, stop, th) = spawn_test_v3_server(
            &parent_host_sk,
            parent_agent_sk,
            false,
            ResumePolicy::default(),
        );

        // Initial full v3 handshake establishes parent_resume_key.
        let parent_resume = {
            let s = TcpStream::connect(addr).unwrap();
            let br = BufReader::new(s.try_clone().unwrap());
            let (_, rk, _cw, mut cr) = kido_auth_pq::client_handshake_v3_with_resume(
                s,
                br,
                &parent_host_sk,
                Some(parent_boot.as_slice()),
                None,
                &Request {
                    op: OP_PING.into(),
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .unwrap();
            let (_, p) = cr.read_frame().unwrap();
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&p).unwrap()["ok"], true);
            rk
        };

        // Execute 0-RTT v3-fork OP_FORK_INIT with async_key_rotation=true (does NOT block on keygen).
        let child_host_sk = MlDsa87SigningKey::generate().unwrap();
        let child_boot = child_host_sk.boot_secret();
        let mut fork_salt = [0u8; FORK_SALT_SIZE];
        let mut guest_entropy = [0u8; FORK_ENTROPY_SIZE];
        let mut tx_id = [0u8; FORK_TX_ID_SIZE];
        OsRng.fill_bytes(&mut fork_salt);
        OsRng.fill_bytes(&mut guest_entropy);
        OsRng.fill_bytes(&mut tx_id);

        let fork_req = Request {
            op: OP_FORK_INIT.into(),
            entropy: guest_entropy.to_vec(),
            new_host_key: child_host_sk.verifying_key().as_bytes().to_vec(),
            auth_token: child_boot.to_vec(),
            fork_tx_id: tx_id.to_vec(),
            async_key_rotation: true,
            ..Default::default()
        };

        let s_fork = TcpStream::connect(addr).unwrap();
        let br_fork = BufReader::new(s_fork.try_clone().unwrap());
        let (child_resume, _cw, mut cr_fork) = kido_auth_pq::client_handshake_v3_fork(
            s_fork,
            br_fork,
            &parent_resume,
            fork_salt,
            guest_entropy,
            &fork_req,
            RekeyPolicy::default(),
        )
        .unwrap();
        let (typ, payload) = cr_fork.read_frame().unwrap();
        assert_eq!(typ, FRAME_RESPONSE);
        let resp: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(resp["ok"], true, "fast v3-fork failed: {resp}");
        assert_eq!(resp["key_rotation_pending"], true);
        let got_tid = B64
            .decode(resp["resume_ticket_id"].as_str().unwrap())
            .unwrap();
        assert_eq!(got_tid.as_slice(), &child_resume.ticket_id);
        assert_eq!(std::fs::read(&ent_path).unwrap().as_slice(), &guest_entropy);

        // Immediately run 0-RTT v3-resume OP_PING with child_resume (works even while PQ keygen runs).
        let mut child_ticket =
            kido_auth_pq::ResumeClientTicket::new(child_resume.clone(), ResumePolicy::default());
        {
            let s_fast = TcpStream::connect(addr).unwrap();
            let br_fast = BufReader::new(s_fast.try_clone().unwrap());
            let (_cw, mut cr_fast) = kido_auth_pq::client_handshake_v3_resume(
                s_fast,
                br_fast,
                &mut child_ticket,
                &Request {
                    op: OP_PING.into(),
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .unwrap();
            let (_, p) = cr_fast.read_frame().unwrap();
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&p).unwrap()["ok"], true);
        }

        // Parent's resume ticket MUST now be rejected on the forked child.
        {
            let mut parent_ticket =
                kido_auth_pq::ResumeClientTicket::new(parent_resume, ResumePolicy::default());
            let s_old = TcpStream::connect(addr).unwrap();
            let br_old = BufReader::new(s_old.try_clone().unwrap());
            let err = kido_auth_pq::client_handshake_v3_resume(
                s_old,
                br_old,
                &mut parent_ticket,
                &Request {
                    op: OP_PING.into(),
                    ..Default::default()
                },
                RekeyPolicy::default(),
            );
            assert!(err.is_err(), "parent resume key must fail on child after fork");
        }

        // Full v3 handshake seamlessly awaits async ML-DSA-87 rotation and presents a brand-new key.
        {
            let s_full = TcpStream::connect(addr).unwrap();
            let br_full = BufReader::new(s_full.try_clone().unwrap());
            let (child_agent_pk, _cw, mut cr_full) = kido_auth_pq::client_handshake_v3(
                s_full,
                br_full,
                &child_host_sk,
                Some(child_boot.as_slice()),
                None,
                &Request {
                    op: OP_PING.into(),
                    fetch_agent_key: true,
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .unwrap();
            assert_ne!(
                child_agent_pk, parent_agent_pk,
                "child must present a newly rotated ML-DSA-87 identity"
            );
            let (_, p) = cr_full.read_frame().unwrap();
            let v: serde_json::Value = serde_json::from_slice(&p).unwrap();
            assert_eq!(v["ok"], true);
            assert!(v.get("key_rotation_pending").is_none());
            let fetched = B64.decode(v["new_agent_key"].as_str().unwrap()).unwrap();
            assert_eq!(fetched.as_slice(), child_agent_pk.as_bytes().as_slice());
        }
        assert!(srv.creds.read().unwrap().async_keygen.is_none());

        stop.store(true, Ordering::Relaxed);
        let _ = th.join();
        unsafe {
            std::env::remove_var("KIDO_AGENT_ENTROPY_PATH");
            std::env::remove_var("KIDO_AGENT_TEST_MAIN");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tcp_tunnel_end_to_end_over_v3_resume_and_ssrf_blocked() {
        use std::io::{BufReader, Read};

        let host_sk = MlDsa87SigningKey::generate().unwrap();
        let agent_sk = MlDsa87SigningKey::generate().unwrap();
        let boot = host_sk.boot_secret();
        let (_srv, addr, stop, th) =
            spawn_test_v3_server(&host_sk, agent_sk, false, ResumePolicy::default());

        // Establish v3 resume ticket.
        let rk = {
            let s = TcpStream::connect(addr).unwrap();
            let br = BufReader::new(s.try_clone().unwrap());
            let (_, rk, _cw, mut cr) = kido_auth_pq::client_handshake_v3_with_resume(
                s,
                br,
                &host_sk,
                Some(boot.as_slice()),
                None,
                &Request {
                    op: OP_PING.into(),
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .unwrap();
            let _ = cr.read_frame().unwrap();
            rk
        };
        let mut ticket = kido_auth_pq::ResumeClientTicket::new(rk, ResumePolicy::default());

        // SSRF attempts (non-loopback IP + reserved agent port) MUST be rejected over the wire.
        for (bad_host, bad_port) in [
            ("169.254.169.254", 80),
            ("10.0.2.2", 8080),
            ("127.0.0.1", DEFAULT_PORT),
            ("127.0.0.1", addr.port()),
            ("", 0),
        ] {
            let s = TcpStream::connect(addr).unwrap();
            let br = BufReader::new(s.try_clone().unwrap());
            let (_cw, mut cr) = kido_auth_pq::client_handshake_v3_resume(
                s,
                br,
                &mut ticket,
                &Request {
                    op: OP_TCP_TUNNEL.into(),
                    tunnel_host: bad_host.into(),
                    tunnel_port: bad_port,
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .unwrap();
            let (typ, payload) = cr.read_frame().unwrap();
            assert_eq!(typ, FRAME_RESPONSE);
            let resp: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(
                resp["ok"], false,
                "SSRF target ({bad_host:?}:{bad_port}) unexpectedly succeeded"
            );
        }

        // Valid loopback guest server succeeds full-duplex over v3-resume.
        let guest_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let guest_port = guest_ln.local_addr().unwrap().port();
        let guest_srv = thread::spawn(move || {
            let (mut conn, _) = guest_ln.accept().unwrap();
            let mut req = Vec::new();
            conn.read_to_end(&mut req).unwrap();
            assert_eq!(req, b"GET /preview HTTP/1.1\r\n\r\n");
            conn.write_all(b"HTTP/1.1 200 OK\r\n\r\npreview-body").unwrap();
        });

        let s = TcpStream::connect(addr).unwrap();
        let br = BufReader::new(s.try_clone().unwrap());
        let (mut cw, mut cr) = kido_auth_pq::client_handshake_v3_resume(
            s,
            br,
            &mut ticket,
            &Request {
                op: OP_TCP_TUNNEL.into(),
                tunnel_port: guest_port,
                ..Default::default()
            },
            RekeyPolicy::default(),
        )
        .unwrap();
        let (typ, payload) = cr.read_frame().unwrap();
        assert_eq!(typ, FRAME_RESPONSE);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&payload).unwrap()["ok"],
            true
        );

        cw.write_frame(proto::FRAME_TUNNEL_DATA, b"GET /preview HTTP/1.1\r\n\r\n")
            .unwrap();
        cw.write_frame(proto::FRAME_TUNNEL_EOF, &[]).unwrap();

        let mut got = Vec::new();
        loop {
            let (t, data) = cr.read_frame().unwrap();
            match t {
                proto::FRAME_TUNNEL_DATA => got.extend_from_slice(&data),
                proto::FRAME_TUNNEL_EOF => break,
                other => panic!("unexpected tunnel frame {other}"),
            }
        }
        assert_eq!(got, b"HTTP/1.1 200 OK\r\n\r\npreview-body");

        guest_srv.join().unwrap();
        stop.store(true, Ordering::Relaxed);
        let _ = th.join();
    }

    #[test]
    fn live_migration_resumable_exec_migrate_rekey_and_zero_drop_attach() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;
        use std::io::BufReader;

        let src_host_sk = MlDsa87SigningKey::generate().unwrap();
        let agent_sk = MlDsa87SigningKey::generate().unwrap();
        let src_agent_pk = agent_sk.verifying_key();
        let src_boot = src_host_sk.boot_secret();
        let (_srv, addr, stop, th) =
            spawn_test_v3_server(&src_host_sk, agent_sk, false, ResumePolicy::default());

        // 1. Source node boots with full v3 and establishes resume ticket.
        let src_rk = {
            let s = TcpStream::connect(addr).unwrap();
            let br = BufReader::new(s.try_clone().unwrap());
            let (_, rk, _cw, mut cr) = kido_auth_pq::client_handshake_v3_with_resume(
                s,
                br,
                &src_host_sk,
                Some(src_boot.as_slice()),
                None,
                &Request {
                    op: OP_PING.into(),
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .unwrap();
            let _ = cr.read_frame().unwrap();
            rk
        };
        let mut src_ticket =
            kido_auth_pq::ResumeClientTicket::new(src_rk, ResumePolicy::default());

        // 2. Source node starts a resumable exec emitting numbered lines across cutover.
        let script = "i=1; while [ $i -le 80 ]; do printf 'MIG-%04d\\n' $i; if [ $i -eq 8 ]; then sleep 0.25; fi; i=$((i+1)); done";
        let s_exec = TcpStream::connect(addr).unwrap();
        let br_exec = BufReader::new(s_exec.try_clone().unwrap());
        let (_cw_exec, mut cr_exec) = kido_auth_pq::client_handshake_v3_resume(
            s_exec,
            br_exec,
            &mut src_ticket,
            &Request {
                op: OP_EXEC.into(),
                args: vec!["/bin/sh".into(), "-c".into(), script.into()],
                resumable: true,
                detach_timeout_ms: 15_000,
                ..Default::default()
            },
            RekeyPolicy::default(),
        )
        .unwrap();

        let (typ, p) = cr_exec.read_frame().unwrap();
        assert_eq!(typ, FRAME_RESPONSE);
        let exec_resp: serde_json::Value = serde_json::from_slice(&p).unwrap();
        assert_eq!(exec_resp["ok"], true);
        let session_id = exec_resp["session_id"].as_str().unwrap().to_owned();

        let mut received = Vec::new();
        while !String::from_utf8_lossy(&received).contains("MIG-0008\n") {
            let (t, data) = cr_exec.read_frame().unwrap();
            if t == proto::FRAME_STDOUT {
                received.extend_from_slice(&data);
            }
        }
        let acked_seq = received.len() as u64;

        // 3. Destination node takes over with OP_MIGRATE_REKEY (rotating host key, guest key,
        //    resume AEAD key, channel AEAD epoch, and fencing source node's attachment).
        let dest_host_sk = MlDsa87SigningKey::generate().unwrap();
        let dest_boot = dest_host_sk.boot_secret();
        let mut migrate_nonce = [0u8; MIGRATE_NONCE_SIZE];
        OsRng.fill_bytes(&mut migrate_nonce);

        let (dest_rk, new_agent_pk) = {
            let s_mig = TcpStream::connect(addr).unwrap();
            let br_mig = BufReader::new(s_mig.try_clone().unwrap());
            let (_, est_rk, _cw_mig, mut cr_mig) = kido_auth_pq::client_handshake_v3_with_resume(
                s_mig,
                br_mig,
                &src_host_sk,
                None,
                Some(&src_agent_pk),
                &Request {
                    op: OP_MIGRATE_REKEY.into(),
                    migrate_nonce: migrate_nonce.to_vec(),
                    new_host_key: dest_host_sk.verifying_key().as_bytes().to_vec(),
                    auth_token: dest_boot.to_vec(),
                    rotate_agent_key: true,
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .unwrap();
            let (t, p) = cr_mig.read_frame().unwrap();
            assert_eq!(t, FRAME_RESPONSE);
            // Verify channel AEAD key itself ratcheted via FRAME_REKEY before FRAME_RESPONSE!
            assert_eq!(cr_mig.rekey_count(), 1);
            assert_eq!(cr_mig.epoch(), 1);
            let r: serde_json::Value = serde_json::from_slice(&p).unwrap();
            assert_eq!(r["ok"], true, "migrate_rekey failed: {r}");
            assert_eq!(r["rekey_epoch"], 1);
            let active_list: Vec<&str> = r["active_sessions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap())
                .collect();
            assert!(active_list.contains(&session_id.as_str()));

            let expected_dest_rk = kido_auth_pq::derive_v3_migrate_resume_key(
                &*est_rk.master_key,
                &migrate_nonce,
                dest_host_sk.verifying_key().as_bytes(),
            );
            let wire_tid = B64
                .decode(r["resume_ticket_id"].as_str().unwrap())
                .unwrap();
            assert_eq!(wire_tid.as_slice(), &expected_dest_rk.ticket_id);

            let new_pk_bytes = B64.decode(r["new_agent_key"].as_str().unwrap()).unwrap();
            let new_pk = MlDsa87VerifyingKey::from_bytes(&new_pk_bytes).unwrap();
            assert_ne!(new_pk, src_agent_pk);
            (expected_dest_rk, new_pk)
        };

        // Source node's old attachment MUST be fenced (closed) and old resume ticket MUST fail!
        assert!(
            cr_exec.read_frame().is_err(),
            "source node session attachment was not fenced by OP_MIGRATE_REKEY"
        );
        {
            let s_stale = TcpStream::connect(addr).unwrap();
            let br_stale = BufReader::new(s_stale.try_clone().unwrap());
            assert!(
                kido_auth_pq::client_handshake_v3_resume(
                    s_stale,
                    br_stale,
                    &mut src_ticket,
                    &Request {
                        op: OP_PING.into(),
                        ..Default::default()
                    },
                    RekeyPolicy::default(),
                )
                .is_err(),
                "source node resume ticket must be invalidated after OP_MIGRATE_REKEY"
            );
        }

        // Wait so child emits lines while detached into the 256 KiB ring buffer.
        thread::sleep(Duration::from_millis(300));

        // 4. Destination node attaches over v3-resume using newly rotated AEAD key at `acked_seq`.
        let mut dest_ticket =
            kido_auth_pq::ResumeClientTicket::new(dest_rk, ResumePolicy::default());
        let s_att = TcpStream::connect(addr).unwrap();
        let br_att = BufReader::new(s_att.try_clone().unwrap());
        let (_cw_att, mut cr_att) = kido_auth_pq::client_handshake_v3_resume(
            s_att,
            br_att,
            &mut dest_ticket,
            &Request {
                op: OP_SESSION_ATTACH.into(),
                session_id: session_id.clone(),
                last_acked_seq: acked_seq,
                ..Default::default()
            },
            RekeyPolicy::default(),
        )
        .unwrap();
        let (t, p) = cr_att.read_frame().unwrap();
        assert_eq!(t, FRAME_RESPONSE);
        let att_resp: serde_json::Value = serde_json::from_slice(&p).unwrap();
        assert_eq!(att_resp["ok"], true, "session_attach failed: {att_resp}");
        assert_eq!(att_resp["seq"], acked_seq);

        let mut exit_code = None;
        while exit_code.is_none() {
            let (ft, data) = cr_att.read_frame().unwrap();
            match ft {
                proto::FRAME_STDOUT => received.extend_from_slice(&data),
                proto::FRAME_EXIT => {
                    exit_code = Some(i32::from_be_bytes([data[0], data[1], data[2], data[3]]));
                }
                _ => {}
            }
        }
        assert_eq!(exit_code, Some(0));

        let mut expected = String::new();
        for i in 1..=80 {
            use std::fmt::Write as _;
            let _ = writeln!(expected, "MIG-{i:04}");
        }
        assert_eq!(
            String::from_utf8(received).unwrap(),
            expected,
            "destination OP_SESSION_ATTACH dropped or duplicated bytes across cutover"
        );

        // Verify destination node's rotated ML-DSA-87 host + agent keys authenticate cleanly.
        {
            let s_verify = TcpStream::connect(addr).unwrap();
            let br_verify = BufReader::new(s_verify.try_clone().unwrap());
            let (got_pk, _cw, mut cr_v) = kido_auth_pq::client_handshake_v3(
                s_verify,
                br_verify,
                &dest_host_sk,
                None,
                Some(&new_agent_pk),
                &Request {
                    op: OP_PING.into(),
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .unwrap();
            assert_eq!(got_pk, new_agent_pk);
            let (_, pv) = cr_v.read_frame().unwrap();
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&pv).unwrap()["ok"], true);
        }

        stop.store(true, Ordering::Relaxed);
        let _ = th.join();
    }

    #[test]
    fn boot_secret_file_reads_unlinks_and_keeps_legacy_cmdline_fallback_only_when_absent() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;

        let dir_raw = std::env::temp_dir().join(format!(
            "kido-agent-boot-secret-file-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir_raw);
        std::fs::create_dir_all(&dir_raw).unwrap();
        let dir = std::fs::canonicalize(&dir_raw).unwrap();

        let raw_file_secret = [0x5Au8; 64];
        let b64_file_secret = B64_URL.encode(raw_file_secret);
        let raw_legacy_secret = [0xA5u8; 64];
        let b64_legacy_secret = B64_URL.encode(raw_legacy_secret);

        // 1. parse_bootargs_bytes extracts kido_secret_file without requiring kido_secret.
        let ba = parse_bootargs_bytes(
            b"kido_key_pq_file=/run/kido/host.pub kido_require_pq=1 kido_secret_file=/run/kido/boot.secret",
        );
        assert_eq!(ba.secret_file, "/run/kido/boot.secret");
        assert!(ba.secret.is_empty());

        // 2. Explicit kido_secret_file is read, parsed, and immediately unlinked (ignores legacy cmdline).
        let explicit_path = dir.join("explicit.secret");
        std::fs::write(&explicit_path, format!("{b64_file_secret}\n")).unwrap();
        let resolved = resolve_boot_secret_from_sources(
            "",
            explicit_path.to_str().unwrap(),
            "",
            &b64_legacy_secret,
        )
        .expect("read explicit secret file")
        .expect("some secret");
        assert_eq!(resolved.as_slice(), raw_file_secret.as_slice());
        assert!(
            !explicit_path.exists(),
            "explicit boot secret file must be unlinked immediately after reading"
        );

        // 3. Default /run/kido/boot.secret path is read and unlinked when kido_secret_file is omitted.
        let default_path = dir.join("boot.secret");
        std::fs::write(&default_path, format!("{b64_file_secret}\n")).unwrap();
        let resolved_def = resolve_boot_secret_from_sources(
            "",
            "",
            default_path.to_str().unwrap(),
            &b64_legacy_secret,
        )
        .expect("read default secret file")
        .expect("some secret");
        assert_eq!(resolved_def.as_slice(), raw_file_secret.as_slice());
        assert!(
            !default_path.exists(),
            "default boot secret file must be unlinked immediately after reading"
        );

        // 4. Legacy kido_secret= fallback applies ONLY when the secret file is absent.
        let missing_path = dir.join("missing.secret");
        let resolved_legacy = resolve_boot_secret_from_sources(
            "",
            "",
            missing_path.to_str().unwrap(),
            &b64_legacy_secret,
        )
        .expect("legacy cmdline fallback")
        .expect("some secret");
        assert_eq!(resolved_legacy.as_slice(), raw_legacy_secret.as_slice());

        // 5. Missing explicit secret file with no fallback fails closed.
        assert!(
            resolve_boot_secret_from_sources("", missing_path.to_str().unwrap(), "", "").is_err()
        );

        // 6. Symlink secret file is rejected and never falls back silently.
        let real_target = dir.join("real.secret");
        std::fs::write(&real_target, format!("{b64_file_secret}\n")).unwrap();
        let sym_secret = dir.join("sym.secret");
        std::os::unix::fs::symlink(&real_target, &sym_secret).unwrap();
        assert!(
            resolve_boot_secret_from_sources(
                "",
                sym_secret.to_str().unwrap(),
                "",
                &b64_legacy_secret
            )
            .is_err()
        );
        assert!(
            real_target.exists(),
            "rejected symlink must not unlink target"
        );

        // 7. unlink_regular_file_no_symlinks unlinks regular host.pub and refuses symlinks.
        let host_pub = dir.join("host.pub");
        std::fs::write(&host_pub, "mldsa87:test\n").unwrap();
        assert!(unlink_regular_file_no_symlinks(host_pub.to_str().unwrap()));
        assert!(!host_pub.exists());
        assert!(!unlink_regular_file_no_symlinks(sym_secret.to_str().unwrap()));
        assert!(sym_secret.symlink_metadata().is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v3_resume_rejects_migrate_rekey_and_fork_init_requiring_full_signature() {
        use std::io::BufReader;

        let host_sk = MlDsa87SigningKey::generate().unwrap();
        let boot = host_sk.boot_secret();
        let agent_sk = MlDsa87SigningKey::generate().unwrap();
        let (_srv, addr, stop, th) =
            spawn_test_v3_server(&host_sk, agent_sk, false, ResumePolicy::default());

        let s = TcpStream::connect(addr).unwrap();
        let br = BufReader::new(s.try_clone().unwrap());
        let (_pk, rk, _cw, mut cr) = kido_auth_pq::client_handshake_v3_with_resume(
            s,
            br,
            &host_sk,
            Some(boot.as_slice()),
            None,
            &Request {
                op: OP_PING.into(),
                ..Default::default()
            },
            RekeyPolicy::default(),
        )
        .unwrap();
        let (_typ, payload) = cr.read_frame().unwrap();
        let resp: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(resp["ok"], true);

        let mut ticket = kido_auth_pq::ResumeClientTicket::new(rk, ResumePolicy::default());
        for op in [OP_MIGRATE_REKEY, OP_FORK_INIT] {
            let s_res = TcpStream::connect(addr).unwrap();
            let br_res = BufReader::new(s_res.try_clone().unwrap());
            let err = kido_auth_pq::client_handshake_v3_resume(
                s_res,
                br_res,
                &mut ticket,
                &Request {
                    op: op.to_owned(),
                    ..Default::default()
                },
                RekeyPolicy::default(),
            )
            .err()
            .expect("privileged op over 0-RTT v3-resume must fail");
            assert!(
                err.to_string().contains(kido_auth_pq::ERR_REKEM_REQUIRED),
                "op={op} returned unexpected error: {err}"
            );
        }

        stop.store(true, Ordering::Relaxed);
        let _ = th.join();
    }

    #[test]
    fn v3_fork_retry_keeps_pending_fork_frozen_and_migrate_rekey_clears_async_keygen() {
        let host_sk = MlDsa87SigningKey::generate().unwrap();
        let child_host_sk = MlDsa87SigningKey::generate().unwrap();
        let agent_sk = MlDsa87SigningKey::generate().unwrap();
        let old_pub = agent_sk.verifying_key().to_bytes().to_vec();
        let waiter = Arc::new(AsyncKeygenWaiter::new(1));
        let tx_id = [0x44u8; FORK_TX_ID_SIZE];
        let parent_resume = kido_auth_pq::ResumeKeyMaterial::new(
            [0x12u8; RESUME_TICKET_ID_SIZE],
            [0x34u8; RESUME_KEY_SIZE],
        );
        let fork_salt = [0x56u8; FORK_SALT_SIZE];

        let srv = Arc::new(Server {
            creds: RwLock::new(AgentCreds {
                host_key: HostKey::MlDsa87(Box::new(child_host_sk.verifying_key())),
                identity: AgentIdentity::MlDsa87(Box::new(agent_sk)),
                boot: Some(Zeroizing::new(vec![0x77u8; 32])),
                require_pq: true,
                strict_isolation: false,
                rekey_policy: RekeyPolicy::default(),
                resume_policy: ResumePolicy::default(),
                generation: 1,
                pending_fork: Some(PendingForkTx {
                    tx_id: Zeroizing::new(tx_id),
                    prev_host_key: HostKey::MlDsa87(Box::new(host_sk.verifying_key())),
                    prev_identity: AgentIdentity::MlDsa87(Box::new(
                        MlDsa87SigningKey::generate().unwrap(),
                    )),
                    new_host_key: HostKey::MlDsa87(Box::new(child_host_sk.verifying_key())),
                    new_agent_pub: Zeroizing::new(Vec::new()),
                    key_rotation_pending: true,
                    generation: 1,
                    prev_resume: Some(parent_resume),
                    fork_salt: Some(fork_salt),
                    child_ticket_id: Some([0x78u8; RESUME_TICKET_ID_SIZE]),
                }),
                async_keygen: Some(Arc::clone(&waiter)),
            }),
            resume_state: Mutex::new(None),
            fork_init_mu: Mutex::new(()),
            has_pending_fork: AtomicBool::new(true),
            pending: Pending::default(),
            live_pre_auth: AtomicUsize::new(0),
            active_conns: AtomicUsize::new(0),
            active_tunnels: AtomicUsize::new(0),
            max_conns: MIN_MAX_CONNS,
            agent_tcp_port: DEFAULT_PORT,
            default_exec_user: None,
            refusals: RateLog::default(),
            halt: Once::new(),
            mounts: Arc::new(SysMounts),
            sessions: Arc::new(SessionRegistry::default()),
            notify_conn: Mutex::new(None),
            notify_send: Mutex::new(()),
            notify_log: RateLog::default(),
        });

        // 1. After async ML-DSA-87 rotation finishes, PendingForkTx must keep its frozen
        //    empty new_agent_pub and key_rotation_pending=true even though live identity rotated.
        srv.spawn_async_mldsa87_rotation(1, Arc::clone(&waiter));
        waiter.wait().expect("async keygen completes");
        {
            let g = srv.creds.read().unwrap();
            assert_ne!(g.identity.public_key_bytes(), old_pub);
            assert!(g.async_keygen.is_none());
            let pf = g.pending_fork.as_ref().expect("pending fork still present");
            assert!(pf.new_agent_pub.is_empty());
            assert!(pf.key_rotation_pending);
        }

        // 2. OP_MIGRATE_REKEY with rotate_agent_key=false while a generation-1 waiter is present
        //    must clear async_keygen so select_creds never spins.
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let srv_bg = Arc::clone(&srv);
        let th = thread::spawn(move || {
            let (st, _) = ln.accept().unwrap();
            let st = Arc::new(AgentStream::Tcp(st));
            srv_bg.pending.add(1, Arc::clone(&st));
            let permit = srv_bg.acquire_pre_auth_worker().unwrap();
            srv_bg.serve(1, st, permit);
        });

        let rotated_agent_pk = {
            let g = srv.creds.read().unwrap();
            MlDsa87VerifyingKey::from_bytes(&g.identity.public_key_bytes()).unwrap()
        };
        let stale_waiter = Arc::new(AsyncKeygenWaiter::new(1));
        stale_waiter.complete(Ok(()));
        srv.creds.write().unwrap().async_keygen = Some(stale_waiter);

        // First verify a mismatched-generation completed waiter cannot spin select_creds.
        let orphan_hello: Hello = serde_json::from_str(r#"{"v":3}"#).unwrap();
        srv.creds.write().unwrap().async_keygen = Some({
            let w = Arc::new(AsyncKeygenWaiter::new(999));
            w.complete(Ok(()));
            w
        });
        let started = Instant::now();
        let selected = srv
            .select_creds(&orphan_hello)
            .expect("select_creds returns without spinning");
        assert_eq!(selected.snap_gen, 1);
        assert!(started.elapsed() < Duration::from_millis(500));

        // Send real OP_MIGRATE_REKEY(rotate_agent_key=false) over full v3 handshake while
        // a mismatched waiter sits in async_keygen; verify handle_migrate_rekey clears it.
        let dest_host_sk = MlDsa87SigningKey::generate().unwrap();
        let rekey_req = Request {
            op: OP_MIGRATE_REKEY.into(),
            new_host_key: dest_host_sk.verifying_key().to_bytes().to_vec(),
            migrate_nonce: vec![0x9Au8; kido_auth_pq::MIGRATE_NONCE_SIZE],
            rotate_agent_key: false,
            ..Default::default()
        };
        let s = TcpStream::connect(addr).unwrap();
        let br = std::io::BufReader::new(s.try_clone().unwrap());
        let (_got_pk, _cw, mut cr) = kido_auth_pq::client_handshake_v3(
            s,
            br,
            &child_host_sk,
            None,
            Some(&rotated_agent_pk),
            &rekey_req,
            RekeyPolicy::default(),
        )
        .expect("full v3 handshake for migrate_rekey");
        let (_typ, payload) = cr.read_frame().unwrap();
        let resp: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(resp["ok"], true, "migrate_rekey failed: {resp}");
        assert!(srv.creds.read().unwrap().async_keygen.is_none());
        assert_eq!(srv.creds.read().unwrap().generation, 2);
        let _ = th.join();
    }
}
