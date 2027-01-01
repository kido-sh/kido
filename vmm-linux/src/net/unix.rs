//! `--net-unix PATH`: guest outbound TCP connects and DNS A/IN lookups go to a Unix socket.

use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use super::MAX_UNIX_SOCK_PATH_LEN;

pub const ACCEPT: u8 = b'+';
pub const MAX_ANSWER: usize = 1024;
const MAX_DNS_NAME_LEN: usize = 253;
/// Classic RFC 1035 non-EDNS UDP DNS message cap.
const MAX_DNS_UDP_PAYLOAD: usize = 512;

pub const RCODE_OK: u8 = 0;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;

pub fn validate_net_unix_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.ends_with('/')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!(
            "bad --net-unix '{raw}': must be a clean absolute socket path"
        ));
    }
    if raw
        .split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!(
            "bad --net-unix '{raw}': path must be clean and must not contain '.', '..', or '//'"
        ));
    }
    if raw.len() > MAX_UNIX_SOCK_PATH_LEN {
        return Err(format!(
            "bad --net-unix '{raw}': path exceeds {MAX_UNIX_SOCK_PATH_LEN} bytes"
        ));
    }
    Ok(PathBuf::from(raw))
}

pub fn connect(path: &Path, ip: Ipv4Addr, port: u16) -> io::Result<UnixStream> {
    request(path, format!("connect {ip} {port}\n").as_bytes())
}

pub fn lookup(path: &Path, name: &str) -> io::Result<UnixStream> {
    request(path, format!("lookup {name}\n").as_bytes())
}

fn request(path: &Path, line: &[u8]) -> io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || CString::new(bytes).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid unix socket path",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }

    #[cfg(target_os = "linux")]
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    #[cfg(not(target_os = "linux"))]
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };

    #[cfg(not(target_os = "linux"))]
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl < 0 || libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) != 0 {
            return Err(io::Error::last_os_error());
        }
        let fd_fl = libc::fcntl(fd, libc::F_GETFD);
        if fd_fl < 0 || libc::fcntl(fd, libc::F_SETFD, fd_fl | libc::FD_CLOEXEC) != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(target_os = "macos")]
        {
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
        as libc::socklen_t;
    loop {
        let rc = unsafe {
            libc::connect(
                fd,
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }

    #[cfg(target_os = "linux")]
    let send_flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let send_flags = 0;

    let mut written = 0usize;
    while written < line.len() {
        let n = unsafe {
            libc::send(
                fd,
                line.as_ptr().add(written).cast::<libc::c_void>(),
                line.len() - written,
                send_flags,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "request not sent",
            ));
        }
        written += n as usize;
    }
    Ok(stream)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Query {
    pub end: usize,
    pub name: Option<String>,
    pub rcode: u8,
}

/// Returns `None` for packets to drop: responses, non-single questions, compressed or cut-off questions.
pub fn parse_query(q: &[u8]) -> Option<Query> {
    if q.len() < 12 || (q[2] & 0x80) != 0 || u16::from_be_bytes([q[4], q[5]]) != 1 {
        return None;
    }
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut i = 12usize;
    while i < q.len() && q[i] != 0 {
        if (q[i] & 0xc0) != 0 {
            return None;
        }
        let len = q[i] as usize;
        labels.push(q.get(i + 1..i + 1 + len)?);
        i += 1 + len;
    }
    if i >= q.len() || q[i] != 0 || i + 5 > q.len() || i - 12 > MAX_DNS_NAME_LEN + 1 {
        return None;
    }
    let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
    let qclass = u16::from_be_bytes([q[i + 3], q[i + 4]]);
    let end = i + 5;
    if qtype != 1 || qclass != 1 {
        return Some(Query {
            end,
            name: None,
            rcode: RCODE_OK,
        });
    }
    let plain = labels
        .iter()
        .all(|l| l.iter().all(|&b| (b'!'..=b'~').contains(&b) && b != b'.'));
    if labels.is_empty() || !plain {
        return Some(Query {
            end,
            name: None,
            rcode: RCODE_SERVFAIL,
        });
    }
    let name = labels
        .iter()
        .map(|l| String::from_utf8_lossy(l))
        .collect::<Vec<_>>()
        .join(".");
    if name.len() > MAX_DNS_NAME_LEN {
        return Some(Query {
            end,
            name: None,
            rcode: RCODE_SERVFAIL,
        });
    }
    Some(Query {
        end,
        name: Some(name),
        rcode: RCODE_OK,
    })
}

pub fn parse_answer(line: &[u8]) -> Option<Vec<Ipv4Addr>> {
    let text = std::str::from_utf8(line).ok()?;
    text.split_ascii_whitespace()
        .map(|a| a.parse().ok())
        .collect()
}

pub fn reply(q: &[u8], end: usize, rcode: u8, addrs: &[Ipv4Addr]) -> Vec<u8> {
    let all_addrs = if rcode == RCODE_OK { addrs } else { &[] };
    // Cap answer RRs to the 512-byte classic UDP DNS limit without setting TC, since the
    // virtual --net-unix resolver is UDP-only and has no TCP DNS fallback at 10.0.2.3:53.
    let max_records = MAX_DNS_UDP_PAYLOAD.saturating_sub(end) / 16;
    let emit_addrs = &all_addrs[..all_addrs.len().min(max_records)];

    let mut r = Vec::with_capacity(end + emit_addrs.len() * 16);
    r.extend_from_slice(&q[..end]);
    let flags = ((q[2] as u16 & 1) << 8) | 0x8080 | rcode as u16;
    r[2..4].copy_from_slice(&flags.to_be_bytes());
    r[6..8].copy_from_slice(&(emit_addrs.len() as u16).to_be_bytes());
    r[8..12].fill(0);
    for ip in emit_addrs {
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        r.extend_from_slice(&ip.octets());
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    #[test]
    fn validates_net_unix_paths() {
        assert_eq!(
            validate_net_unix_path("/run/proxy/net.sock").unwrap(),
            PathBuf::from("/run/proxy/net.sock")
        );
        for bad in [
            "",
            "/",
            "net.sock",
            "/run/proxy/",
            "/run/../net.sock",
            "/run/./net.sock",
            "/run/net\nsock",
            "/run/net\0sock",
        ] {
            assert!(
                validate_net_unix_path(bad).is_err(),
                "expected invalid path '{bad}' to be rejected"
            );
        }
        let too_long = format!("/{}", "a".repeat(MAX_UNIX_SOCK_PATH_LEN));
        assert!(validate_net_unix_path(&too_long).is_err());
    }

    #[test]
    fn parses_a_queries_and_answers_others_without_lookup() {
        let q = query("c2.example.test", 1);
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.name.as_deref(), Some("c2.example.test"));
        assert_eq!(parsed.end, q.len());

        let aaaa = parse_query(&query("c2.example.test", 28)).unwrap();
        assert_eq!((aaaa.name, aaaa.rcode), (None, RCODE_OK));

        let odd = parse_query(&query("a b.example", 1)).unwrap();
        assert_eq!((odd.name, odd.rcode), (None, RCODE_SERVFAIL));

        let mut response = query("x.example", 1);
        response[2] |= 0x80;
        assert_eq!(parse_query(&response), None);
        assert_eq!(parse_query(&q[..q.len() - 2]), None);
    }

    #[test]
    fn builds_replies_like_a_resolver() {
        let q = query("x.example", 1);
        let r = reply(&q, q.len(), RCODE_OK, &[Ipv4Addr::new(198, 18, 0, 1)]);
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([r[2], r[3]]), 0x8180);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1);
        assert_eq!(&r[r.len() - 4..], &[198, 18, 0, 1]);

        let nx = reply(&q, q.len(), RCODE_NXDOMAIN, &[Ipv4Addr::new(1, 2, 3, 4)]);
        assert_eq!(u16::from_be_bytes([nx[2], nx[3]]), 0x8183);
        assert_eq!(nx.len(), q.len());

        // Oversized answer lists are capped to fit 512-byte classic UDP DNS with TC clear
        // so UDP-only stub resolvers use the returned A records instead of failing on TCP.
        let many: Vec<Ipv4Addr> = (0..35).map(|i| Ipv4Addr::new(198, 18, 0, i)).collect();
        let capped = reply(&q, q.len(), RCODE_OK, &many);
        assert!(capped.len() <= MAX_DNS_UDP_PAYLOAD);
        assert_eq!(u16::from_be_bytes([capped[2], capped[3]]) & 0x0200, 0);
        let emitted = u16::from_be_bytes([capped[6], capped[7]]) as usize;
        assert!(emitted > 0 && emitted < many.len());
    }

    #[test]
    fn reads_answer_lines() {
        assert_eq!(parse_answer(b""), Some(vec![]));
        assert_eq!(
            parse_answer(b"198.18.0.1 198.18.0.2"),
            Some(vec![
                Ipv4Addr::new(198, 18, 0, 1),
                Ipv4Addr::new(198, 18, 0, 2)
            ])
        );
        assert_eq!(parse_answer(b"::1"), None);
    }

    #[test]
    fn sends_one_line_per_request() {
        let dir = std::env::temp_dir().join(format!("kido-net-unix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("net.sock");
        let listener = UnixListener::bind(&path).unwrap();

        let mut stream = connect(&path, Ipv4Addr::new(93, 184, 216, 34), 443).unwrap();
        let (peer, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&peer).read_line(&mut line).unwrap();
        assert_eq!(line, "connect 93.184.216.34 443\n");
        (&peer).write_all(b"+").unwrap();
        stream.set_nonblocking(false).unwrap();
        let mut verdict = [0u8; 1];
        stream.read_exact(&mut verdict).unwrap();
        assert_eq!(verdict[0], ACCEPT);

        let _lookup = lookup(&path, "c2.example.test").unwrap();
        let (peer, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&peer).read_line(&mut line).unwrap();
        assert_eq!(line, "lookup c2.example.test\n");

        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(connect(&path, Ipv4Addr::LOCALHOST, 1).is_err());
    }
}
