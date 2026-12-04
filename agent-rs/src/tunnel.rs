use std::io::{self, BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::proto::{
    ChannelReader, ChannelWriter, DEFAULT_PORT, DeadlineStream, FRAME_RESPONSE, FRAME_TUNNEL_DATA,
    FRAME_TUNNEL_EOF, FrameError, Request, Response,
};
use crate::transport::AgentStream;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const MIN_CONNECT_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TUNNEL_BUF_BYTES: usize = 32 << 10;
const TUNNEL_HELPER_STACK_BYTES: usize = 256 * 1024;

/// Validates `OP_TCP_TUNNEL` target host/port strictly fail-closed against SSRF.
/// Only loopback targets (`127.0.0.1` first, fallback `[::1]`, mapping `0.0.0.0`/`localhost`
/// strictly to loopback) are permitted; non-loopback host/LAN/IMDS/external targets and
/// reserved agent ports (`0`, `1023`, `blocked_agent_port`) are unconditionally rejected.
pub fn resolve_loopback_targets(
    host: &str,
    port: u16,
    blocked_agent_port: u16,
) -> Result<Vec<SocketAddr>, String> {
    if port == 0 {
        return Err("tcp_tunnel: port 0 is not allowed".to_owned());
    }
    if port == DEFAULT_PORT || (blocked_agent_port != 0 && port == blocked_agent_port) {
        return Err(format!(
            "tcp_tunnel: refusing to dial reserved agent control port {port}"
        ));
    }

    let trimmed = host.trim();
    let v4_lo = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let v6_lo = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0));

    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("localhost") {
        // Dialing 127.0.0.1 reaches services bound to either 127.0.0.1 or 0.0.0.0;
        // falling back to [::1] reaches IPv6-only loopback/wildcard listeners.
        return Ok(vec![v4_lo, v6_lo]);
    }
    if trimmed == "127.0.0.1" || trimmed == "0.0.0.0" {
        return Ok(vec![v4_lo]);
    }
    if trimmed == "::1" || trimmed == "[::1]" {
        return Ok(vec![v6_lo]);
    }

    Err(format!(
        "tcp_tunnel: target host {trimmed:?} rejected (loopback only)"
    ))
}

fn connect_timeout_from_req(req: &Request) -> Duration {
    if req.timeout_ms == 0 {
        return DEFAULT_CONNECT_TIMEOUT;
    }
    Duration::from_millis(req.timeout_ms).clamp(MIN_CONNECT_TIMEOUT, MAX_CONNECT_TIMEOUT)
}

/// Dials the first reachable validated loopback candidate for `OP_TCP_TUNNEL` and verifies
/// post-connect that `peer_addr().ip().is_loopback()`.
pub fn dial_loopback(
    host: &str,
    port: u16,
    blocked_agent_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let candidates = resolve_loopback_targets(host, port, blocked_agent_port)?;
    let mut last_err: Option<io::Error> = None;
    for addr in candidates {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let peer_ok = stream
                    .peer_addr()
                    .map(|p| p.ip().is_loopback())
                    .unwrap_or(false);
                if !peer_ok {
                    let _ = stream.shutdown(Shutdown::Both);
                    return Err("tcp_tunnel: connected peer is not loopback".to_owned());
                }
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    let detail = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "no loopback target reachable".to_owned());
    Err(format!("tcp_tunnel: connect loopback:{port}: {detail}"))
}

struct ActiveTunnelGuard<'a>(&'a AtomicUsize);

impl<'a> ActiveTunnelGuard<'a> {
    fn acquire(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for ActiveTunnelGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Handles `OP_TCP_TUNNEL`: dials a strictly loopback-only guest TCP service and proxies
/// full-duplex stream bytes over the authenticated agent channel using `FRAME_TUNNEL_DATA`
/// and `FRAME_TUNNEL_EOF`.
pub fn handle_tcp_tunnel(
    agent_stream: Arc<AgentStream>,
    mut cw: ChannelWriter<DeadlineStream>,
    mut cr: ChannelReader<BufReader<DeadlineStream>>,
    req: &Request,
    is_pq: bool,
    blocked_agent_port: u16,
    active_tunnels: &AtomicUsize,
) {
    let timeout = connect_timeout_from_req(req);
    let target = match dial_loopback(&req.tunnel_host, req.tunnel_port, blocked_agent_port, timeout)
    {
        Ok(s) => Arc::new(s),
        Err(e) => {
            let _ = cw.write_message(FRAME_RESPONSE, &Response::err(e));
            return;
        }
    };

    let _guard = ActiveTunnelGuard::acquire(active_tunnels);
    if cw
        .write_message(FRAME_RESPONSE, &Response::ok_version_for(is_pq))
        .is_err()
    {
        let _ = target.shutdown(Shutdown::Both);
        return;
    }

    let target_down = Arc::clone(&target);
    let agent_down = Arc::clone(&agent_stream);
    let downlink = match thread::Builder::new()
        .stack_size(TUNNEL_HELPER_STACK_BYTES)
        .spawn(move || {
            let mut buf = vec![0u8; TUNNEL_BUF_BYTES];
            loop {
                match (&*target_down).read(&mut buf) {
                    Ok(0) => {
                        let _ = cw.write_frame(FRAME_TUNNEL_EOF, &[]);
                        break;
                    }
                    Ok(n) => {
                        if cw.write_frame(FRAME_TUNNEL_DATA, &buf[..n]).is_err() {
                            let _ = target_down.shutdown(Shutdown::Both);
                            let _ = agent_down.shutdown(Shutdown::Both);
                            break;
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        let _ = cw.write_frame(FRAME_TUNNEL_EOF, &[]);
                        break;
                    }
                }
            }
        }) {
        Ok(h) => h,
        Err(e) => {
            crate::log_line(&format!("tcp_tunnel: spawn downlink thread: {e}"));
            let _ = target.shutdown(Shutdown::Both);
            return;
        }
    };

    loop {
        match cr.read_frame() {
            Ok((FRAME_TUNNEL_DATA, payload)) => {
                if !payload.is_empty() && (&*target).write_all(&payload).is_err() {
                    let _ = target.shutdown(Shutdown::Write);
                    break;
                }
            }
            Ok((FRAME_TUNNEL_EOF, _)) => {
                let _ = target.shutdown(Shutdown::Write);
                break;
            }
            Ok((other, _)) => {
                crate::log_line(&format!("tcp_tunnel: ignoring unexpected frame {other}"));
            }
            Err(FrameError::Eof) => {
                let _ = target.shutdown(Shutdown::Both);
                break;
            }
            Err(_) => {
                let _ = target.shutdown(Shutdown::Both);
                let _ = agent_stream.shutdown(Shutdown::Both);
                break;
            }
        }
    }

    let _ = downlink.join();
    let _ = target.shutdown(Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    use crate::proto;

    #[test]
    fn ssrf_enforcement_rejects_non_loopback_hosts_and_reserved_ports() {
        // Default empty / localhost tries 127.0.0.1 first, then [::1].
        let addrs = resolve_loopback_targets("", 5173, 1023).unwrap();
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0], SocketAddr::from(([127, 0, 0, 1], 5173)));
        assert_eq!(addrs[1], SocketAddr::from((Ipv6Addr::LOCALHOST, 5173)));

        let lo_addrs = resolve_loopback_targets("LocalHost", 8000, 1023).unwrap();
        assert_eq!(lo_addrs[0], SocketAddr::from(([127, 0, 0, 1], 8000)));
        assert_eq!(lo_addrs[1], SocketAddr::from((Ipv6Addr::LOCALHOST, 8000)));

        // Explicit loopback targets map strictly to loopback.
        assert_eq!(
            resolve_loopback_targets("127.0.0.1", 3000, 1023).unwrap(),
            vec![SocketAddr::from(([127, 0, 0, 1], 3000))]
        );
        assert_eq!(
            resolve_loopback_targets("0.0.0.0", 3000, 1023).unwrap(),
            vec![SocketAddr::from(([127, 0, 0, 1], 3000))]
        );
        assert_eq!(
            resolve_loopback_targets("::1", 3000, 1023).unwrap(),
            vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 3000))]
        );
        assert_eq!(
            resolve_loopback_targets("[::1]", 3000, 1023).unwrap(),
            vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 3000))]
        );

        // Reserved ports MUST fail closed.
        assert!(resolve_loopback_targets("", 0, 1023).is_err());
        assert!(resolve_loopback_targets("", 1023, 1023).is_err());
        assert!(resolve_loopback_targets("", 999, 999).is_err());

        // Non-loopback host/LAN/IMDS/DNS/IPv4-mapped/shorthand targets MUST fail closed.
        for bad in [
            "10.0.2.2",
            "10.0.2.15",
            "10.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "172.16.0.1",
            "8.8.8.8",
            "1.1.1.1",
            "::ffff:10.0.2.2",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "fe80::1",
            "fc00::1",
            "::",
            "metadata.google.internal",
            "example.com",
            "127.0.0.1.evil.test",
            "127.0.0.2",
            "127.1",
            "0177.0.0.1",
            "2130706433",
        ] {
            assert!(
                resolve_loopback_targets(bad, 8080, 1023).is_err(),
                "SSRF guard failed to reject host {bad:?}"
            );
        }
    }

    #[test]
    fn tcp_tunnel_full_duplex_echo_and_half_close_over_authenticated_channel() {
        // Start a local guest HTTP/echo server on 127.0.0.1:0.
        let guest_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let guest_port = guest_ln.local_addr().unwrap().port();
        let guest_srv = thread::spawn(move || {
            let (mut s, _) = guest_ln.accept().unwrap();
            let mut req_buf = Vec::new();
            s.read_to_end(&mut req_buf).unwrap();
            assert_eq!(req_buf, b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let mut body = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n".to_vec();
            body.extend((0..65_536usize).map(|i| (i % 251) as u8));
            s.write_all(&body).unwrap();
            let _ = s.shutdown(Shutdown::Both);
        });

        let chan_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let chan_addr = chan_ln.local_addr().unwrap();
        let client_tcp = Arc::new(AgentStream::Tcp(TcpStream::connect(chan_addr).unwrap()));
        let (server_tcp, _) = chan_ln.accept().unwrap();
        let server_stream = Arc::new(AgentStream::Tcp(server_tcp));

        let ss_kem = [0x19u8; kido_auth_pq::MLKEM1024_SS_SIZE];
        let ss_x = [0x29u8; kido_auth_pq::X25519_KEY_SIZE];
        let tr = [0x39u8; kido_auth_pq::TRANSCRIPT_V3_SIZE];
        let (srv_w, srv_r) = proto::new_v3_channel_pair(
            &ss_kem,
            &ss_x,
            tr,
            false,
            proto::RekeyPolicy::default(),
            DeadlineStream::new(Arc::clone(&server_stream), None),
            BufReader::new(DeadlineStream::new(Arc::clone(&server_stream), None)),
        );
        let (mut cli_w, mut cli_r) = proto::new_v3_channel_pair(
            &ss_kem,
            &ss_x,
            tr,
            true,
            proto::RekeyPolicy::default(),
            DeadlineStream::new(Arc::clone(&client_tcp), None),
            BufReader::new(DeadlineStream::new(Arc::clone(&client_tcp), None)),
        );

        let active = Arc::new(AtomicUsize::new(0));
        let active_srv = Arc::clone(&active);
        let req = Request {
            op: proto::OP_TCP_TUNNEL.into(),
            tunnel_port: guest_port,
            ..Default::default()
        };
        let srv_handle = thread::spawn(move || {
            handle_tcp_tunnel(
                server_stream,
                srv_w,
                srv_r,
                &req,
                true,
                1023,
                &active_srv,
            );
        });

        let (typ, resp_bytes) = cli_r.read_frame().unwrap();
        assert_eq!(typ, FRAME_RESPONSE);
        let resp: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["version"], proto::VERSION_V3);

        // Send request in two chunks followed by clean TCP half-close (FRAME_TUNNEL_EOF).
        cli_w
            .write_frame(FRAME_TUNNEL_DATA, b"GET /health HTTP/1.1\r\n")
            .unwrap();
        cli_w
            .write_frame(FRAME_TUNNEL_DATA, b"Host: localhost\r\n\r\n")
            .unwrap();
        cli_w.write_frame(FRAME_TUNNEL_EOF, &[]).unwrap();

        let mut response_data = Vec::new();
        loop {
            let (t, data) = cli_r.read_frame().unwrap();
            match t {
                FRAME_TUNNEL_DATA => response_data.extend_from_slice(&data),
                FRAME_TUNNEL_EOF => break,
                other => panic!("unexpected tunnel frame {other}"),
            }
        }
        let mut expected = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n".to_vec();
        expected.extend((0..65_536usize).map(|i| (i % 251) as u8));
        assert_eq!(response_data, expected);

        guest_srv.join().unwrap();
        srv_handle.join().unwrap();
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[test]
    fn tcp_tunnel_falls_back_to_ipv6_loopback_when_ipv4_not_listening() {
        let Ok(guest_ln) = TcpListener::bind("[::1]:0") else {
            // Host environment lacks IPv6 loopback; skip live IPv6 dial portion.
            return;
        };
        let guest_port = guest_ln.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut s, _) = guest_ln.accept().unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
            s.write_all(b"pong").unwrap();
        });

        let mut conn = dial_loopback("", guest_port, 1023, Duration::from_secs(2)).unwrap();
        assert!(conn.peer_addr().unwrap().ip().is_loopback());
        conn.write_all(b"ping").unwrap();
        let mut out = [0u8; 4];
        conn.read_exact(&mut out).unwrap();
        assert_eq!(&out, b"pong");
        srv.join().unwrap();
    }
}
