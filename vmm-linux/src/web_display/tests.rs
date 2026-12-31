//! Unit, TCP loopback, mailbox watcher, and live Vulkan worker tests for `web_display`.

use super::*;
use std::io::{self, Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn ws_client_frame(opcode: u8, fin: bool, masked: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0F));
    let mask_bit = if masked { 0x80 } else { 0 };
    if payload.len() <= 125 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= 65535 {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if masked {
        let mask = [0x37u8, 0xFA, 0x21, 0x3D];
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

fn ws_read_server_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut h2 = [0u8; 2];
    stream.read_exact(&mut h2).expect("read server ws hdr");
    assert_eq!(h2[0] & 0x80, 0x80, "server frame must have FIN");
    assert_eq!(h2[1] & 0x80, 0, "server frame must be unmasked");
    let opcode = h2[0] & 0x0F;
    let len = match h2[1] & 0x7F {
        n @ 0..=125 => usize::from(n),
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).expect("read 16-bit len");
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).expect("read 64-bit len");
            u64::from_be_bytes(ext) as usize
        }
        _ => unreachable!(),
    };
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload).expect("read server payload");
    }
    (opcode, payload)
}

fn http_get(addr: SocketAddr, req: &str) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(req.as_bytes()).expect("write req");
    let mut raw = Vec::new();
    match s.read_to_end(&mut raw) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset && !raw.is_empty() => {}
        Err(e) => panic!("read resp: {e:?}"),
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header separator");
    let hdr_str = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status: u16 = hdr_str
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, hdr_str, raw[split + 4..].to_vec())
}

#[test]
fn rfc6455_accept_key_matches_spec_vector() {
    // RFC 6455 Section 1.3 canonical test vector.
    let got = ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==");
    assert_eq!(got, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

#[test]
fn ws_frame_rejects_unmasked_rsv_and_oversized() {
    // Unmasked client frame must fail with ProtocolError.
    let unmasked = ws_client_frame(WS_OP_TEXT, true, false, b"hello");
    assert_eq!(
        ws_read_frame(&mut Cursor::new(unmasked), MAX_WS_PAYLOAD_BYTES),
        Err(WsReadError::ProtocolError)
    );

    // Non-zero RSV bit must fail with ProtocolError.
    let mut bad_rsv = ws_client_frame(WS_OP_TEXT, true, true, b"hi");
    bad_rsv[0] |= 0x40;
    assert_eq!(
        ws_read_frame(&mut Cursor::new(bad_rsv), MAX_WS_PAYLOAD_BYTES),
        Err(WsReadError::ProtocolError)
    );

    // Oversized payload header must fail before allocating payload.
    let big = ws_client_frame(WS_OP_BINARY, true, true, &[0xAB; 256]);
    assert_eq!(
        ws_read_frame(&mut Cursor::new(big), 64),
        Err(WsReadError::PayloadTooLarge)
    );

    // Valid masked frame decodes cleanly.
    let ok_raw = ws_client_frame(WS_OP_TEXT, true, true, b"{\"t\":\"focus\",\"f\":true}");
    let res = ws_read_frame(&mut Cursor::new(ok_raw), MAX_WS_PAYLOAD_BYTES).unwrap();
    assert_eq!(
        res,
        WsReadResult::Frame(WsFrame {
            fin: true,
            opcode: WS_OP_TEXT,
            payload: b"{\"t\":\"focus\",\"f\":true}".to_vec(),
        })
    );
}

#[test]
fn addr_size_token_parsing_and_ct_eq() {
    assert_eq!(
        parse_web_display_addr("8080").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
    );
    assert_eq!(
        parse_web_display_addr(":9090").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090)
    );
    assert_eq!(
        parse_web_display_addr("0.0.0.0:8088").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8088)
    );
    assert!(parse_web_display_addr("not-an-addr").is_err());

    assert_eq!(parse_web_display_size("1280x720").unwrap(), (1280, 720));
    assert!(parse_web_display_size("16x16").is_err());
    assert!(parse_web_display_size("99999x720").is_err());

    let auto = resolve_web_display_token("auto").unwrap();
    assert_eq!(auto.len(), 32);
    assert!(resolve_web_display_token("bad token with space").is_err());
    assert!(resolve_web_display_token("").is_err());

    assert!(ct_eq(b"secret-123", b"secret-123"));
    assert!(!ct_eq(b"secret-123", b"secret-124"));
    assert!(!ct_eq(b"secret-123", b"secret-12"));

    let loopback_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
    let loopback_v6: SocketAddr = "[::1]:8080".parse().unwrap();
    let wildcard_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);

    // Omitting token defaults to a 32-char random hex token on any bind address.
    let def_tok = resolve_web_display_token_for_bind(None, loopback_v4)
        .unwrap()
        .expect("default auto token");
    assert_eq!(def_tok.len(), 32);
    assert!(def_tok.bytes().all(|b| b.is_ascii_hexdigit()));
    let pub_tok = resolve_web_display_token_for_bind(None, wildcard_v4)
        .unwrap()
        .expect("default auto token on non-loopback");
    assert_eq!(pub_tok.len(), 32);

    // Explicit "none" is permitted only on loopback addresses.
    assert_eq!(
        resolve_web_display_token_for_bind(Some("none"), loopback_v4).unwrap(),
        None
    );
    assert_eq!(
        resolve_web_display_token_for_bind(Some("NONE"), loopback_v6).unwrap(),
        None
    );
    assert!(resolve_web_display_token_for_bind(Some("none"), wildcard_v4).is_err());

    // Server start rejects unauthenticated non-loopback bind as defense-in-depth.
    assert!(WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        token: None,
        width: 64,
        height: 64,
        max_viewers: 1,
        default_input_only: false,
    })
    .is_err());
}

#[test]
fn http_and_ws_enforce_host_and_origin_validation() {
    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token: None,
        width: 64,
        height: 64,
        max_viewers: 2,
        default_input_only: false,
    })
    .expect("start server");
    let addr = srv.local_addr();
    let port = addr.port();

    // Missing Host header -> 400 Bad Request.
    let (st_no_host, _, _) = http_get(addr, "GET /meta HTTP/1.1\r\n\r\n");
    assert_eq!(st_no_host, 400);

    // Duplicate Host header -> 400 Bad Request.
    let (st_dup_host, _, _) = http_get(
        addr,
        &format!("GET /meta HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert_eq!(st_dup_host, 400);

    // Malformed Host header -> 400 Bad Request.
    let (st_bad_host, _, _) = http_get(addr, "GET /meta HTTP/1.1\r\nHost: 127.0.0.1/evil\r\n\r\n");
    assert_eq!(st_bad_host, 400);

    // Cross-origin HTTP requests -> 403 Forbidden.
    for bad_origin in [
        "http://evil.example",
        &format!("http://evil.example:{port}"),
        "http://127.0.0.1:1",
        "http://127.0.0.1",
        &format!("http://localhost:{port}"),
        "null",
        "file://",
        &format!("http://127.0.0.1:{port}/path"),
    ] {
        let (st, _, _) = http_get(
            addr,
            &format!(
                "GET /meta HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {bad_origin}\r\n\r\n"
            ),
        );
        assert_eq!(st, 403, "expected 403 for HTTP Origin '{bad_origin}'");
    }

    // Duplicate Origin headers -> 403 Forbidden.
    let (st_dup_orig, _, _) = http_get(
        addr,
        &format!(
            "GET /meta HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n\r\n"
        ),
    );
    assert_eq!(st_dup_orig, 403);

    // Matching Origin on HTTP endpoint -> 200 OK (including case-insensitive host and IPv6).
    let (st_ok_http, _, _) = http_get(
        addr,
        &format!(
            "GET /meta HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n\r\n"
        ),
    );
    assert_eq!(st_ok_http, 200);
    let (st_ok_ci, _, _) = http_get(
        addr,
        &format!(
            "GET /meta HTTP/1.1\r\nHost: LOCALHOST:{port}\r\nOrigin: http://localhost:{port}\r\n\r\n"
        ),
    );
    assert_eq!(st_ok_ci, 200);
    let (st_ok_v6, _, _) = http_get(
        addr,
        &format!("GET /meta HTTP/1.1\r\nHost: [::1]:{port}\r\nOrigin: http://[::1]:{port}\r\n\r\n"),
    );
    assert_eq!(st_ok_v6, 200);
    let (st_ok_def_port, _, _) = http_get(
        addr,
        "GET /meta HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:80\r\n\r\n",
    );
    assert_eq!(st_ok_def_port, 200);

    // Cross-origin WebSocket upgrade -> 403 Forbidden.
    for bad_origin in [
        "http://evil.example",
        &format!("http://evil.example:{port}"),
        "http://127.0.0.1:1",
        "null",
    ] {
        let (st_ws, _, _) = http_get(
            addr,
            &format!(
                "GET /ws HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Origin: {bad_origin}\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Version: 13\r\n\r\n"
            ),
        );
        assert_eq!(st_ws, 403, "expected 403 for WS Origin '{bad_origin}'");
    }

    // Matching Origin WebSocket upgrade -> 101 Switching Protocols.
    let mut ws = TcpStream::connect(addr).expect("ws connect");
    ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    ws.write_all(
        format!(
            "GET /ws HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let mut resp = Vec::new();
    let mut b = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b).unwrap();
        resp.push(b[0]);
    }
    assert!(
        String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101"),
        "expected 101 for same-origin WS upgrade, got: {}",
        String::from_utf8_lossy(&resp)
    );
    ws.write_all(&ws_client_frame(
        WS_OP_CLOSE,
        true,
        true,
        &1000u16.to_be_bytes(),
    ))
    .unwrap();
    drop(ws);
    srv.shutdown();
}

#[test]
fn pixel_format_conversions_bgra8_10bit_xr10_and_rgba16f() {
    // BGRA8 -> RGBA8
    let bgra = [0x11u8, 0x22, 0x33, 0x44];
    let rgba = convert_to_rgba8(1, 1, MTL_PF_BGRA8_UNORM, &bgra, 4).unwrap();
    assert_eq!(rgba, vec![0x33, 0x22, 0x11, 0x44]);

    // RGB10A2Unorm: R=1023, G=0, B=512, A=3
    let rgb10 = (1023u32) | (512u32 << 20) | (3u32 << 30);
    let rgba10 = convert_to_rgba8(1, 1, MTL_PF_RGB10A2_UNORM, &rgb10.to_le_bytes(), 4).unwrap();
    assert_eq!(rgba10[0], 255);
    assert_eq!(rgba10[1], 0);
    assert!((127..=128).contains(&rgba10[2]));
    assert_eq!(rgba10[3], 255);

    // BGR10_XR: B=384 (0.0), G=639 (~0.5), R=894 (1.0)
    let xr = 384u32 | (639u32 << 10) | (894u32 << 20);
    let rgba_xr = convert_to_rgba8(1, 1, MTL_PF_BGR10_XR, &xr.to_le_bytes(), 4).unwrap();
    assert_eq!(rgba_xr[0], 255);
    assert!((127..=128).contains(&rgba_xr[1]));
    assert_eq!(rgba_xr[2], 0);
    assert_eq!(rgba_xr[3], 255);

    // BGRA10_XR (64-bit: B=894<<6, G=384<<6, R=384<<6, A=894<<6)
    let mut xr64 = [0u8; 8];
    xr64[0..2].copy_from_slice(&((894u16) << 6).to_le_bytes());
    xr64[2..4].copy_from_slice(&((384u16) << 6).to_le_bytes());
    xr64[4..6].copy_from_slice(&((384u16) << 6).to_le_bytes());
    xr64[6..8].copy_from_slice(&((894u16) << 6).to_le_bytes());
    let rgba_xr64 = convert_to_rgba8(1, 1, MTL_PF_BGRA10_XR, &xr64, 8).unwrap();
    assert_eq!(rgba_xr64, vec![0, 0, 255, 255]);

    // RGBA16Float: R=1.0 (0x3C00), G=0.5 (0x3800), B=0.0 (0x0000), A=1.0 (0x3C00)
    let mut f16px = [0u8; 8];
    f16px[0..2].copy_from_slice(&0x3C00u16.to_le_bytes());
    f16px[2..4].copy_from_slice(&0x3800u16.to_le_bytes());
    f16px[4..6].copy_from_slice(&0x0000u16.to_le_bytes());
    f16px[6..8].copy_from_slice(&0x3C00u16.to_le_bytes());
    let rgba_f16 = convert_to_rgba8(1, 1, MTL_PF_RGBA16_FLOAT, &f16px, 8).unwrap();
    assert_eq!(rgba_f16, vec![255, 128, 0, 255]);

    // Dimension and truncation rejection.
    assert!(convert_to_rgba8(0, 10, MTL_PF_RGBA8_UNORM, &[], 0).is_err());
    assert!(convert_to_rgba8(MAX_FRAME_DIM + 1, 1, MTL_PF_RGBA8_UNORM, &[], 0).is_err());
    assert!(convert_to_rgba8(4, 4, MTL_PF_RGBA8_UNORM, &[0u8; 8], 16).is_err());
}

#[test]
fn rle_roundtrip_and_compression() {
    let mut solid = Vec::with_capacity(64 * 64 * 4);
    for y in 0..64 {
        for x in 0..64 {
            if y < 32 {
                solid.extend_from_slice(&[0x10, 0x20, 0x30, 0xFF]);
            } else {
                solid.extend_from_slice(&[(x as u8), (y as u8), 0x80, 0xFF]);
            }
        }
    }
    let enc = encode_rle_rgba8(&solid);
    assert!(enc.len() < solid.len(), "expected RLE compression on solid half");
    let dec = decode_rle_rgba8(&enc, solid.len()).unwrap();
    assert_eq!(dec, solid);

    // Mixed run/literal lengths across SIMD (4-pixel) and 128-pixel chunk boundaries.
    for n_px in [1usize, 2, 3, 4, 5, 7, 8, 9, 127, 128, 129, 255, 256, 257, 1024] {
        let mut pat = Vec::with_capacity(n_px * 4);
        let mut st = (n_px as u32).wrapping_mul(0x27d4_eb2d) ^ 0x1656_67b1;
        let mut i = 0;
        while i < n_px {
            st = st.wrapping_mul(1664525).wrapping_add(1013904223);
            let px = st.to_le_bytes();
            let rep = if (st & 3) == 0 {
                (((st >> 8) & 15) as usize + 1).min(n_px - i)
            } else {
                1
            };
            for _ in 0..rep {
                pat.extend_from_slice(&px);
            }
            i += rep;
        }
        let rle = encode_rle_rgba8(&pat);
        let dec = decode_rle_rgba8(&rle, pat.len()).unwrap();
        assert_eq!(dec, pat, "RLE roundtrip mismatch for n_px={n_px}");
    }
}

#[test]
fn input_bounds_validation_and_motion_coalescing() {
    // Invalid coordinates, button codes, key codes, and event types must fail.
    assert!(parse_input_json("{\"t\":\"move\",\"x\":1e9,\"y\":0}", 1280, 720, 1).is_err());
    assert!(parse_input_json("{\"t\":\"btn\",\"b\":99,\"d\":true}", 1280, 720, 1).is_err());
    assert!(parse_input_json("{\"t\":\"key\",\"c\":9999,\"d\":true}", 1280, 720, 1).is_err());
    assert!(parse_input_json("{\"t\":\"unknown\"}", 1280, 720, 1).is_err());
    assert!(parse_input_binary(&[0u8; 12], 1).is_err());

    // Motion coalescing preserves every discrete key event under backpressure.
    let q = WebInputQueue::new(16);
    for i in 0..20 {
        let ev = parse_input_json(
            &format!("{{\"t\":\"move\",\"x\":{i},\"y\":10,\"dx\":1,\"dy\":2}}"),
            1280,
            720,
            100 + i as u64,
        )
        .unwrap();
        assert!(q.push(ev));
    }
    let key_dn = parse_input_json("{\"t\":\"key\",\"c\":4,\"d\":true}", 1280, 720, 200).unwrap();
    let key_up = parse_input_json("{\"t\":\"key\",\"c\":4,\"d\":false}", 1280, 720, 201).unwrap();
    assert!(q.push(key_dn));
    assert!(q.push(key_up));

    let (events, pending, _, coalesced, dropped) = q.poll_events(64);
    assert_eq!(pending, 0);
    assert_eq!(dropped, 0);
    assert!(coalesced > 0, "expected motion coalescing at high water");
    assert!(events.iter().any(|e| e.ev_type == KMTL_IN_EV_KEY_DOWN && e.code == 4));
    assert!(events.iter().any(|e| e.ev_type == KMTL_IN_EV_KEY_UP && e.code == 4));
}

#[test]
fn display_mailbox_seqlock_roundtrip() {
    let mb = DisplayMailbox::create(65536, 64, 64).unwrap();
    let frame1 = vec![0x42u8; 64 * 64 * 4];
    let s1 = mb
        .write_frame_seqlock(64, 64, MTL_PF_BGRA8_UNORM, 256, &frame1)
        .unwrap();
    assert_eq!(s1, 1);

    let got1 = mb.read_latest(0).unwrap().expect("frame 1");
    assert_eq!(got1.0, 1);
    assert_eq!(got1.1, 64);
    assert_eq!(got1.2, 64);
    assert_eq!(got1.3, MTL_PF_BGRA8_UNORM);
    assert_eq!(got1.5, frame1);
    assert!(mb.read_latest(1).unwrap().is_none());

    // Write two frames rapidly and verify reader sees the newest untorn frame.
    let frame2 = vec![0xAAu8; 64 * 64 * 4];
    let frame3 = vec![0x55u8; 64 * 64 * 4];
    let _ = mb
        .write_frame_seqlock(64, 64, MTL_PF_RGBA8_UNORM, 256, &frame2)
        .unwrap();
    let s3 = mb
        .write_frame_seqlock(64, 64, MTL_PF_RGBA8_UNORM, 256, &frame3)
        .unwrap();
    assert_eq!(s3, 3);
    let got3 = mb.read_latest(1).unwrap().expect("frame 3");
    assert_eq!(got3.0, 3);
    assert_eq!(got3.5, frame3);
}

#[test]
fn e2e_loopback_http_snapshots_ws_streaming_auth_drop_and_input() {
    let token = "test-secret-token-42".to_string();
    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token: Some(token.clone()),
        width: 64,
        height: 64,
        max_viewers: 2,
        default_input_only: false,
    })
    .expect("start web display server");
    let addr = srv.local_addr();

    // 1. /healthz works without auth; / and /meta enforce token auth.
    let (st_hz, _, hz_body) = http_get(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(st_hz, 200);
    assert!(String::from_utf8_lossy(&hz_body).contains("\"ok\":true"));

    let (st_unauth, _, _) = http_get(addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(st_unauth, 401);

    let (st_bad_tok, _, _) = http_get(
        addr,
        "GET /meta?token=wrong HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(st_bad_tok, 401);

    // 2. HTML5 viewer page via Bearer auth.
    let (st_root, _, root_body) = http_get(
        addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
        ),
    );
    assert_eq!(st_root, 200);
    let html = String::from_utf8_lossy(&root_body);
    assert!(html.contains("<canvas id=\"screen\""));
    assert!(html.contains("Kido Remote Display"));

    // 3. Publish synthetic BGRA8 frame 1 and verify /frame.bmp and /frame.png snapshots.
    let mut bgra1 = Vec::with_capacity(64 * 64 * 4);
    for y in 0..64u8 {
        for x in 0..64u8 {
            bgra1.extend_from_slice(&[x, y, 0xCC, 0xFF]); // B=x, G=y, R=0xCC, A=0xFF
        }
    }
    let seq1 = srv
        .publish_frame(64, 64, MTL_PF_BGRA8_UNORM, &bgra1, 64 * 4)
        .expect("publish frame 1");
    assert_eq!(seq1, 1);

    let (st_bmp, _, bmp) = http_get(
        addr,
        &format!("GET /frame.bmp?token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    assert_eq!(st_bmp, 200);
    assert_eq!(&bmp[0..2], b"BM");
    assert_eq!(bmp.len(), 54 + 64 * 64 * 4);

    let (st_png, _, png) = http_get(
        addr,
        &format!("GET /frame.png?token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    assert_eq!(st_png, 200);
    assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);

    // 4. Connect a real RFC 6455 WebSocket client over TCP.
    let mut ws = TcpStream::connect(addr).expect("ws connect");
    ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let upgrade_req = format!(
        "GET /ws?token={token} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    ws.write_all(upgrade_req.as_bytes()).unwrap();

    let mut resp_buf = Vec::new();
    let mut tmp = [0u8; 1];
    while !resp_buf.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut tmp).unwrap();
        resp_buf.push(tmp[0]);
    }
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(resp_str.starts_with("HTTP/1.1 101 Switching Protocols"));
    assert!(resp_str.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    // Receive initial binary frame (seq 1) and verify exact RGBA pixel bytes!
    let (op1, pkt1) = ws_read_server_frame(&mut ws);
    assert_eq!(op1, WS_OP_BINARY);
    assert_eq!(&pkt1[0..4], &FRAME_WIRE_MAGIC);
    assert_eq!(u64::from_le_bytes(pkt1[8..16].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(pkt1[16..20].try_into().unwrap()), 64);
    assert_eq!(u32::from_le_bytes(pkt1[20..24].try_into().unwrap()), 64);
    let enc1 = pkt1[5];
    let rgba1 = if enc1 == FRAME_ENC_RLE_RGBA8 {
        decode_rle_rgba8(&pkt1[32..], 64 * 64 * 4).unwrap()
    } else {
        pkt1[32..].to_vec()
    };
    // Pixel (3, 5) was BGRA=(3, 5, 0xCC, 0xFF) -> RGBA=(0xCC, 5, 3, 0xFF).
    let idx = (5 * 64 + 3) * 4;
    assert_eq!(&rgba1[idx..idx + 4], &[0xCC, 5, 3, 0xFF]);

    // 5. Latest-frame drop semantics: burst frames 2..=6 before reading; server stays
    //    non-blocking and viewer receives latest seq 6 (skipping intermediate frames).
    for n in 2..=6u8 {
        let solid = vec![n; 64 * 64 * 4];
        let s = srv
            .publish_frame(64, 64, MTL_PF_RGBA8_UNORM, &solid, 64 * 4)
            .unwrap();
        assert_eq!(s, u64::from(n));
    }
    let mut last_seen = 1u64;
    while last_seen < 6 {
        let (op, pkt) = ws_read_server_frame(&mut ws);
        assert_eq!(op, WS_OP_BINARY);
        last_seen = u64::from_le_bytes(pkt[8..16].try_into().unwrap());
        if last_seen == 6 {
            let enc = pkt[5];
            assert_eq!(enc, FRAME_ENC_RLE_RGBA8, "solid frame should use RLE");
            let dec = decode_rle_rgba8(&pkt[32..], 64 * 64 * 4).unwrap();
            assert!(dec.iter().all(|&b| b == 6));
        }
    }

    // 6. Send Ping -> expect Pong, then send pointer + key events and verify receipt.
    ws.write_all(&ws_client_frame(WS_OP_PING, true, true, b"ping1"))
        .unwrap();
    let (pong_op, pong_payload) = ws_read_server_frame(&mut ws);
    assert_eq!(pong_op, WS_OP_PONG);
    assert_eq!(pong_payload, b"ping1");

    ws.write_all(&ws_client_frame(
        WS_OP_TEXT,
        true,
        true,
        b"{\"t\":\"move\",\"x\":32.5,\"y\":16.25,\"dx\":2,\"dy\":-1,\"mod\":65536}",
    ))
    .unwrap();
    ws.write_all(&ws_client_frame(
        WS_OP_TEXT,
        true,
        true,
        b"{\"t\":\"key\",\"c\":4,\"d\":true,\"r\":false,\"mod\":0}",
    ))
    .unwrap();
    ws.flush().unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut collected = Vec::new();
    while collected.len() < 2 && Instant::now() < deadline {
        let (evs, _, _, _, _) = srv.input_queue().poll_events(16);
        collected.extend(evs);
        if collected.len() < 2 {
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert_eq!(collected.len(), 2, "expected move + key events");
    assert_eq!(collected[0].ev_type, KMTL_IN_EV_PTR_MOVE);
    assert_eq!(collected[0].x_q16, (32.5 * 65536.0) as i32);
    assert_eq!(collected[0].y_q16, (16.25 * 65536.0) as i32);
    assert_eq!(collected[1].ev_type, KMTL_IN_EV_KEY_DOWN);
    assert_eq!(collected[1].code, 4);

    // Verify wire-encoded KMTL_OP_POLL_INPUT payload layout.
    let _ = srv.input_queue().push(KmtlInputEvent {
        timestamp_ns: 999,
        ev_type: KMTL_IN_EV_KEY_UP,
        code: 4,
        flags: 0,
        x_q16: 0,
        y_q16: 0,
        dx_q16: 0,
        dy_q16: 0,
    });
    let (cnt, pend, wire) = srv.input_queue().poll_wire_bytes(16, 4096).unwrap();
    assert_eq!(cnt, 1);
    assert_eq!(pend, 0);
    assert_eq!(wire.len(), KMTL_INPUT_POLL_RESP_LEN + KMTL_INPUT_EVENT_LEN);
    assert_eq!(
        u32::from_le_bytes(wire[0..4].try_into().unwrap()),
        KMTL_INPUT_TIER_WEB_COALESCED
    );

    // 7. Clean close & shutdown (joins all threads with zero leaks).
    ws.write_all(&ws_client_frame(WS_OP_CLOSE, true, true, &1000u16.to_be_bytes()))
        .unwrap();
    drop(ws);
    srv.shutdown();
}

#[test]
fn http_bounds_method_and_max_viewers_cap() {
    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token: None,
        width: 64,
        height: 64,
        max_viewers: 1,
        default_input_only: false,
    })
    .expect("start server");
    let addr = srv.local_addr();

    // Method rejection (POST -> 405).
    let (st_post, _, _) = http_get(addr, "POST / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(st_post, 405);

    // Oversized HTTP header (> 8192 bytes -> 431).
    let huge_hdr = format!(
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
        "A".repeat(MAX_HTTP_HEADER_BYTES + 128)
    );
    let (st_431, _, _) = http_get(addr, &huge_hdr);
    assert_eq!(st_431, 431);

    // Snapshot before first frame returns 503 cleanly.
    let (st_no_frame, _, _) = http_get(addr, "GET /frame.png HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(st_no_frame, 503);

    // Connect viewer #1 (max_viewers = 1).
    let mut ws1 = TcpStream::connect(addr).unwrap();
    ws1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    ws1.write_all(
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .unwrap();
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        ws1.read_exact(&mut b).unwrap();
        buf.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 101"));

    // Viewer #2 must be rejected with 503 Service Unavailable.
    let (st_cap, _, _) = http_get(
        addr,
        "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    );
    assert_eq!(st_cap, 503);

    // Fragmented text input + binary 24B input over viewer #1.
    ws1.write_all(&ws_client_frame(WS_OP_TEXT, false, true, b"{\"t\":\"btn\","))
        .unwrap();
    ws1.write_all(&ws_client_frame(
        WS_OP_CONT,
        true,
        true,
        b"\"b\":0,\"d\":true,\"x\":10,\"y\":20}",
    ))
    .unwrap();
    let mut bin_ev = [0u8; 24];
    bin_ev[0..2].copy_from_slice(&KMTL_IN_EV_KEY_DOWN.to_le_bytes());
    bin_ev[2..4].copy_from_slice(&13u16.to_le_bytes());
    ws1.write_all(&ws_client_frame(WS_OP_BINARY, true, true, &bin_ev))
        .unwrap();
    ws1.flush().unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut got = Vec::new();
    while got.len() < 2 && Instant::now() < deadline {
        let (evs, _, _, _, _) = srv.input_queue().poll_events(16);
        got.extend(evs);
        if got.len() < 2 {
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].ev_type, KMTL_IN_EV_BTN_DOWN);
    assert_eq!(got[0].code, 0);
    assert_eq!(got[1].ev_type, KMTL_IN_EV_KEY_DOWN);
    assert_eq!(got[1].code, 13);

    // Clean close on viewer #1 and shutdown.
    ws1.write_all(&ws_client_frame(WS_OP_CLOSE, true, true, &1000u16.to_be_bytes()))
        .unwrap();
    drop(ws1);
    srv.shutdown();
}

#[test]
fn mailbox_watcher_streams_to_ws_client_end_to_end() {
    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token: None,
        width: 64,
        height: 64,
        max_viewers: 2,
        default_input_only: false,
    })
    .expect("start server");
    let addr = srv.local_addr();

    let mb = Arc::new(DisplayMailbox::create(65536, 64, 64).unwrap());
    let (notify_r, notify_w) = create_notify_pipe().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let watcher =
        spawn_mailbox_watcher(Arc::clone(&mb), notify_r, Arc::clone(&srv), Arc::clone(&stop))
            .unwrap();

    let mut ws = TcpStream::connect(addr).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    ws.write_all(
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .unwrap();
    let mut resp = Vec::new();
    let mut b = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b).unwrap();
        resp.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101"));

    // Simulate kido-vk-worker writing a BGRA8 frame into the shared mailbox and notifying pipe.
    let mut bgra = Vec::with_capacity(64 * 64 * 4);
    for _ in 0..(64 * 64) {
        bgra.extend_from_slice(&[0x12, 0x34, 0x56, 0xFF]);
    }
    mb.write_frame_seqlock(64, 64, MTL_PF_BGRA8_UNORM, 64 * 4, &bgra)
        .unwrap();
    let sig = [1u8];
    assert_eq!(
        unsafe { libc::write(notify_w, sig.as_ptr().cast(), 1) },
        1
    );

    let (op, pkt) = ws_read_server_frame(&mut ws);
    assert_eq!(op, WS_OP_BINARY);
    assert_eq!(&pkt[0..4], &FRAME_WIRE_MAGIC);
    assert_eq!(u64::from_le_bytes(pkt[8..16].try_into().unwrap()), 1);
    let rgba = if pkt[5] == FRAME_ENC_RLE_RGBA8 {
        decode_rle_rgba8(&pkt[32..], 64 * 64 * 4).unwrap()
    } else {
        pkt[32..].to_vec()
    };
    assert_eq!(&rgba[0..4], &[0x56, 0x34, 0x12, 0xFF]);

    stop.store(true, Ordering::Release);
    unsafe { libc::close(notify_w) };
    watcher.join().unwrap();
    drop(ws);
    srv.shutdown();
}

#[test]
fn input_only_mode_skips_video_readback_and_toggles_dynamically() {
    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token: None,
        width: 64,
        height: 64,
        max_viewers: 2,
        default_input_only: false,
    })
    .expect("start server");
    let addr = srv.local_addr();

    let mb = Arc::new(DisplayMailbox::create(65536, 64, 64).unwrap());
    srv.attach_mailbox(Arc::clone(&mb));
    assert_eq!(mb.video_viewers(), 0);

    // Connect a viewer in input-only mode: active_viewers == 1, video_viewers == 0.
    let mut ws = TcpStream::connect(addr).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    ws.write_all(
        b"GET /ws?mode=input HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .unwrap();
    let mut resp = Vec::new();
    let mut b = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b).unwrap();
        resp.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101"));

    // Send input event while in input-only mode; must be delivered immediately with 0 video viewers.
    let ev_json = br#"{"t":"move","x":12,"y":34,"dx":1,"dy":2,"mod":0}"#;
    ws.write_all(&ws_client_frame(WS_OP_TEXT, true, true, ev_json))
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while srv.input_queue().total_pushed() == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(srv.active_viewers(), 1);
    assert_eq!(srv.video_viewers(), 0);
    assert_eq!(mb.video_viewers(), 0);
    assert!(srv.input_queue().total_pushed() >= 1);

    // Request one-shot snapshot while in input-only mode: mailbox snapshot_req must advance.
    let before_req = mb.request_snapshot();
    assert!(before_req >= 1);

    // Dynamically enable video over the same WebSocket connection.
    let toggle_on = br#"{"t":"video","enabled":true}"#;
    ws.write_all(&ws_client_frame(WS_OP_TEXT, true, true, toggle_on))
        .unwrap();
    let deadline2 = std::time::Instant::now() + Duration::from_secs(2);
    while mb.video_viewers() == 0 && std::time::Instant::now() < deadline2 {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(srv.video_viewers(), 1);
    assert_eq!(mb.video_viewers(), 1);

    // Publish a frame now and verify the toggled viewer receives it.
    let rgba = vec![0x88u8; 64 * 64 * 4];
    srv.publish_frame(64, 64, MTL_PF_RGBA8_UNORM, &rgba, 64 * 4)
        .unwrap();
    let (op, pkt) = ws_read_server_frame(&mut ws);
    assert_eq!(op, WS_OP_BINARY);
    assert_eq!(&pkt[0..4], &FRAME_WIRE_MAGIC);

    // Toggle back to input-only and verify video_viewers drops back to 0.
    let toggle_off = br#"{"t":"video","enabled":false}"#;
    ws.write_all(&ws_client_frame(WS_OP_TEXT, true, true, toggle_off))
        .unwrap();
    let deadline3 = std::time::Instant::now() + Duration::from_secs(2);
    while mb.video_viewers() != 0 && std::time::Instant::now() < deadline3 {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(srv.video_viewers(), 0);
    assert_eq!(mb.video_viewers(), 0);

    ws.write_all(&ws_client_frame(
        WS_OP_CLOSE,
        true,
        true,
        &1000u16.to_be_bytes(),
    ))
    .unwrap();
    drop(ws);
    srv.shutdown();
}

#[test]
#[ignore]
fn web_display_frame_publish_throughput_benchmark() {
    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token: None,
        width: 1280,
        height: 720,
        max_viewers: 4,
        default_input_only: false,
    })
    .unwrap();

    // Synthetic desktop-like 1280x720 BGRA8 frame (mostly flat UI regions + gradient bar).
    let (w, h) = (1280u32, 720u32);
    let mut desktop_bgra = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let idx = ((y * w + x) * 4) as usize;
            if y < 32 {
                desktop_bgra[idx..idx + 4].copy_from_slice(&[0x28, 0x24, 0x20, 0xFF]);
            } else if y > 680 {
                desktop_bgra[idx..idx + 4].copy_from_slice(&[(x & 0xFF) as u8, 0x60, 0xA0, 0xFF]);
            } else {
                desktop_bgra[idx..idx + 4].copy_from_slice(&[0x18, 0x16, 0x14, 0xFF]);
            }
        }
    }
    let iters = 120u32;
    let t0 = Instant::now();
    for _ in 0..iters {
        srv.publish_frame(w, h, MTL_PF_BGRA8_UNORM, &desktop_bgra, (w * 4) as usize)
            .unwrap();
    }
    let dt_desktop = t0.elapsed();
    let latest = srv.latest_frame().unwrap();
    let desktop_wire_kb = latest.wire_len() as f64 / 1024.0;
    let desktop_fps = f64::from(iters) / dt_desktop.as_secs_f64();

    // Noisy 1280x720 BGRA8 frame (triggers raw fallback).
    let mut noisy_bgra = vec![0u8; (w * h * 4) as usize];
    let mut state: u32 = 0x1234_5678;
    for px in noisy_bgra.chunks_exact_mut(4) {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        px.copy_from_slice(&state.to_le_bytes());
    }
    let t1 = Instant::now();
    for _ in 0..iters {
        srv.publish_frame(w, h, MTL_PF_BGRA8_UNORM, &noisy_bgra, (w * 4) as usize)
            .unwrap();
    }
    let dt_noisy = t1.elapsed();
    let noisy_latest = srv.latest_frame().unwrap();
    let noisy_wire_kb = noisy_latest.wire_len() as f64 / 1024.0;
    let noisy_fps = f64::from(iters) / dt_noisy.as_secs_f64();

    let t_png = Instant::now();
    let png = encode_png_rgba8(w, h, &latest.rgba).unwrap();
    let dt_png_ms = t_png.elapsed().as_secs_f64() * 1000.0;

    let t_bmp = Instant::now();
    let bmp = encode_bmp_rgba8(w, h, &latest.rgba).unwrap();
    let dt_bmp_ms = t_bmp.elapsed().as_secs_f64() * 1000.0;

    println!(
        "BENCH 720p desktop: {desktop_fps:.1} FPS ({:.2} ms/frame, wire={desktop_wire_kb:.1} KiB, enc={})",
        dt_desktop.as_secs_f64() * 1000.0 / f64::from(iters),
        latest.wire_encoding()
    );
    println!(
        "BENCH 720p noisy:   {noisy_fps:.1} FPS ({:.2} ms/frame, wire={noisy_wire_kb:.1} KiB, enc={})",
        dt_noisy.as_secs_f64() * 1000.0 / f64::from(iters),
        noisy_latest.wire_encoding()
    );
    println!(
        "BENCH 720p snap:    PNG={:.2} ms ({:.1} KiB), BMP={:.2} ms ({:.1} KiB)",
        dt_png_ms,
        png.len() as f64 / 1024.0,
        dt_bmp_ms,
        bmp.len() as f64 / 1024.0
    );
    srv.shutdown();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore]
fn live_vk_worker_headless_web_display_e2e() {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let worker_bin = std::env::var("KIDO_VK_WORKER_BIN")
        .unwrap_or_else(|_| "./vk-worker/kido-vk-worker".to_string());
    let width: u32 = 640;
    let height: u32 = 360;
    let frames_to_render: u32 = 60;

    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token: Some("live-vk-test-token".to_string()),
        width,
        height,
        max_viewers: 4,
        default_input_only: false,
    })
    .expect("start WebDisplayServer");
    let addr = srv.local_addr();

    let mb = Arc::new(
        DisplayMailbox::create(DISP_MAILBOX_DEFAULT_SLOT_BYTES, width, height)
            .expect("create KDMB mailbox"),
    );
    let (notify_r, notify_w) = create_notify_pipe().expect("create notify pipe");
    let stop = Arc::new(AtomicBool::new(false));
    let watcher =
        spawn_mailbox_watcher(Arc::clone(&mb), notify_r, Arc::clone(&srv), Arc::clone(&stop))
            .expect("spawn mailbox watcher");

    // Create 64 MiB anonymous SHM memfd + UNIX socketpair for kido-vk-worker.
    let shm_bytes: u64 = 64 * 1024 * 1024;
    let shm_name = b"kido-vk-e2e-shm\0";
    let shm_fd = unsafe { libc::memfd_create(shm_name.as_ptr().cast(), 0) };
    assert!(shm_fd >= 0, "memfd_create shm failed");
    assert_eq!(unsafe { libc::ftruncate(shm_fd, shm_bytes as libc::off_t) }, 0);

    let (mut host_sock, child_sock) = UnixStream::pair().expect("UnixStream::pair");
    host_sock
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let child_sock_fd = child_sock.as_raw_fd();
    let frame_fd = mb.raw_fd();

    // Clear FD_CLOEXEC on the four FDs inherited by kido-vk-worker.
    let mut child = unsafe {
        Command::new(&worker_bin)
            .args([
                "--sock-fd",
                &child_sock_fd.to_string(),
                "--shm-fd",
                &shm_fd.to_string(),
                "--shm-bytes",
                &shm_bytes.to_string(),
                "--headless-display",
                "--display-size",
                &format!("{width}x{height}"),
                "--display-frame-fd",
                &frame_fd.to_string(),
                "--display-notify-fd",
                &notify_w.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .pre_exec(move || {
                for fd in [child_sock_fd, shm_fd, frame_fd, notify_w] {
                    let fl = libc::fcntl(fd, libc::F_GETFD);
                    if fl >= 0 {
                        libc::fcntl(fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC);
                    }
                }
                Ok(())
            })
            .spawn()
            .expect("spawn kido-vk-worker")
    };
    drop(child_sock);
    unsafe {
        libc::close(shm_fd);
        libc::close(notify_w);
    }

    let rpc = |sock: &mut UnixStream,
               opcode: u32,
               client_id: u32,
               handle: u64,
               arg0: u64,
               arg1: u64,
               payload: &[u8],
               out_cap: u32|
     -> (i32, u64, u64, u64, Vec<u8>) {
        let mut hdr = [0u8; 1 + 40 + 8];
        hdr[0] = 0; // KMTL_FRAME_GUEST_RPC
        hdr[1..5].copy_from_slice(&0x4B4D_544Cu32.to_le_bytes()); // KMTL_MAGIC
        hdr[5..9].copy_from_slice(&1u32.to_le_bytes()); // KMTL_PROTO_VERSION
        hdr[9..13].copy_from_slice(&opcode.to_le_bytes());
        hdr[13..17].copy_from_slice(&client_id.to_le_bytes());
        hdr[17..25].copy_from_slice(&handle.to_le_bytes());
        hdr[25..33].copy_from_slice(&arg0.to_le_bytes());
        hdr[33..41].copy_from_slice(&arg1.to_le_bytes());
        hdr[41..45].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        hdr[45..49].copy_from_slice(&out_cap.to_le_bytes());
        sock.write_all(&hdr).expect("write rpc hdr");
        if !payload.is_empty() {
            sock.write_all(payload).expect("write rpc payload");
        }
        let mut resp = [0u8; 32];
        sock.read_exact(&mut resp).expect("read resp hdr");
        let status = i32::from_le_bytes(resp[0..4].try_into().unwrap());
        let extra_len = u32::from_le_bytes(resp[4..8].try_into().unwrap()) as usize;
        let rh = u64::from_le_bytes(resp[8..16].try_into().unwrap());
        let ra0 = u64::from_le_bytes(resp[16..24].try_into().unwrap());
        let ra1 = u64::from_le_bytes(resp[24..32].try_into().unwrap());
        let mut extra = vec![0u8; extra_len];
        if extra_len > 0 {
            sock.read_exact(&mut extra).expect("read resp extra");
        }
        (status, rh, ra0, ra1, extra)
    };

    // 1. Verify KMTL_OP_GET_DEVICE_INFO advertises KMTL_FEAT_GRAPHICS | KMTL_FEAT_DISPLAY.
    let (st, _, _, _, info) = rpc(&mut host_sock, 1, 0, 0, 0, 0, &[], 256);
    assert_eq!(st, 0, "GET_DEVICE_INFO failed");
    assert_eq!(info.len(), 256);
    let name_end = info[..128].iter().position(|&b| b == 0).unwrap_or(128);
    let gpu_name = String::from_utf8_lossy(&info[..name_end]).into_owned();
    let flags = u32::from_le_bytes(info[188..192].try_into().unwrap());
    const KMTL_FEAT_GRAPHICS: u32 = 1 << 6;
    const KMTL_FEAT_DISPLAY: u32 = 1 << 8;
    assert_ne!(
        flags & KMTL_FEAT_GRAPHICS,
        0,
        "missing KMTL_FEAT_GRAPHICS (flags={flags:#x})"
    );
    assert_ne!(
        flags & KMTL_FEAT_DISPLAY,
        0,
        "missing KMTL_FEAT_DISPLAY (flags={flags:#x})"
    );
    println!("LIVE GPU: name='{gpu_name}' flags={flags:#x} (GRAPHICS+DISPLAY verified)");

    // 2. Open client, create command queue, create 640x360 BGRA8 surface (3 drawables).
    let (st, _, _, _, _) = rpc(&mut host_sock, 2, 1, 0, 0, 0, &[], 64);
    assert_eq!(st, 0, "CLIENT_OPEN failed");
    let (st, queue_h, _, _, _) = rpc(&mut host_sock, 30, 1, 0, 0, 0, &[], 64);
    assert_eq!(st, 0, "CREATE_QUEUE failed");
    let mut sdesc = [0u8; 32];
    sdesc[0..4].copy_from_slice(&width.to_le_bytes());
    sdesc[4..8].copy_from_slice(&height.to_le_bytes());
    sdesc[8..12].copy_from_slice(&MTL_PF_BGRA8_UNORM.to_le_bytes());
    sdesc[12..16].copy_from_slice(&3u32.to_le_bytes());
    let (st, surf_h, _, _, _) = rpc(&mut host_sock, 60, 1, 0, 0, 0, &sdesc, 64);
    assert_eq!(st, 0, "CREATE_SURFACE failed");

    // Connect WebSocket viewer before rendering frames so live KDF1 stream is verified.
    let mut ws = TcpStream::connect(addr).expect("connect WS");
    ws.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    ws.write_all(
        b"GET /ws?token=live-vk-test-token HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Version: 13\r\n\r\n",
    )
    .unwrap();
    let mut ws_resp = Vec::new();
    let mut b1 = [0u8; 1];
    while !ws_resp.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b1).unwrap();
        ws_resp.push(b1[0]);
    }
    assert!(String::from_utf8_lossy(&ws_resp).starts_with("HTTP/1.1 101"));

    // Send a browser input event over WS and verify WebInputQueue captures it.
    let in_frame = ws_client_frame(
        WS_OP_TEXT,
        true,
        true,
        br#"{"t":"key","c":42,"d":true,"m":0}"#,
    );
    ws.write_all(&in_frame).unwrap();

    // 3. Render 60 real Vulkan 1.3 Dynamic Rendering clear+present frames on live GPU.
    // Final frame uses vivid RGB (0x22, 0x99, 0xEE, 0xFF) for exact pixel verification.
    let t0 = Instant::now();
    let mut last_seq = 0u64;
    for f in 0..frames_to_render {
        let (st, did, tex_h, _, _) = rpc(&mut host_sock, 63, 1, surf_h, 0, 0, &[], 64);
        assert_eq!(st, 0, "ACQUIRE_DRAWABLE failed on frame {f}");

        let (cr, cg, cb) = if f + 1 == frames_to_render {
            (0x22 as f64 / 255.0, 0x99 as f64 / 255.0, 0xEE as f64 / 255.0)
        } else {
            (
                ((f * 7) % 255) as f64 / 255.0,
                0.4,
                ((255 - (f * 3) % 255) as f64) / 255.0,
            )
        };

        let mut cmds = Vec::with_capacity(224 + 8 + 48);
        // KMTL_CMD_BEGIN_RENDER_PASS (144B header + 80B color attach = 224B)
        let mut rp = [0u8; 144];
        rp[0..4].copy_from_slice(&40u32.to_le_bytes()); // KMTL_CMD_BEGIN_RENDER_PASS
        rp[4..8].copy_from_slice(&224u32.to_le_bytes());
        rp[8..12].copy_from_slice(&1u32.to_le_bytes()); // color_count = 1
        rp[16..20].copy_from_slice(&width.to_le_bytes());
        rp[20..24].copy_from_slice(&height.to_le_bytes());
        rp[24..28].copy_from_slice(&1u32.to_le_bytes());
        rp[28..32].copy_from_slice(&1u32.to_le_bytes());
        cmds.extend_from_slice(&rp);

        let mut ca = [0u8; 80];
        ca[0..8].copy_from_slice(&tex_h.to_le_bytes());
        ca[40..42].copy_from_slice(&2u16.to_le_bytes()); // MTLLoadActionClear
        ca[42..44].copy_from_slice(&1u16.to_le_bytes()); // MTLStoreActionStore
        ca[48..56].copy_from_slice(&cr.to_le_bytes());
        ca[56..64].copy_from_slice(&cg.to_le_bytes());
        ca[64..72].copy_from_slice(&cb.to_le_bytes());
        ca[72..80].copy_from_slice(&1.0f64.to_le_bytes());
        cmds.extend_from_slice(&ca);

        // KMTL_CMD_END_ENCODER (8B)
        let mut end_enc = [0u8; 8];
        end_enc[0..4].copy_from_slice(&2u32.to_le_bytes()); // KMTL_CMD_END_ENCODER
        end_enc[4..8].copy_from_slice(&8u32.to_le_bytes());
        cmds.extend_from_slice(&end_enc);

        // KMTL_CMD_PRESENT_DRAWABLE (48B)
        let mut pr = [0u8; 48];
        pr[0..4].copy_from_slice(&80u32.to_le_bytes()); // KMTL_CMD_PRESENT_DRAWABLE
        pr[4..8].copy_from_slice(&48u32.to_le_bytes());
        pr[8..16].copy_from_slice(&surf_h.to_le_bytes());
        pr[16..24].copy_from_slice(&did.to_le_bytes());
        cmds.extend_from_slice(&pr);

        let (st, seq, _, _, _) = rpc(&mut host_sock, 40, 1, queue_h, 0, 0, &cmds, 64);
        assert_eq!(st, 0, "COMMIT_COMMAND_BUFFER failed on frame {f}");
        last_seq = seq;
    }
    // Wait for final GPU command buffer to retire and publish to KDMB.
    let (st, _, _, _, _) = rpc(&mut host_sock, 41, 1, queue_h, last_seq, 0, &[], 64);
    assert_eq!(st, 0, "WAIT_QUEUE failed");
    let gpu_dt = t0.elapsed();

    // Wait up to 2s for mailbox watcher to publish the final frame seq.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Some(lf) = srv.latest_frame() {
            if lf.seq >= u64::from(frames_to_render) {
                break;
            }
        }
        thread::sleep(Duration::from_millis(5));
    }

    // 4. Verify live WebSocket KDF1 stream delivers valid decoded frame.
    let mut ws_frames = 0u32;
    let mut last_ws_rgba: Vec<u8> = Vec::new();
    let mut last_ws_enc = 0u8;
    let mut last_ws_wire_len = 0usize;
    ws.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    while let Ok(pkt) = (|| -> io::Result<Vec<u8>> {
        let mut hdr = [0u8; 2];
        ws.read_exact(&mut hdr)?;
        let len7 = (hdr[1] & 0x7F) as usize;
        let len = if len7 == 126 {
            let mut e = [0u8; 2];
            ws.read_exact(&mut e)?;
            u16::from_be_bytes(e) as usize
        } else if len7 == 127 {
            let mut e = [0u8; 8];
            ws.read_exact(&mut e)?;
            u64::from_be_bytes(e) as usize
        } else {
            len7
        };
        let mut body = vec![0u8; len];
        ws.read_exact(&mut body)?;
        Ok(body)
    })() {
        assert_eq!(&pkt[0..4], &FRAME_WIRE_MAGIC);
        assert_eq!(u32::from_le_bytes(pkt[16..20].try_into().unwrap()), width);
        assert_eq!(u32::from_le_bytes(pkt[20..24].try_into().unwrap()), height);
        last_ws_enc = pkt[5];
        last_ws_wire_len = pkt.len();
        last_ws_rgba = if last_ws_enc == FRAME_ENC_RLE_RGBA8 {
            decode_rle_rgba8(&pkt[32..], (width * height * 4) as usize).unwrap()
        } else {
            pkt[32..].to_vec()
        };
        ws_frames += 1;
    }
    assert!(ws_frames >= 1, "expected at least 1 live KDF1 WS frame");
    assert_eq!(last_ws_rgba.len(), (width * height * 4) as usize);

    // 5. Verify live HTTP GET /frame.png and /meta with Bearer token auth.
    let mut http = TcpStream::connect(addr).expect("connect HTTP");
    http.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    http.write_all(
        b"GET /frame.png HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer live-vk-test-token\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    let mut raw_http = Vec::new();
    http.read_to_end(&mut raw_http).unwrap();
    let split = raw_http
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let hdr_str = String::from_utf8_lossy(&raw_http[..split]);
    assert!(hdr_str.starts_with("HTTP/1.1 200"), "unexpected HTTP: {hdr_str}");
    let png = &raw_http[split + 4..];
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"), "invalid PNG signature");
    assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), width);
    assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), height);

    // Verify exact rendered pixel RGB (0x22, 0x99, 0xEE, 0xFF) in published frame (within +-1 rounding).
    let latest = srv.latest_frame().expect("latest frame present");
    assert_eq!(latest.width, width);
    assert_eq!(latest.height, height);
    let px = &latest.rgba[0..4];
    assert!(
        px[0].abs_diff(0x22) <= 1
            && px[1].abs_diff(0x99) <= 1
            && px[2].abs_diff(0xEE) <= 1
            && px[3] == 0xFF,
        "unexpected rendered pixel RGBA: {px:?} (expected ~[34, 153, 238, 255])"
    );
    assert_eq!(
        &last_ws_rgba[0..4],
        px,
        "WS KDF1 frame pixel mismatch vs latest published frame"
    );

    // Verify input event queued via WebSocket.
    let (ev_cnt, _, wire) = srv
        .input_queue()
        .poll_wire_bytes(16, 4096)
        .expect("poll input wire bytes");
    assert!(ev_cnt >= 1, "expected >= 1 input event from WebSocket");
    assert!(wire.len() >= KMTL_INPUT_POLL_RESP_LEN + KMTL_INPUT_EVENT_LEN);

    // 6. Destroy surface + close client + verify clean exit 0.
    let (st, _, _, _, _) = rpc(&mut host_sock, 61, 1, surf_h, 0, 0, &[], 64);
    assert_eq!(st, 0, "DESTROY_SURFACE failed");
    let (st, _, _, _, _) = rpc(&mut host_sock, 3, 1, 0, 0, 0, &[], 64);
    assert_eq!(st, 0, "CLIENT_CLOSE failed");
    drop(host_sock);
    let exit = child.wait().expect("wait kido-vk-worker");
    assert!(exit.success(), "kido-vk-worker exited with {exit}");

    let fps = f64::from(frames_to_render) / gpu_dt.as_secs_f64();
    println!(
        "LIVE E2E PASS: {frames_to_render}x {width}x{height} GPU frames in {:.1} ms ({fps:.1} FPS) | \
         PNG={} B | WS frames={ws_frames} enc={last_ws_enc} wire={last_ws_wire_len} B | pixel={px:?}",
        gpu_dt.as_secs_f64() * 1000.0,
        png.len()
    );

    stop.store(true, Ordering::Release);
    drop(ws);
    watcher.join().unwrap();
    srv.shutdown();
}

#[test]
fn display_mailbox_slot_sizing_covers_4k_padded_and_rgba16f() {
    assert_eq!(DISP_MAILBOX_DEFAULT_SLOT_BYTES, 64 * 1024 * 1024);
    assert_eq!(display_mailbox_slot_bytes(1920, 1080), 64 * 1024 * 1024);
    let slot_4k = display_mailbox_slot_bytes(3840, 2160);
    assert!(
        slot_4k >= 3840 * 2160 * 8,
        "4K mailbox slot {slot_4k} must hold 4K RGBA16Float (66,355,200 B)"
    );
    assert!(slot_4k <= DISP_MAILBOX_MAX_SLOT_BYTES);
    assert_eq!(
        display_mailbox_slot_bytes(8192, 8192),
        DISP_MAILBOX_MAX_SLOT_BYTES
    );

    let mb = DisplayMailbox::create(slot_4k, 3840, 2160).expect("create 4K mailbox");
    assert!(mb.slot_bytes() >= 3840 * 2160 * 8);
}

#[test]
fn bgra8_simd_swizzle_rle_early_abort_and_raw_vectored_ws_delivery() {
    // 1. Verify BGRA8 -> RGBA8 across non-multiple-of-16 widths (exercises 64B, 16B, and 4B tails).
    for w in [1u32, 3, 4, 15, 16, 17, 31, 63, 64, 67, 1920] {
        let h = 2u32;
        let mut bgra = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                bgra.extend_from_slice(&[
                    (x & 0xFF) as u8,
                    ((x ^ y) & 0xFF) as u8,
                    (y.wrapping_mul(37).wrapping_add(x) & 0xFF) as u8,
                    0xEE,
                ]);
            }
        }
        let rgba = convert_to_rgba8(w, h, MTL_PF_BGRA8_UNORM, &bgra, (w * 4) as usize).unwrap();
        assert_eq!(rgba.len(), bgra.len());
        for (bp, rp) in bgra.chunks_exact(4).zip(rgba.chunks_exact(4)) {
            assert_eq!(rp, &[bp[2], bp[1], bp[0], bp[3]]);
        }
    }

    // 2. Verify incompressible noisy frames bail out of RLE early, fall back to RAW, and
    //    stream bit-identically via vectored WebSocket writes.
    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token: None,
        width: 128,
        height: 64,
        max_viewers: 2,
        default_input_only: false,
    })
    .unwrap();
    let addr = srv.local_addr();

    let mut ws = TcpStream::connect(addr).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    ws.write_all(
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .unwrap();
    let mut resp = Vec::new();
    let mut b = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b).unwrap();
        resp.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101"));

    let mut noisy = vec![0u8; 128 * 64 * 4];
    let mut st: u32 = 0x9E37_79B9;
    for px in noisy.chunks_exact_mut(4) {
        st = st.wrapping_mul(1664525).wrapping_add(1013904223);
        px.copy_from_slice(&st.to_le_bytes());
    }
    let seq = srv
        .publish_frame(128, 64, MTL_PF_RGBA8_UNORM, &noisy, 128 * 4)
        .unwrap();
    assert_eq!(seq, 1);
    let latest = srv.latest_frame().unwrap();
    assert_eq!(latest.wire_encoding(), FRAME_ENC_RAW_RGBA8);
    assert!(latest.wire_rle.is_none());
    assert_eq!(latest.wire_len(), FRAME_WIRE_HEADER_LEN + noisy.len());

    let (op, pkt) = ws_read_server_frame(&mut ws);
    assert_eq!(op, WS_OP_BINARY);
    assert_eq!(&pkt[0..4], &FRAME_WIRE_MAGIC);
    assert_eq!(pkt[5], FRAME_ENC_RAW_RGBA8);
    assert_eq!(&pkt[FRAME_WIRE_HEADER_LEN..], noisy.as_slice());

    drop(ws);
    srv.shutdown();
}

#[test]
fn gamepad_json_and_binary_parsing_and_ws_disconnect_neutral_reset() {
    // JSON parsing + clamping + malformed rejection
    let ok = parse_gamepad_json(
        r#"{"t":"gamepad","lx":-32768,"ly":12345,"rx":-500,"ry":32767,"l2":1000,"r2":65535,"hat":3,"b":4097}"#,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        ok,
        WebGamepadState {
            lx: -32767,
            ly: 12345,
            rx: -500,
            ry: 32767,
            l2: 1000,
            r2: 65535,
            hat: 3,
            buttons: 4097,
        }
    );
    // Defaults for omitted fields produce neutral centered state
    assert_eq!(
        parse_gamepad_json(r#"{"t":"gamepad"}"#).unwrap().unwrap(),
        WebGamepadState::default()
    );
    // Non-gamepad event returns Ok(None)
    assert_eq!(
        parse_gamepad_json(r#"{"t":"focus","f":true}"#).unwrap(),
        None
    );
    // Out-of-range fields fail closed
    assert!(parse_gamepad_json(r#"{"t":"gamepad","lx":40000}"#).is_err());
    assert!(parse_gamepad_json(r#"{"t":"gamepad","l2":70000}"#).is_err());
    assert!(parse_gamepad_json(r#"{"t":"gamepad","hat":16}"#).is_err());
    assert!(parse_gamepad_json(r#"{"t":"gamepad","b":70000}"#).is_err());

    // 18-byte binary frame parsing + clamping + rejection
    let mut bin = [0u8; WEB_GAMEPAD_BINARY_LEN];
    bin[0..2].copy_from_slice(&WEB_GAMEPAD_BINARY_MAGIC);
    bin[2] = WEB_GAMEPAD_BINARY_VERSION;
    bin[3..5].copy_from_slice(&i16::MIN.to_le_bytes());
    bin[5..7].copy_from_slice(&1000i16.to_le_bytes());
    bin[7..9].copy_from_slice(&(-2000i16).to_le_bytes());
    bin[9..11].copy_from_slice(&3000i16.to_le_bytes());
    bin[11..13].copy_from_slice(&4000u16.to_le_bytes());
    bin[13..15].copy_from_slice(&5000u16.to_le_bytes());
    bin[15] = 6; // West
    bin[16..18].copy_from_slice(&0x0015u16.to_le_bytes());
    let parsed_bin = parse_gamepad_binary(&bin).unwrap();
    assert_eq!(
        parsed_bin,
        WebGamepadState {
            lx: -32767,
            ly: 1000,
            rx: -2000,
            ry: 3000,
            l2: 4000,
            r2: 5000,
            hat: 6,
            buttons: 0x0015,
        }
    );
    assert!(parse_gamepad_binary(&bin[..17]).is_err());
    let mut bad_ver = bin;
    bad_ver[2] = 2;
    assert!(parse_gamepad_binary(&bad_ver).is_err());
    let mut bad_hat = bin;
    bad_hat[15] = 16;
    assert!(parse_gamepad_binary(&bad_hat).is_err());

    // Live loopback WebSocket test: JSON + Binary frames dispatch to listener, and disconnect
    // automatically dispatches a neutral centered state so no stick/button sticks held down.
    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token: None,
        width: 128,
        height: 64,
        max_viewers: 2,
        default_input_only: true,
    })
    .unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<WebGamepadState>::new()));
    let seen_c = Arc::clone(&seen);
    srv.set_on_gamepad(Arc::new(move |gp| {
        seen_c.lock().unwrap().push(gp);
    }));

    let mut ws = TcpStream::connect(srv.local_addr()).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    ws.write_all(
        b"GET /ws?mode=input HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .unwrap();
    let mut resp = Vec::new();
    let mut b = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b).unwrap();
        resp.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101"));

    let json_frame = ws_client_frame(
        WS_OP_TEXT,
        true,
        true,
        br#"{"t":"gamepad","lx":8000,"b":1,"hat":0}"#,
    );
    ws.write_all(&json_frame).unwrap();
    let bin_frame = ws_client_frame(WS_OP_BINARY, true, true, &bin);
    ws.write_all(&bin_frame).unwrap();
    ws.flush().unwrap();
    drop(ws);

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if seen.lock().unwrap().len() >= 3 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let got = seen.lock().unwrap().clone();
    assert_eq!(got.len(), 3);
    assert_eq!(
        got[0],
        WebGamepadState {
            lx: 8000,
            hat: 0,
            buttons: 1,
            ..WebGamepadState::default()
        }
    );
    assert_eq!(got[1], parsed_bin);
    assert_eq!(got[2], WebGamepadState::default());

    srv.shutdown();
}

#[test]
fn gamepad_json_ignores_nested_and_escaped_keys_and_stale_ws_disconnect_preserves_active_owner() {
    // Nested objects/arrays and escaped strings must never shadow top-level gamepad fields.
    let nested = parse_gamepad_json(
        r#"{"t":"gamepad","metadata":{"b":1,"lx":9999,"hat":2},"arr":[{"r2":500}],"note":"\"b\":99","ly":1234}"#,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        nested,
        WebGamepadState {
            ly: 1234,
            ..WebGamepadState::default()
        }
    );
    let after_nested = parse_gamepad_json(
        r#"{"t":"gamepad","metadata":{"b":1},"b":7}"#,
    )
    .unwrap()
    .unwrap();
    assert_eq!(after_nested.buttons, 7);

    // Two concurrent WS viewers: Viewer A sends input, Viewer B takes ownership and holds input,
    // Viewer A disconnects -> Viewer B's active state MUST NOT be zeroed!
    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token: None,
        width: 128,
        height: 64,
        max_viewers: 4,
        default_input_only: true,
    })
    .unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<WebGamepadState>::new()));
    let seen_c = Arc::clone(&seen);
    srv.set_on_gamepad(Arc::new(move |gp| {
        seen_c.lock().unwrap().push(gp);
    }));

    let connect_ws = || -> TcpStream {
        let mut ws = TcpStream::connect(srv.local_addr()).unwrap();
        ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        ws.write_all(
            b"GET /ws?mode=input HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .unwrap();
        let mut resp = Vec::new();
        let mut b = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut b).unwrap();
            resp.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101"));
        ws
    };

    let wait_len = |target: usize| {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if seen.lock().unwrap().len() >= target {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("timed out waiting for {target} gamepad events");
    };

    let mut ws_a = connect_ws();
    let mut ws_b = connect_ws();

    // 1. Viewer A sends gamepad input
    ws_a.write_all(&ws_client_frame(
        WS_OP_TEXT,
        true,
        true,
        br#"{"t":"gamepad","lx":1000,"b":1,"hat":0}"#,
    ))
    .unwrap();
    ws_a.flush().unwrap();
    wait_len(1);

    // 2. Viewer B takes ownership with held state
    ws_b.write_all(&ws_client_frame(
        WS_OP_TEXT,
        true,
        true,
        br#"{"t":"gamepad","lx":9000,"b":4,"hat":2}"#,
    ))
    .unwrap();
    ws_b.flush().unwrap();
    wait_len(2);

    // 3. Viewer A disconnects (active_viewers drops 2 -> 1); Viewer B MUST NOT be zeroed.
    drop(ws_a);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && srv.active_viewers() > 1 {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(srv.active_viewers(), 1);
    assert_eq!(
        seen.lock().unwrap().len(),
        2,
        "stale viewer A disconnect must not inject neutral reset over active viewer B"
    );

    // 4. Viewer B sends another update, then disconnects -> neutral reset fires once for B.
    ws_b.write_all(&ws_client_frame(
        WS_OP_TEXT,
        true,
        true,
        br#"{"t":"gamepad","lx":9500,"b":4,"hat":2}"#,
    ))
    .unwrap();
    ws_b.flush().unwrap();
    wait_len(3);

    drop(ws_b);
    wait_len(4);
    let got = seen.lock().unwrap().clone();
    assert_eq!(got[0].lx, 1000);
    assert_eq!(got[1].lx, 9000);
    assert_eq!(got[2].lx, 9500);
    assert_eq!(got[3], WebGamepadState::default());

    srv.shutdown();
}
