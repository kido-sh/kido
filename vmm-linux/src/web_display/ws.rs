//! Pure-Rust SHA-1/Base64 RFC 6455 WebSocket handshake, framing, and viewer streaming loop.

use std::io::{self, IoSlice, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use super::http::{validate_origin_and_host, write_http_response, HttpRequest};
use super::input::{
    parse_gamepad_binary, parse_gamepad_json, parse_input_binary, parse_input_json, KmtlInputEvent,
    KMTL_INPUT_FLAG_SYNTHETIC, KMTL_IN_EV_FOCUS, WEB_GAMEPAD_BINARY_LEN, WEB_GAMEPAD_BINARY_MAGIC,
};
use super::{monotonic_time_ns, WebDisplayServer};

/// Hard payload bound for client-to-server WebSocket messages.
pub const MAX_WS_PAYLOAD_BYTES: usize = 65536;

pub const WS_OP_CONT: u8 = 0x0;
pub const WS_OP_TEXT: u8 = 0x1;
pub const WS_OP_BINARY: u8 = 0x2;
pub const WS_OP_CLOSE: u8 = 0x8;
pub const WS_OP_PING: u8 = 0x9;
pub const WS_OP_PONG: u8 = 0xA;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WsReadResult {
    Frame(WsFrame),
    Timeout,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WsReadError {
    ProtocolError,
    PayloadTooLarge,
    Io,
}

/// Pure-Rust SHA-1 (RFC 3174) used solely for RFC 6455 `Sec-WebSocket-Accept`.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Pure-Rust standard Base64 encoder for RFC 6455 `Sec-WebSocket-Accept`.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` header value for a client key.
pub fn ws_accept_key(client_key: &str) -> String {
    let mut buf = Vec::with_capacity(client_key.len() + WS_GUID.len());
    buf.extend_from_slice(client_key.trim().as_bytes());
    buf.extend_from_slice(WS_GUID);
    base64_encode(&sha1_digest(&buf))
}

/// Reads one client-to-server RFC 6455 WebSocket frame (strictly enforces client masking
/// bit, RSV bits == 0, and `max_payload`).
pub fn ws_read_frame<R: Read>(
    reader: &mut R,
    max_payload: usize,
) -> Result<WsReadResult, WsReadError> {
    let mut h2 = [0u8; 2];
    if let Err(e) = read_exact_or_timeout(reader, &mut h2, true) {
        return match e {
            ReadOrTimeout::Timeout => Ok(WsReadResult::Timeout),
            ReadOrTimeout::Io => Err(WsReadError::Io),
        };
    }

    let fin = (h2[0] & 0x80) != 0;
    let rsv = h2[0] & 0x70;
    let opcode = h2[0] & 0x0F;
    let masked = (h2[1] & 0x80) != 0;
    let len7 = h2[1] & 0x7F;

    // RFC 6455: RSV bits must be 0 without negotiated extensions; client frames must be masked.
    if rsv != 0 || !masked {
        return Err(WsReadError::ProtocolError);
    }

    let payload_len: usize = match len7 {
        0..=125 => usize::from(len7),
        126 => {
            let mut ext = [0u8; 2];
            read_exact_full(reader, &mut ext).map_err(|_| WsReadError::Io)?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            read_exact_full(reader, &mut ext).map_err(|_| WsReadError::Io)?;
            let raw = u64::from_be_bytes(ext);
            if (raw & (1u64 << 63)) != 0 {
                return Err(WsReadError::ProtocolError);
            }
            usize::try_from(raw).map_err(|_| WsReadError::PayloadTooLarge)?
        }
        _ => unreachable!(),
    };

    if payload_len > max_payload {
        return Err(WsReadError::PayloadTooLarge);
    }

    let mut mask = [0u8; 4];
    read_exact_full(reader, &mut mask).map_err(|_| WsReadError::Io)?;

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        read_exact_full(reader, &mut payload).map_err(|_| WsReadError::Io)?;
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }

    Ok(WsReadResult::Frame(WsFrame {
        fin,
        opcode,
        payload,
    }))
}

fn write_all_vectored_3<W: Write>(writer: &mut W, mut bufs: [&[u8]; 3]) -> io::Result<()> {
    let mut start = 0usize;
    while start < 3 {
        if bufs[start].is_empty() {
            start += 1;
            continue;
        }
        let mut io_slices = [IoSlice::new(&[]); 3];
        let mut count = 0usize;
        for b in &bufs[start..] {
            if !b.is_empty() {
                io_slices[count] = IoSlice::new(b);
                count += 1;
            }
        }
        if count == 0 {
            break;
        }
        let written = match writer.write_vectored(&io_slices[..count]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole WebSocket frame",
                ));
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let mut rem = written;
        while start < 3 && rem > 0 {
            let len = bufs[start].len();
            if rem >= len {
                rem -= len;
                bufs[start] = &[];
                start += 1;
            } else {
                bufs[start] = &bufs[start][rem..];
                rem = 0;
            }
        }
    }
    writer.flush()
}

/// Writes an unmasked server-to-client RFC 6455 WebSocket frame from up to two payload slices
/// using vectored I/O so raw frames avoid an extra multi-megabyte packet copy.
pub(super) fn ws_write_frame_parts<W: Write>(
    writer: &mut W,
    opcode: u8,
    part0: &[u8],
    part1: &[u8],
) -> io::Result<()> {
    let total_len = part0.len() + part1.len();
    let mut hdr = [0u8; 10];
    hdr[0] = 0x80 | (opcode & 0x0F);
    let hdr_len = if total_len <= 125 {
        hdr[1] = total_len as u8;
        2
    } else if total_len <= 65535 {
        hdr[1] = 126;
        hdr[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        4
    } else {
        hdr[1] = 127;
        hdr[2..10].copy_from_slice(&(total_len as u64).to_be_bytes());
        10
    };
    write_all_vectored_3(writer, [&hdr[..hdr_len], part0, part1])
}

/// Writes an unmasked server-to-client RFC 6455 WebSocket frame.
pub fn ws_write_frame<W: Write>(writer: &mut W, opcode: u8, payload: &[u8]) -> io::Result<()> {
    ws_write_frame_parts(writer, opcode, payload, &[])
}

pub fn ws_write_close<W: Write>(writer: &mut W, code: u16) -> io::Result<()> {
    ws_write_frame(writer, WS_OP_CLOSE, &code.to_be_bytes())
}

pub(super) fn handle_websocket(
    srv: &Arc<WebDisplayServer>,
    mut stream: TcpStream,
    req: &HttpRequest,
) {
    if let Err((status, reason, body)) = validate_origin_and_host(req) {
        let _ = write_http_response(&mut stream, status, reason, "text/plain", body, &[]);
        return;
    }
    let upgrade_ok = req
        .header("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let conn_ok = req
        .header("connection")
        .is_some_and(|v| v.to_ascii_lowercase().contains("upgrade"));
    let version_ok = req
        .header("sec-websocket-version")
        .is_some_and(|v| v.trim() == "13");
    let Some(ws_key) = req
        .header("sec-websocket-key")
        .map(str::trim)
        .filter(|k| !k.is_empty() && k.len() <= 64)
    else {
        let _ = write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "text/plain",
            b"missing Sec-WebSocket-Key",
            &[],
        );
        return;
    };
    if !upgrade_ok || !conn_ok || !version_ok {
        let _ = write_http_response(
            &mut stream,
            426,
            "Upgrade Required",
            "text/plain",
            b"RFC 6455 WebSocket upgrade required",
            &[("Sec-WebSocket-Version", "13")],
        );
        return;
    }

    if !srv.try_acquire_viewer() {
        let _ = write_http_response(
            &mut stream,
            503,
            "Service Unavailable",
            "application/json",
            b"{\"error\":\"max viewer connections reached\"}",
            &[],
        );
        return;
    }

    struct ViewerGuard<'a>(&'a WebDisplayServer);
    impl Drop for ViewerGuard<'_> {
        fn drop(&mut self) {
            self.0.release_viewer();
        }
    }
    let _viewer_guard = ViewerGuard(srv);

    let accept = ws_accept_key(ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(handshake.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let _ = stream.set_write_timeout(Some(WS_WRITE_TIMEOUT));

    let Ok(write_stream_raw) = stream.try_clone() else {
        return;
    };
    let writer = Arc::new(Mutex::new(write_stream_raw));
    let conn_closed = Arc::new(AtomicBool::new(false));

    let initial_video = match req.query_param("mode").as_deref() {
        Some("input") => false,
        Some("video") => true,
        _ => !srv.default_input_only(),
    };
    let video_enabled = Arc::new(AtomicBool::new(initial_video));
    if initial_video {
        srv.add_video_viewer();
    }
    struct VideoSubGuard<'a> {
        srv: &'a WebDisplayServer,
        enabled: Arc<AtomicBool>,
    }
    impl Drop for VideoSubGuard<'_> {
        fn drop(&mut self) {
            if self.enabled.swap(false, Ordering::AcqRel) {
                self.srv.remove_video_viewer();
            }
        }
    }
    let _video_guard = VideoSubGuard {
        srv,
        enabled: Arc::clone(&video_enabled),
    };

    // Spawn reader thread for incoming WebSocket control/input frames so frame pushing and
    // input ingestion operate full-duplex without head-of-line blocking.
    let conn_id = srv.alloc_ws_conn_id();
    let srv_in = Arc::clone(srv);
    let writer_in = Arc::clone(&writer);
    let closed_in = Arc::clone(&conn_closed);
    let video_in = Arc::clone(&video_enabled);
    let reader_handle = thread::Builder::new()
        .name("kido-web-ws-in".to_string())
        .spawn(move || {
            ws_input_loop(&srv_in, conn_id, stream, &writer_in, &closed_in, &video_in);
            closed_in.store(true, Ordering::Release);
            srv_in.notify_slot_waiters();
        });

    // Push latest frames as they arrive while video subscription is enabled; skip
    // intermediate frames if viewer falls behind.
    let mut last_sent_seq = 0u64;
    while !srv.is_shutting_down() && !conn_closed.load(Ordering::Acquire) {
        let Some(frame) = srv.wait_next_frame(last_sent_seq, &conn_closed, &video_enabled) else {
            continue;
        };
        if !video_enabled.load(Ordering::Acquire) {
            continue;
        }
        if last_sent_seq > 0 && frame.seq > last_sent_seq + 1 {
            srv.record_dropped_frames(frame.seq - last_sent_seq - 1);
        }
        let send_ok = {
            let mut w = writer.lock().unwrap();
            if let Some(ref rle_pkt) = frame.wire_rle {
                ws_write_frame(&mut *w, WS_OP_BINARY, rle_pkt).is_ok()
            } else {
                ws_write_frame_parts(&mut *w, WS_OP_BINARY, &frame.wire_header, &frame.rgba).is_ok()
            }
        };
        if !send_ok {
            conn_closed.store(true, Ordering::Release);
            break;
        }
        last_sent_seq = frame.seq;
    }

    conn_closed.store(true, Ordering::Release);
    {
        let mut w = writer.lock().unwrap();
        let _ = ws_write_close(&mut *w, 1000);
        let _ = w.shutdown(std::net::Shutdown::Both);
    }
    if let Ok(h) = reader_handle {
        let _ = h.join();
    }
}

fn parse_video_mode_toggle(txt: &str) -> Option<bool> {
    if !txt.contains("\"t\"") || !txt.contains("\"video\"") {
        return None;
    }
    if txt.contains("true") {
        Some(true)
    } else if txt.contains("false") {
        Some(false)
    } else {
        None
    }
}

fn ws_input_loop(
    srv: &WebDisplayServer,
    conn_id: u64,
    mut stream: TcpStream,
    writer: &Mutex<TcpStream>,
    conn_closed: &AtomicBool,
    video_enabled: &AtomicBool,
) {
    let mut frag_opcode: Option<u8> = None;
    let mut frag_buf: Vec<u8> = Vec::new();
    let mut had_input = false;
    let mut had_gamepad = false;

    while !srv.is_shutting_down() && !conn_closed.load(Ordering::Acquire) {
        match ws_read_frame(&mut stream, MAX_WS_PAYLOAD_BYTES) {
            Ok(WsReadResult::Timeout) => continue,
            Ok(WsReadResult::Frame(frame)) => {
                // Control frames (0x8..=0xF) may be interleaved between fragments and cannot be fragmented.
                if frame.opcode >= 0x8 {
                    if !frame.fin || frame.payload.len() > 125 {
                        let mut w = writer.lock().unwrap();
                        let _ = ws_write_close(&mut *w, 1002);
                        break;
                    }
                    match frame.opcode {
                        WS_OP_CLOSE => {
                            let mut w = writer.lock().unwrap();
                            let _ = ws_write_close(&mut *w, 1000);
                            break;
                        }
                        WS_OP_PING => {
                            let mut w = writer.lock().unwrap();
                            if ws_write_frame(&mut *w, WS_OP_PONG, &frame.payload).is_err() {
                                break;
                            }
                        }
                        WS_OP_PONG => {}
                        _ => {
                            let mut w = writer.lock().unwrap();
                            let _ = ws_write_close(&mut *w, 1002);
                            break;
                        }
                    }
                    continue;
                }

                let (msg_opcode, msg_payload) = match frame.opcode {
                    WS_OP_CONT => {
                        let Some(op) = frag_opcode else {
                            let mut w = writer.lock().unwrap();
                            let _ = ws_write_close(&mut *w, 1002);
                            break;
                        };
                        if frag_buf.len().saturating_add(frame.payload.len()) > MAX_WS_PAYLOAD_BYTES
                        {
                            let mut w = writer.lock().unwrap();
                            let _ = ws_write_close(&mut *w, 1009);
                            break;
                        }
                        frag_buf.extend_from_slice(&frame.payload);
                        if !frame.fin {
                            continue;
                        }
                        frag_opcode = None;
                        (op, std::mem::take(&mut frag_buf))
                    }
                    WS_OP_TEXT | WS_OP_BINARY => {
                        if frag_opcode.is_some() {
                            let mut w = writer.lock().unwrap();
                            let _ = ws_write_close(&mut *w, 1002);
                            break;
                        }
                        if !frame.fin {
                            frag_opcode = Some(frame.opcode);
                            frag_buf = frame.payload;
                            continue;
                        }
                        (frame.opcode, frame.payload)
                    }
                    _ => {
                        let mut w = writer.lock().unwrap();
                        let _ = ws_write_close(&mut *w, 1002);
                        break;
                    }
                };

                let now_ns = monotonic_time_ns();
                let (sw, sh) = srv.default_size();
                if msg_opcode == WS_OP_TEXT {
                    if let Ok(txt) = std::str::from_utf8(&msg_payload) {
                        if let Some(want_video) = parse_video_mode_toggle(txt) {
                            let prev = video_enabled.swap(want_video, Ordering::AcqRel);
                            if want_video && !prev {
                                srv.add_video_viewer();
                                srv.notify_slot_waiters();
                            } else if !want_video && prev {
                                srv.remove_video_viewer();
                            }
                            continue;
                        }
                        match parse_gamepad_json(txt) {
                            Ok(Some(gp)) => {
                                had_gamepad = true;
                                srv.dispatch_gamepad(conn_id, gp);
                                continue;
                            }
                            Err(_) if txt.contains("\"gamepad\"") => {
                                continue;
                            }
                            _ => {}
                        }
                    }
                } else if msg_opcode == WS_OP_BINARY
                    && msg_payload.len() == WEB_GAMEPAD_BINARY_LEN
                    && msg_payload.starts_with(&WEB_GAMEPAD_BINARY_MAGIC)
                {
                    if let Ok(gp) = parse_gamepad_binary(&msg_payload) {
                        had_gamepad = true;
                        srv.dispatch_gamepad(conn_id, gp);
                    }
                    continue;
                }
                let parsed = match msg_opcode {
                    WS_OP_TEXT => std::str::from_utf8(&msg_payload)
                        .ok()
                        .and_then(|txt| parse_input_json(txt, sw, sh, now_ns).ok()),
                    WS_OP_BINARY => parse_input_binary(&msg_payload, now_ns).ok(),
                    _ => None,
                };
                if let Some(ev) = parsed {
                    had_input = true;
                    let _ = srv.input_queue().push_with_size(ev, sw, sh);
                }
            }
            Err(WsReadError::ProtocolError) => {
                let mut w = writer.lock().unwrap();
                let _ = ws_write_close(&mut *w, 1002);
                break;
            }
            Err(WsReadError::PayloadTooLarge) => {
                let mut w = writer.lock().unwrap();
                let _ = ws_write_close(&mut *w, 1009);
                break;
            }
            Err(WsReadError::Io) => break,
        }
    }

    // Synthesize neutral gamepad state on disconnect only if this connection still owns it.
    if had_gamepad {
        srv.release_gamepad(conn_id);
    }
    // Synthesize focus loss on viewer disconnect so held keys/buttons release cleanly.
    if had_input {
        let (sw, sh) = srv.default_size();
        let _ = srv.input_queue().push_with_size(
            KmtlInputEvent {
                timestamp_ns: monotonic_time_ns(),
                ev_type: KMTL_IN_EV_FOCUS,
                code: 0,
                flags: KMTL_INPUT_FLAG_SYNTHETIC,
                x_q16: 0,
                y_q16: 0,
                dx_q16: 0,
                dy_q16: 0,
            },
            sw,
            sh,
        );
    }
}

enum ReadOrTimeout {
    Timeout,
    Io,
}

fn read_exact_or_timeout<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    allow_initial_timeout: bool,
) -> Result<(), ReadOrTimeout> {
    let mut done = 0usize;
    while done < buf.len() {
        match reader.read(&mut buf[done..]) {
            Ok(0) => return Err(ReadOrTimeout::Io),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if done == 0 && allow_initial_timeout {
                    return Err(ReadOrTimeout::Timeout);
                }
                return Err(ReadOrTimeout::Io);
            }
            Err(_) => return Err(ReadOrTimeout::Io),
        }
    }
    Ok(())
}

fn read_exact_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0usize;
    while done < buf.len() {
        match reader.read(&mut buf[done..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
