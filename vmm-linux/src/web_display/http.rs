//! Bounded HTTP/1.1 request parser, bearer/query auth enforcement, and route dispatch.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use super::config::ct_eq;
use super::encode::{encode_bmp_rgba8, encode_png_rgba8};
use super::ws::handle_websocket;
use super::{WebDisplayServer, VIEWER_HTML};

/// Hard security limits for untrusted HTTP peers.
pub const MAX_HTTP_HEADER_BYTES: usize = 8192;
pub const MAX_HTTP_HEADERS: usize = 64;

pub(super) const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub(super) struct HttpRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) query: String,
    pub(super) headers: Vec<(String, String)>,
}

impl HttpRequest {
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub(super) fn query_param(&self, key: &str) -> Option<String> {
        for pair in self.query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k == key {
                return Some(percent_decode(v));
            }
        }
        None
    }
}

#[derive(Debug)]
pub(super) enum HttpParseError {
    HeaderTooLarge,
    Malformed,
    Io,
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpParseError> {
    let mut reader = BufReader::new(stream.take(MAX_HTTP_HEADER_BYTES as u64 + 1));
    let mut total_bytes = 0usize;
    let mut line = String::new();
    let n = reader.read_line(&mut line).map_err(|_| HttpParseError::Io)?;
    if n == 0 {
        return Err(HttpParseError::Malformed);
    }
    total_bytes += n;
    if total_bytes > MAX_HTTP_HEADER_BYTES {
        return Err(HttpParseError::HeaderTooLarge);
    }
    let req_line = line.trim_end_matches(['\r', '\n']);
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or(HttpParseError::Malformed)?.to_string();
    let target = parts.next().ok_or(HttpParseError::Malformed)?;
    let version = parts.next().ok_or(HttpParseError::Malformed)?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(HttpParseError::Malformed);
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };
    if !path.starts_with('/') {
        return Err(HttpParseError::Malformed);
    }

    let mut headers = Vec::new();
    loop {
        line.clear();
        let m = reader.read_line(&mut line).map_err(|_| HttpParseError::Io)?;
        if m == 0 {
            return Err(HttpParseError::Malformed);
        }
        total_bytes += m;
        if total_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(HttpParseError::HeaderTooLarge);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if headers.len() >= MAX_HTTP_HEADERS {
            return Err(HttpParseError::HeaderTooLarge);
        }
        let (k, v) = trimmed.split_once(':').ok_or(HttpParseError::Malformed)?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
    })
}

pub(super) fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let mut hdr = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        hdr.push_str(k);
        hdr.push_str(": ");
        hdr.push_str(v);
        hdr.push_str("\r\n");
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn check_auth(expected_token: Option<&str>, req: &HttpRequest) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    if let Some(auth) = req.header("authorization") {
        if let Some(bearer) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            if ct_eq(bearer.trim().as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    if let Some(qtok) = req.query_param("token") {
        if ct_eq(qtok.as_bytes(), expected.as_bytes()) {
            return true;
        }
    }
    false
}

pub(super) fn handle_connection(srv: &Arc<WebDisplayServer>, mut stream: TcpStream) {
    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(HttpParseError::HeaderTooLarge) => {
            let _ = write_http_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "text/plain",
                b"header limit exceeded",
                &[],
            );
            return;
        }
        Err(_) => {
            let _ = write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "text/plain",
                b"malformed HTTP request",
                &[],
            );
            return;
        }
    };

    if req.method != "GET" && req.method != "HEAD" {
        let _ = write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            "text/plain",
            b"only GET and HEAD are supported",
            &[("Allow", "GET, HEAD")],
        );
        return;
    }

    if req.path == "/healthz" {
        let body = format!(
            "{{\"ok\":true,\"frame_seq\":{},\"viewers\":{}}}",
            srv.frame_seq(),
            srv.active_viewers()
        );
        let payload = if req.method == "HEAD" {
            &[][..]
        } else {
            body.as_bytes()
        };
        let _ = write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            payload,
            &[("Cache-Control", "no-store")],
        );
        return;
    }

    if !check_auth(srv.token(), &req) {
        let _ = write_http_response(
            &mut stream,
            401,
            "Unauthorized",
            "application/json",
            b"{\"error\":\"unauthorized\"}",
            &[("WWW-Authenticate", "Bearer realm=\"kido-web-display\"")],
        );
        return;
    }

    match req.path.as_str() {
        "/" => {
            let body = if req.method == "HEAD" {
                &[][..]
            } else {
                VIEWER_HTML.as_bytes()
            };
            let _ = write_http_response(
                &mut stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                body,
                &[
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                    (
                        "Content-Security-Policy",
                        "default-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:;",
                    ),
                ],
            );
        }
        "/meta" => {
            let (w, h, pf, seq, fps_x10) = srv.meta_snapshot();
            let body = format!(
                "{{\"width\":{w},\"height\":{h},\"pixel_format\":{pf},\"frame_seq\":{seq},\
                 \"fps\":{}.{},\"viewers\":{},\"max_viewers\":{},\"input_events\":{},\
                 \"dropped_frames\":{},\"auth_required\":{}}}",
                fps_x10 / 10,
                fps_x10 % 10,
                srv.active_viewers(),
                srv.max_viewers(),
                srv.input_queue().total_pushed(),
                srv.dropped_frames(),
                srv.token().is_some()
            );
            let payload = if req.method == "HEAD" {
                &[][..]
            } else {
                body.as_bytes()
            };
            let _ = write_http_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                payload,
                &[("Cache-Control", "no-store")],
            );
        }
        "/frame.bmp" => {
            let Some(frame) = srv.latest_frame() else {
                let _ = write_http_response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "application/json",
                    b"{\"error\":\"no frame available yet\"}",
                    &[("Cache-Control", "no-store")],
                );
                return;
            };
            match encode_bmp_rgba8(frame.width, frame.height, &frame.rgba) {
                Ok(bmp) => {
                    let seq_str = frame.seq.to_string();
                    let payload = if req.method == "HEAD" {
                        &[][..]
                    } else {
                        bmp.as_slice()
                    };
                    let _ = write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "image/bmp",
                        payload,
                        &[
                            ("Cache-Control", "no-store"),
                            ("X-Frame-Seq", seq_str.as_str()),
                        ],
                    );
                }
                Err(_) => {
                    let _ = write_http_response(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        "text/plain",
                        b"BMP encode error",
                        &[],
                    );
                }
            }
        }
        "/frame.png" => {
            let Some(frame) = srv.latest_frame() else {
                let _ = write_http_response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "application/json",
                    b"{\"error\":\"no frame available yet\"}",
                    &[("Cache-Control", "no-store")],
                );
                return;
            };
            match encode_png_rgba8(frame.width, frame.height, &frame.rgba) {
                Ok(png) => {
                    let seq_str = frame.seq.to_string();
                    let payload = if req.method == "HEAD" {
                        &[][..]
                    } else {
                        png.as_slice()
                    };
                    let _ = write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "image/png",
                        payload,
                        &[
                            ("Cache-Control", "no-store"),
                            ("X-Frame-Seq", seq_str.as_str()),
                        ],
                    );
                }
                Err(_) => {
                    let _ = write_http_response(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        "text/plain",
                        b"PNG encode error",
                        &[],
                    );
                }
            }
        }
        "/ws" => {
            handle_websocket(srv, stream, &req);
        }
        _ => {
            let _ = write_http_response(
                &mut stream,
                404,
                "Not Found",
                "text/plain",
                b"not found",
                &[],
            );
        }
    }
}
