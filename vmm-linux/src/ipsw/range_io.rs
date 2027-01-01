//! Selective random-access byte-range readers for local files and HTTP/HTTPS URLs.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const USER_AGENT: &str = "kido-ipsw/0.1";
const MAX_REDIRECTS: usize = 8;
const CONNECT_TIMEOUT_SECS: u64 = 15;
const REQUEST_MAX_TIME_SECS: u64 = 120;
const STREAM_MAX_TIME_SECS: u64 = 7200;
const STREAM_CHUNK_READ_TIMEOUT_SECS: u64 = 120;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

/// Cumulative transfer counters for a `RangeReader` session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RangeStats {
    pub requests: u64,
    pub bytes_read: u64,
}

/// Random-access byte source supporting targeted ranges and sequential streams.
pub trait RangeReader {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>, String>;
    fn open_stream(&self, offset: u64, len: u64) -> Result<Box<dyn Read>, String>;
    fn stats(&self) -> RangeStats;
}

/// Local file `RangeReader` backed by Unix `pread` (zero full-file load).
pub struct FileRangeReader {
    path: PathBuf,
    file: File,
    len: u64,
    requests: AtomicU64,
    bytes_read: AtomicU64,
}

impl FileRangeReader {
    pub fn open(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat {}: {e}", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            len: meta.len(),
            requests: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
        })
    }
}

impl RangeReader for FileRangeReader {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| "file range offset overflow".to_string())?;
        if end > self.len {
            return Err(format!(
                "file range {offset}..{end} exceeds length {}",
                self.len
            ));
        }
        let mut buf = vec![0u8; len];
        let mut filled = 0usize;
        while filled < len {
            let n = self
                .file
                .read_at(&mut buf[filled..], offset + filled as u64)
                .map_err(|e| format!("pread {}: {e}", self.path.display()))?;
            if n == 0 {
                return Err(format!("unexpected EOF reading {}", self.path.display()));
            }
            filled += n;
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.bytes_read.fetch_add(len as u64, Ordering::Relaxed);
        Ok(buf)
    }

    fn open_stream(&self, offset: u64, len: u64) -> Result<Box<dyn Read>, String> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| "file stream offset overflow".to_string())?;
        if end > self.len {
            return Err(format!(
                "file stream {offset}..{end} exceeds length {}",
                self.len
            ));
        }
        let mut f = File::open(&self.path).map_err(|e| format!("open {}: {e}", self.path.display()))?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("seek {}: {e}", self.path.display()))?;
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.bytes_read.fetch_add(len, Ordering::Relaxed);
        Ok(Box::new(f.take(len)))
    }

    fn stats(&self) -> RangeStats {
        RangeStats {
            requests: self.requests.load(Ordering::Relaxed),
            bytes_read: self.bytes_read.load(Ordering::Relaxed),
        }
    }
}

/// Validates a URL string before passing it to HTTP/HTTPS transports.
pub fn validate_http_url(url: &str) -> Result<bool, String> {
    if url.is_empty()
        || url.starts_with('-')
        || url.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(format!("invalid URL: {url:?}"));
    }
    if url.starts_with("https://") {
        Ok(true)
    } else if url.starts_with("http://") {
        Ok(false)
    } else {
        Err(format!("unsupported URL scheme (expected http:// or https://): {url}"))
    }
}

/// Parses `http://host[:port]/path` into `(host_header, connect_addr, path_query)`.
fn parse_plain_http_url(url: &str) -> Result<(String, String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("expected http:// URL, got {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(format!("missing host in URL: {url}"));
    }
    let connect_addr = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Ok((authority.to_string(), connect_addr, path.to_string()))
}

struct HttpHeadResponse {
    status: u16,
    content_length: Option<u64>,
    location: Option<String>,
    is_proxy_connect: bool,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    budget: &mut usize,
) -> Result<Option<String>, String> {
    let mut line = Vec::new();
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| format!("read HTTP header line: {e}"))?;
        if avail.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let nl_pos = avail.iter().position(|&b| b == b'\n');
        let take_len = nl_pos.map_or(avail.len(), |i| i + 1);
        if take_len > *budget {
            return Err(format!(
                "HTTP response headers exceed {MAX_HTTP_HEADER_BYTES} byte cap"
            ));
        }
        line.extend_from_slice(&avail[..take_len]);
        reader.consume(take_len);
        *budget -= take_len;
        if nl_pos.is_some() {
            break;
        }
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

fn read_http_headers_bounded<R: BufRead>(
    reader: &mut R,
    budget: &mut usize,
) -> Result<HttpHeadResponse, String> {
    let status_line = read_bounded_line(reader, budget)?
        .ok_or_else(|| "unexpected EOF reading HTTP status line".to_string())?;
    let mut parts = status_line.split_whitespace();
    let _ver = parts
        .next()
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?;
    let status: u16 = parts
        .next()
        .ok_or_else(|| format!("missing HTTP status code: {status_line:?}"))?
        .parse()
        .map_err(|_| format!("invalid HTTP status code: {status_line:?}"))?;
    let is_proxy_connect = status == 200
        && status_line
            .to_ascii_lowercase()
            .contains("connection established");

    let mut content_length = None;
    let mut location = None;
    loop {
        let Some(line) = read_bounded_line(reader, budget)? else {
            break;
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse::<u64>().ok();
            } else if key == "location" {
                location = Some(val.to_string());
            }
        }
    }
    Ok(HttpHeadResponse {
        status,
        content_length,
        location,
        is_proxy_connect,
    })
}

fn read_http_headers(reader: &mut BufReader<TcpStream>) -> Result<HttpHeadResponse, String> {
    let mut budget = MAX_HTTP_HEADER_BYTES;
    read_http_headers_bounded(reader, &mut budget)
}

fn read_curl_final_headers<R: BufRead>(reader: &mut R) -> Result<HttpHeadResponse, String> {
    let mut budget = MAX_HTTP_HEADER_BYTES;
    for _ in 0..=(MAX_REDIRECTS + 4) {
        let resp = read_http_headers_bounded(reader, &mut budget)?;
        let has_next_block = resp.is_proxy_connect
            || (100..200).contains(&resp.status)
            || (matches!(resp.status, 301 | 302 | 303 | 307 | 308) && resp.location.is_some());
        if !has_next_block {
            return Ok(resp);
        }
    }
    Err(format!("too many HTTP response header blocks (> {})", MAX_REDIRECTS + 4))
}

fn read_child_stderr_capped(child: &mut Child) -> String {
    let mut buf = Vec::new();
    if let Some(err) = child.stderr.take() {
        let _ = err.take(4096).read_to_end(&mut buf);
    }
    String::from_utf8_lossy(&buf).trim().to_string()
}

fn run_curl_bounded(
    args: &[&str],
    max_body_bytes: usize,
    expected_status: Option<u16>,
    context: &str,
) -> Result<Vec<u8>, String> {
    let mut child = Command::new("curl")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn curl for {context}: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("curl missing stdout pipe for {context}"))?;
    let mut reader = BufReader::new(stdout);

    if let Some(want_status) = expected_status {
        match read_curl_final_headers(&mut reader) {
            Ok(resp) if resp.status == want_status => {}
            Ok(resp) => {
                let _ = child.kill();
                let _ = child.wait();
                let stderr = read_child_stderr_capped(&mut child);
                let detail = if stderr.is_empty() {
                    String::new()
                } else {
                    format!(" ({stderr})")
                };
                return Err(format!(
                    "{context}: expected HTTP {want_status}, got {}{detail}",
                    resp.status
                ));
            }
            Err(hdr_err) => {
                let _ = child.kill();
                let status = child.wait();
                let stderr = read_child_stderr_capped(&mut child);
                if !stderr.is_empty() {
                    return Err(format!("{context} failed: {stderr}"));
                }
                if let Ok(st) = status {
                    if !st.success() {
                        return Err(format!("{context} failed with {st}: {hdr_err}"));
                    }
                }
                return Err(format!("{context}: {hdr_err}"));
            }
        }
    }

    let mut body = Vec::new();
    let read_res = reader
        .take((max_body_bytes as u64).saturating_add(1))
        .read_to_end(&mut body);
    if let Err(e) = read_res {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("read curl stdout for {context}: {e}"));
    }
    if body.len() > max_body_bytes {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "{context}: response body exceeds {max_body_bytes} byte cap"
        ));
    }
    let status = child
        .wait()
        .map_err(|e| format!("wait curl for {context}: {e}"))?;
    if !status.success() {
        let stderr = read_child_stderr_capped(&mut child);
        return Err(format!("{context} failed: {stderr}"));
    }
    Ok(body)
}

fn plain_http_request(
    url: &str,
    method: &str,
    range: Option<(u64, u64)>,
) -> Result<(HttpHeadResponse, BufReader<TcpStream>), String> {
    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let (host_hdr, addr, path) = parse_plain_http_url(&current)?;
        let mut stream = TcpStream::connect(&addr)
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(STREAM_CHUNK_READ_TIMEOUT_SECS)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(CONNECT_TIMEOUT_SECS)));

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n"
        );
        if let Some((start, end)) = range {
            req.push_str(&format!("Range: bytes={start}-{end}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("write HTTP request to {addr}: {e}"))?;

        let mut reader = BufReader::new(stream);
        let resp = read_http_headers(&mut reader)?;
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            let loc = resp
                .location
                .ok_or_else(|| format!("HTTP {} redirect missing Location header", resp.status))?;
            let is_https = validate_http_url(&loc)?;
            if !is_https {
                current = loc;
                continue;
            }
            return Err(format!(
                "plain HTTP redirect to non-http target not supported inline: {loc}"
            ));
        }
        return Ok((resp, reader));
    }
    Err(format!("too many HTTP redirects (> {MAX_REDIRECTS})"))
}

fn curl_head_content_length(url: &str) -> Result<u64, String> {
    let max_redirs = MAX_REDIRECTS.to_string();
    let connect_timeout = CONNECT_TIMEOUT_SECS.to_string();
    let max_time = REQUEST_MAX_TIME_SECS.to_string();
    let out = run_curl_bounded(
        &[
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--max-redirs",
            &max_redirs,
            "--head",
            "--http2",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            &connect_timeout,
            "--max-time",
            &max_time,
            "--user-agent",
            USER_AGENT,
            "--",
            url,
        ],
        MAX_HTTP_HEADER_BYTES,
        None,
        &format!("HTTPS HEAD {url}"),
    )?;
    let headers = String::from_utf8_lossy(&out);
    let mut last_len = None;
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(n) = v.trim().parse::<u64>() {
                    last_len = Some(n);
                }
            }
        }
    }
    last_len.ok_or_else(|| format!("HTTPS HEAD response missing Content-Length for {url}"))
}

struct ChildStdoutReader {
    child: Child,
    stdout: BufReader<std::process::ChildStdout>,
    remaining: u64,
}

impl Read for ChildStdoutReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let max = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.stdout.read(&mut buf[..max])?;
        self.remaining -= n as u64;
        if n == 0 && self.remaining > 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("HTTPS stream ended with {} bytes remaining", self.remaining),
            ));
        }
        Ok(n)
    }
}

impl Drop for ChildStdoutReader {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Fetches a small HTTPS/HTTP resource in full (used for Apple public FCS key URLs).
pub fn fetch_url_bytes(url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let is_https = validate_http_url(url)?;
    if !is_https {
        let (resp, reader) = plain_http_request(url, "GET", None)?;
        if resp.status != 200 {
            return Err(format!("HTTP GET {url} returned status {}", resp.status));
        }
        let mut out = Vec::new();
        reader
            .take((max_bytes as u64) + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("read HTTP body {url}: {e}"))?;
        if out.len() > max_bytes {
            return Err(format!("HTTP body exceeds {max_bytes} byte cap"));
        }
        return Ok(out);
    }

    let max_redirs = MAX_REDIRECTS.to_string();
    let connect_timeout = CONNECT_TIMEOUT_SECS.to_string();
    let max_time = REQUEST_MAX_TIME_SECS.to_string();
    let max_filesize = max_bytes.to_string();
    run_curl_bounded(
        &[
            "--silent",
            "--show-error",
            "--fail",
            "--include",
            "--location",
            "--max-redirs",
            &max_redirs,
            "--http2",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            &connect_timeout,
            "--max-time",
            &max_time,
            "--max-filesize",
            &max_filesize,
            "--user-agent",
            USER_AGENT,
            "--",
            url,
        ],
        max_bytes,
        Some(200),
        &format!("HTTPS GET {url}"),
    )
}

/// HTTP/HTTPS selective `RangeReader` supporting `http://` (native TCP) and `https://` (TLS).
pub struct HttpRangeReader {
    url: String,
    is_https: bool,
    len: u64,
    requests: AtomicU64,
    bytes_read: AtomicU64,
}

impl HttpRangeReader {
    pub fn open(url: &str) -> Result<Self, String> {
        let is_https = validate_http_url(url)?;
        let len = if is_https {
            curl_head_content_length(url)?
        } else {
            let (resp, _reader) = plain_http_request(url, "HEAD", None)?;
            if resp.status != 200 {
                return Err(format!("HTTP HEAD {url} returned status {}", resp.status));
            }
            resp.content_length
                .ok_or_else(|| format!("HTTP HEAD missing Content-Length for {url}"))?
        };
        Ok(Self {
            url: url.to_string(),
            is_https,
            len,
            requests: AtomicU64::new(1),
            bytes_read: AtomicU64::new(0),
        })
    }
}

impl RangeReader for HttpRangeReader {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end_excl = offset
            .checked_add(len as u64)
            .ok_or_else(|| "HTTP range offset overflow".to_string())?;
        if end_excl > self.len {
            return Err(format!(
                "HTTP range {offset}..{end_excl} exceeds content length {}",
                self.len
            ));
        }
        let end_incl = end_excl - 1;

        let data = if self.is_https {
            let range_arg = format!("{offset}-{end_incl}");
            let max_redirs = MAX_REDIRECTS.to_string();
            let connect_timeout = CONNECT_TIMEOUT_SECS.to_string();
            let max_time = REQUEST_MAX_TIME_SECS.to_string();
            let max_filesize = len.to_string();
            run_curl_bounded(
                &[
                    "--silent",
                    "--show-error",
                    "--fail",
                    "--include",
                    "--location",
                    "--max-redirs",
                    &max_redirs,
                    "--http2",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--connect-timeout",
                    &connect_timeout,
                    "--max-time",
                    &max_time,
                    "--max-filesize",
                    &max_filesize,
                    "--user-agent",
                    USER_AGENT,
                    "--range",
                    &range_arg,
                    "--",
                    &self.url,
                ],
                len,
                Some(206),
                &format!("HTTPS Range {range_arg}"),
            )?
        } else {
            let (resp, mut reader) = plain_http_request(&self.url, "GET", Some((offset, end_incl)))?;
            if resp.status != 206 {
                return Err(format!(
                    "HTTP Range {offset}-{end_incl} expected 206 Partial Content, got {}",
                    resp.status
                ));
            }
            let mut buf = vec![0u8; len];
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("read HTTP Range {offset}-{end_incl}: {e}"))?;
            buf
        };

        if data.len() != len {
            return Err(format!(
                "HTTP Range {offset}-{end_incl} returned {} bytes, expected {len}",
                data.len()
            ));
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.bytes_read.fetch_add(len as u64, Ordering::Relaxed);
        Ok(data)
    }

    fn open_stream(&self, offset: u64, len: u64) -> Result<Box<dyn Read>, String> {
        let end_excl = offset
            .checked_add(len)
            .ok_or_else(|| "HTTP stream offset overflow".to_string())?;
        if end_excl > self.len {
            return Err(format!(
                "HTTP stream {offset}..{end_excl} exceeds content length {}",
                self.len
            ));
        }
        if len == 0 {
            return Ok(Box::new(io::empty()));
        }
        let end_incl = end_excl - 1;
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.bytes_read.fetch_add(len, Ordering::Relaxed);

        if !self.is_https {
            let (resp, reader) = plain_http_request(&self.url, "GET", Some((offset, end_incl)))?;
            if resp.status != 206 {
                return Err(format!(
                    "HTTP stream Range {offset}-{end_incl} expected 206, got {}",
                    resp.status
                ));
            }
            return Ok(Box::new(reader.take(len)));
        }

        let range_arg = format!("{offset}-{end_incl}");
        let max_redirs = MAX_REDIRECTS.to_string();
        let connect_timeout = CONNECT_TIMEOUT_SECS.to_string();
        let max_time = STREAM_MAX_TIME_SECS.to_string();
        let mut child = Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--fail",
                "--include",
                "--location",
                "--max-redirs",
                &max_redirs,
                "--http2",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--connect-timeout",
                &connect_timeout,
                "--max-time",
                &max_time,
                "--user-agent",
                USER_AGENT,
                "--range",
                &range_arg,
                "--",
                &self.url,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("spawn curl stream for {range_arg}: {e}"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "curl stream missing stdout pipe".to_string())?;
        let mut reader = BufReader::with_capacity(256 * 1024, stdout);
        match read_curl_final_headers(&mut reader) {
            Ok(resp) if resp.status == 206 => {}
            Ok(resp) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "HTTPS stream Range {range_arg} expected 206, got {}",
                    resp.status
                ));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("HTTPS stream Range {range_arg} header error: {e}"));
            }
        }
        Ok(Box::new(ChildStdoutReader {
            child,
            stdout: reader,
            remaining: len,
        }))
    }

    fn stats(&self) -> RangeStats {
        RangeStats {
            requests: self.requests.load(Ordering::Relaxed),
            bytes_read: self.bytes_read.load(Ordering::Relaxed),
        }
    }
}

/// Opens either a local file path or an `http://`/`https://` URL as a `RangeReader`.
pub fn open_source(source: &str) -> Result<Box<dyn RangeReader>, String> {
    if source.starts_with("http://") || source.starts_with("https://") {
        Ok(Box::new(HttpRangeReader::open(source)?))
    } else {
        Ok(Box::new(FileRangeReader::open(Path::new(source))?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn http_range_reader_fetches_exact_slices_over_local_tcp() {
        let payload = Arc::new((0..4096u32).map(|i| (i & 0xff) as u8).collect::<Vec<u8>>());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server_data = Arc::clone(&payload);
        let handle = thread::spawn(move || {
            for _ in 0..3 {
                let (mut conn, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let method = req_line.split_whitespace().next().unwrap_or("");
                let mut range_hdr = None;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line == "\n" || line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("range") {
                            range_hdr = Some(v.trim().to_string());
                        }
                    }
                }
                if method == "HEAD" {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n\r\n",
                        server_data.len()
                    );
                    conn.write_all(resp.as_bytes()).unwrap();
                } else if let Some(rh) = range_hdr {
                    let spec = rh.strip_prefix("bytes=").unwrap();
                    let (a, b) = spec.split_once('-').unwrap();
                    let start: usize = a.parse().unwrap();
                    let end: usize = b.parse().unwrap();
                    let slice = &server_data[start..=end];
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\n\r\n",
                        slice.len()
                    );
                    conn.write_all(resp.as_bytes()).unwrap();
                    conn.write_all(slice).unwrap();
                }
            }
        });

        let url = format!("http://{addr}/test.ipsw");
        let rr = HttpRangeReader::open(&url).unwrap();
        assert_eq!(rr.len(), 4096);
        let slice = rr.read_range(100, 64).unwrap();
        assert_eq!(slice, &payload[100..164]);
        let mut streamed = Vec::new();
        rr.open_stream(2048, 128)
            .unwrap()
            .read_to_end(&mut streamed)
            .unwrap();
        assert_eq!(streamed, &payload[2048..2176]);
        let st = rr.stats();
        assert_eq!(st.requests, 3);
        assert_eq!(st.bytes_read, 192);
        handle.join().unwrap();
    }

    #[test]
    fn validate_url_rejects_flag_injection_and_file_scheme() {
        assert!(validate_http_url("-o/tmp/pwn").is_err());
        assert!(validate_http_url("file:///etc/passwd").is_err());
        assert!(validate_http_url("https://example.com/a b").is_err());
        assert!(validate_http_url("https://example.com/a.ipsw").unwrap());
        assert!(!validate_http_url("http://127.0.0.1:8080/a.ipsw").unwrap());
    }

    #[test]
    fn plain_http_redirect_rejects_invalid_and_whitespace_location() {
        for bad_loc in [
            "http://127.0.0.1:1/a HTTP/1.1",
            "http://127.0.0.1:1/a\rX-Injected: 1",
            "file:///etc/passwd",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let loc = bad_loc.to_string();
            let handle = thread::spawn(move || {
                let (mut conn, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line == "\n" || line.is_empty() {
                        break;
                    }
                }
                let resp = format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\n\r\n");
                conn.write_all(resp.as_bytes()).unwrap();
            });

            let url = format!("http://{addr}/start");
            let err = fetch_url_bytes(&url, 1024).unwrap_err();
            assert!(
                err.contains("invalid URL") || err.contains("unsupported URL scheme"),
                "unexpected redirect error for {bad_loc:?}: {err}"
            );
            handle.join().unwrap();
        }
    }

    #[test]
    fn curl_header_parser_handles_redirects_proxy_connect_and_cap() {
        let raw = concat!(
            "HTTP/1.1 200 Connection established\r\n\r\n",
            "HTTP/2 302\r\nlocation: https://cdn.example/b\r\n\r\n",
            "HTTP/2 206\r\ncontent-length: 4\r\n\r\n",
            "ABCD"
        );
        let mut cursor = io::Cursor::new(raw.as_bytes());
        let resp = read_curl_final_headers(&mut cursor).unwrap();
        assert_eq!(resp.status, 206);
        let mut body = Vec::new();
        cursor.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"ABCD");

        let huge = format!("HTTP/1.1 200 OK\r\nX-Pad: {}\r\n\r\n", "A".repeat(MAX_HTTP_HEADER_BYTES + 16));
        let mut huge_cursor = io::Cursor::new(huge.as_bytes());
        assert!(read_curl_final_headers(&mut huge_cursor).is_err());
    }
}
