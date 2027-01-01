#![forbid(unsafe_code)]
//! Bounded HTTP/1.1 GraphQL wire codecs and transports for `http://127.0.0.1`
//! (`dagger api with-session`) and `unix://` domain sockets.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use libdagger_domain::DomainError;
use zeroize::{Zeroize, Zeroizing};

use crate::leased_scope::CancelObserver;

/// Bounded I/O poll slice used to observe cancellation and shutdown promptly.
pub const CANCEL_POLL_SLICE: Duration = Duration::from_millis(100);

/// Bounded per-attempt TCP connect slice. Long enough for Windows' ~2.078 s
/// `WSAECONNREFUSED` to return on the first attempt, short enough to bound
/// stalled TCP SYNs without spawning detached background threads.
pub(crate) const CONNECT_CANCEL_SLICE: Duration = Duration::from_secs(3);

fn any_cancelled(
    cancel_flag: Option<&Arc<AtomicBool>>,
    shutdown_cancel: Option<&Arc<AtomicBool>>,
) -> bool {
    cancel_flag.is_some_and(|f| f.load(Ordering::SeqCst))
        || shutdown_cancel.is_some_and(|f| f.load(Ordering::SeqCst))
}

/// Hard upper bound on HTTP response header blocks (64 KiB).
pub const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

/// Hard upper bound on HTTP response payloads (64 MiB).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Hard upper bound on non-2xx HTTP error body previews retained in `DomainError::Io`.
const MAX_HTTP_ERROR_BODY_PREVIEW_BYTES: usize = 512;

/// Truncates `s` to at most `max_bytes` bytes on a valid UTF-8 character boundary.
#[must_use]
pub(crate) fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn validate_loopback_addrs(host_port: &str, addrs: &[SocketAddr]) -> Result<(), DomainError> {
    if addrs.is_empty() {
        return Err(DomainError::Io(format!(
            "connect {host_port}: no resolved addresses"
        )));
    }
    if let Some(non_loopback) = addrs.iter().find(|a| !a.ip().is_loopback()) {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "loopback HTTP session '{host_port}' resolved to non-loopback address {}",
            non_loopback.ip()
        )));
    }
    Ok(())
}

/// Returns `true` when `s` contains CR, LF, or NUL bytes.
#[must_use]
pub(crate) fn has_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Parses an HTTP `Content-Length` header value strictly as ASCII digits only.
pub(crate) fn parse_content_length_digits(raw: &str) -> Result<usize, DomainError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::Io(format!(
            "invalid Content-Length header '{raw}'"
        )));
    }
    raw.parse::<usize>()
        .map_err(|_| DomainError::Io(format!("invalid Content-Length header '{raw}'")))
}

/// Splits an IPv4, hostname, or bracketed IPv6 authority into `(host, port)`.
/// Rejects empty values, CR/LF/NUL, embedded `@` userinfo, and invalid ports.
pub(crate) fn split_host_and_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), DomainError> {
    if authority.is_empty() || has_crlf_or_nul(authority) {
        return Err(DomainError::InvalidArgument(
            "authority is empty or contains control characters".to_string(),
        ));
    }
    if authority.contains('@') {
        return Err(DomainError::CryptoPolicyViolation(
            "embedded credentials in URL authority are forbidden".to_string(),
        ));
    }
    if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(DomainError::InvalidArgument(
                "unterminated IPv6 literal in URL authority".to_string(),
            ));
        };
        let host = authority[..=end].to_string();
        if host.len() <= 2 {
            return Err(DomainError::InvalidArgument(
                "empty IPv6 literal in URL authority".to_string(),
            ));
        }
        let rest = &authority[end + 1..];
        let port = if rest.is_empty() {
            default_port
        } else if let Some(p) = rest.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| DomainError::InvalidArgument(format!("invalid port '{p}'")))?
        } else {
            return Err(DomainError::InvalidArgument(
                "malformed IPv6 authority".to_string(),
            ));
        };
        return Ok((host, port));
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(DomainError::InvalidArgument(format!(
                "invalid host in authority '{authority}'"
            )));
        }
        let port = p
            .parse::<u16>()
            .map_err(|_| DomainError::InvalidArgument(format!("invalid port '{p}'")))?;
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), default_port))
    }
}

/// Default read/write timeout for long-running Dagger DAG executions (1 hour).
pub const DEFAULT_SESSION_TIMEOUT_SECS: u64 = 3600;

/// Resolves the active session I/O timeout from `DAGGER_SESSION_TIMEOUT_SECS`
/// (clamped to `1..=86_400`, defaulting to `DEFAULT_SESSION_TIMEOUT_SECS`).
#[must_use]
pub fn resolve_session_timeout() -> Duration {
    let secs = std::env::var("DAGGER_SESSION_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|v| v.clamp(1, 86_400))
        .unwrap_or(DEFAULT_SESSION_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// Standard RFC 4648 Base64 encoder (zero external dependencies).
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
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
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Standard RFC 4648 Base64 decoder (zero external dependencies).
pub fn decode_base64(input: &str) -> Result<Vec<u8>, DomainError> {
    fn val(b: u8) -> Result<u8, DomainError> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(DomainError::InvalidArgument(
                "invalid Base64 character".to_string(),
            )),
        }
    }

    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(DomainError::InvalidArgument(
            "invalid Base64 length".to_string(),
        ));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push(((b & 0x0f) << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push(((c & 0x03) << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err(DomainError::InvalidArgument(
                "invalid Base64 padding".to_string(),
            ));
        }
    }
    Ok(out)
}

/// Cross-process Leased Scope wire headers carrying remaining duration (never absolute TTL).
#[derive(Clone, PartialEq, Eq)]
pub struct WireScopeHeaders {
    pub traceparent: String,
    pub lease_id: String,
    pub deadline_remaining_ms: u64,
    pub lease_token_b64: Option<String>,
}

impl std::fmt::Debug for WireScopeHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireScopeHeaders")
            .field("traceparent", &self.traceparent)
            .field("lease_id", &self.lease_id)
            .field("deadline_remaining_ms", &self.deadline_remaining_ms)
            .field(
                "lease_token_b64",
                &self.lease_token_b64.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for WireScopeHeaders {
    fn drop(&mut self) {
        if let Some(tok) = &mut self.lease_token_b64 {
            tok.zeroize();
        }
    }
}

fn header_safe(s: &str) -> bool {
    !s.is_empty() && !has_crlf_or_nul(s)
}

/// Formats an HTTP/1.1 GraphQL `POST` wire request with optional `WireScopeHeaders`.
pub fn format_http1_graphql_request_scoped(
    host_header: &str,
    path: &str,
    session_token: &str,
    graphql_query: &str,
    scope_headers: &WireScopeHeaders,
) -> Zeroizing<String> {
    let body = Zeroizing::new(format!(
        "{{\"query\":{}}}",
        json_escape_string(graphql_query)
    ));
    let auth_b64: Zeroizing<String> = if !session_token.is_empty() {
        let mut auth_raw = Zeroizing::new(String::with_capacity(session_token.len() + 1));
        auth_raw.push_str(session_token);
        auth_raw.push(':');
        Zeroizing::new(encode_base64(auth_raw.as_bytes()))
    } else {
        Zeroizing::new(String::new())
    };
    let scope_cap = scope_headers
        .traceparent
        .len()
        .saturating_add(scope_headers.lease_id.len())
        .saturating_add(scope_headers.lease_token_b64.as_deref().map_or(0, str::len))
        .saturating_add(128);
    let mut scope_hdrs = Zeroizing::new(String::with_capacity(scope_cap));
    if header_safe(scope_headers.traceparent.trim()) {
        let _ = write!(
            &mut *scope_hdrs,
            "traceparent: {}\r\n",
            scope_headers.traceparent.trim()
        );
    }
    if header_safe(scope_headers.lease_id.trim()) {
        let _ = write!(
            &mut *scope_hdrs,
            "x-ckx-lease-id: {}\r\n",
            scope_headers.lease_id.trim()
        );
    }
    let _ = write!(
        &mut *scope_hdrs,
        "x-ckx-lease-deadline-ms: {}\r\n",
        scope_headers.deadline_remaining_ms
    );
    if let Some(tok) = &scope_headers.lease_token_b64
        && header_safe(tok.trim())
    {
        let _ = write!(&mut *scope_hdrs, "x-ckx-lease-token: {}\r\n", tok.trim());
    }

    let extra_hdr_len = scope_hdrs.len();
    let req_cap = path
        .len()
        .saturating_add(host_header.len())
        .saturating_add(auth_b64.len())
        .saturating_add(extra_hdr_len)
        .saturating_add(body.len())
        .saturating_add(256);
    let mut req = Zeroizing::new(String::with_capacity(req_cap));
    let _ = write!(&mut *req, "POST {path} HTTP/1.1\r\nHost: {host_header}\r\n");
    if !auth_b64.is_empty() {
        let _ = write!(&mut *req, "Authorization: Basic {}\r\n", auth_b64.as_str());
    }
    req.push_str(scope_hdrs.as_str());
    let _ = write!(
        &mut *req,
        "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body.as_str(),
    );
    req
}

/// Target metadata for an HTTP/1.1 GraphQL request.
#[derive(Clone, Copy)]
pub struct HttpTarget<'a> {
    pub host_header: &'a str,
    pub path: &'a str,
    pub session_token: &'a str,
}

impl std::fmt::Debug for HttpTarget<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTarget")
            .field("host_header", &self.host_header)
            .field("path", &self.path)
            .field("session_token", &"[REDACTED]")
            .finish()
    }
}

/// Executes a bounded HTTP/1.1 GraphQL `POST` carrying [`WireScopeHeaders`].
pub fn execute_http1_graphql_scoped<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    session_token: &str,
    graphql_query: &str,
    scope_headers: &WireScopeHeaders,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<String, DomainError> {
    let deadline = (scope_headers.deadline_remaining_ms > 0)
        .then(|| Duration::from_millis(scope_headers.deadline_remaining_ms))
        .and_then(|d| Instant::now().checked_add(d));
    execute_http1_graphql_scoped_with_deadline(
        stream,
        HttpTarget {
            host_header,
            path,
            session_token,
        },
        graphql_query,
        scope_headers,
        HttpCancel {
            caller: cancel_flag,
            shutdown: None,
            scope: None,
        },
        deadline,
    )
}

/// Executes a bounded HTTP/1.1 GraphQL `POST` carrying [`WireScopeHeaders`] against a
/// caller-supplied [`Instant`] deadline and dual [`HttpCancel`] handle.
pub fn execute_http1_graphql_scoped_with_deadline<S: Read + Write>(
    stream: &mut S,
    target: HttpTarget<'_>,
    graphql_query: &str,
    scope_headers: &WireScopeHeaders,
    cancel: HttpCancel<'_>,
    deadline: Option<Instant>,
) -> Result<String, DomainError> {
    if has_crlf_or_nul(target.host_header)
        || has_crlf_or_nul(target.path)
        || has_crlf_or_nul(target.session_token)
    {
        return Err(DomainError::InvalidArgument(
            "HTTP request metadata contains CRLF or NUL".to_string(),
        ));
    }
    if scope_headers.deadline_remaining_ms == 0 || cancel.is_cancelled() {
        return Err(DomainError::Cancelled);
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
    }
    let req = format_http1_graphql_request_scoped(
        target.host_header,
        target.path,
        target.session_token,
        graphql_query,
        scope_headers,
    );
    let (status_code, body_str) = send_and_read_http1_response_bounded_with_cancel(
        stream,
        req.as_bytes(),
        cancel,
        MAX_HTTP_RESPONSE_BYTES,
        deadline,
    )?;
    if !(200..300).contains(&status_code) {
        let preview = truncate_utf8_prefix(&body_str, MAX_HTTP_ERROR_BODY_PREVIEW_BYTES);
        return Err(DomainError::Io(format!(
            "GraphQL session returned HTTP {status_code}: {preview}"
        )));
    }
    Ok(body_str)
}

fn json_escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(&mut out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Decodes an RFC 9112 `Transfer-Encoding: chunked` body.
pub fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, DomainError> {
    decode_chunked_body_bounded(raw, MAX_HTTP_RESPONSE_BYTES)
}

pub(crate) fn decode_chunked_body_bounded(
    raw: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    loop {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(DomainError::Io(
                "malformed HTTP chunked response: missing chunk size CRLF".to_string(),
            ));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| DomainError::Io("invalid UTF-8 in HTTP chunk size".to_string()))?;
        let hex_len = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_len, 16)
            .map_err(|_| DomainError::Io(format!("invalid HTTP chunk size '{hex_len}'")))?;
        pos += rel_crlf + 2;

        if chunk_len == 0 {
            if raw[pos..].starts_with(b"\r\n") {
                return Ok(out);
            }
            if raw[pos..].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(out);
            }
            return Err(DomainError::Io(
                "truncated HTTP chunked body: missing terminating CRLF after 0-chunk".to_string(),
            ));
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(DomainError::Io(
                "chunked HTTP response exceeds maximum allowed bytes".to_string(),
            ));
        }
        let Some(chunk_end) = pos.checked_add(chunk_len).and_then(|v| v.checked_add(2)) else {
            return Err(DomainError::Io(
                "chunked HTTP chunk length overflow".to_string(),
            ));
        };
        if chunk_end > raw.len() {
            return Err(DomainError::Io(
                "truncated HTTP chunked body before trailing CRLF".to_string(),
            ));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if &raw[pos..pos + 2] != b"\r\n" {
            return Err(DomainError::Io(
                "malformed HTTP chunk: missing trailing CRLF".to_string(),
            ));
        }
        pos += 2;
    }
}

/// Sends an HTTP/1.1 request over any [`Read`] + [`Write`] stream and returns `(status_code, decoded_body)`.
pub(crate) fn send_and_read_http1_response<S: Read + Write>(
    stream: &mut S,
    raw_request: &[u8],
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<(u16, String), DomainError> {
    send_and_read_http1_response_bounded(stream, raw_request, cancel_flag, MAX_HTTP_RESPONSE_BYTES)
}

/// Rejects any bare `\r` (not immediately followed by `\n`) or bare `\n` (not immediately
/// preceded by `\r`) in an HTTP/1.x header block before splitting on CRLF.
pub(crate) fn reject_bare_cr_or_lf(head: &[u8]) -> Result<(), DomainError> {
    for (i, &b) in head.iter().enumerate() {
        if b == b'\r' && head.get(i + 1) != Some(&b'\n') {
            return Err(DomainError::Io(
                "HTTP response headers contain bare CR".to_string(),
            ));
        }
        if b == b'\n' && (i == 0 || head[i - 1] != b'\r') {
            return Err(DomainError::Io(
                "HTTP response headers contain bare LF".to_string(),
            ));
        }
    }
    Ok(())
}

/// Sends an HTTP/1.1 request with strict RFC 9112 framing, cancellation checks, `EINTR`
/// retries, and an explicit body byte limit.
pub(crate) fn send_and_read_http1_response_bounded<S: Read + Write>(
    stream: &mut S,
    raw_request: &[u8],
    cancel_flag: Option<&Arc<AtomicBool>>,
    max_body_bytes: usize,
) -> Result<(u16, String), DomainError> {
    send_and_read_http1_response_bounded_with_cancel(
        stream,
        raw_request,
        HttpCancel {
            caller: cancel_flag,
            shutdown: None,
            scope: None,
        },
        max_body_bytes,
        None,
    )
}

/// Sends an HTTP/1.1 request with strict RFC 9112 framing, dual cancellation/shutdown/scope checks
/// on every `WouldBlock`/`TimedOut` slice, `EINTR` retries, and an explicit body byte limit.
pub(crate) fn send_and_read_http1_response_bounded_with_cancel<S: Read + Write>(
    stream: &mut S,
    raw_request: &[u8],
    cancel: HttpCancel<'_>,
    max_body_bytes: usize,
    deadline: Option<Instant>,
) -> Result<(u16, String), DomainError> {
    if cancel.is_cancelled() {
        return Err(DomainError::Cancelled);
    }
    if let Some(dl) = deadline
        && Instant::now() >= dl
    {
        return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
    }

    let mut written = 0usize;
    while written < raw_request.len() {
        if cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
        }
        match stream.write(&raw_request[written..]) {
            Ok(0) => {
                return Err(DomainError::Io(
                    "HTTP write failed: unexpected zero write".to_string(),
                ));
            }
            Ok(n) => {
                written += n;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if cancel.is_cancelled() {
                    return Err(DomainError::Cancelled);
                }
                match deadline {
                    Some(dl) if Instant::now() < dl => continue,
                    _ => {
                        return Err(DomainError::Io("HTTP write timed out".to_string()));
                    }
                }
            }
            Err(e) => {
                return Err(DomainError::Io(format!("HTTP write failed: {e}")));
            }
        }
    }
    loop {
        if cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
        }
        match stream.flush() {
            Ok(()) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if cancel.is_cancelled() {
                    return Err(DomainError::Cancelled);
                }
                match deadline {
                    Some(dl) if Instant::now() < dl => continue,
                    _ => {
                        return Err(DomainError::Io("HTTP flush timed out".to_string()));
                    }
                }
            }
            Err(e) => {
                return Err(DomainError::Io(format!("HTTP flush failed: {e}")));
            }
        }
    }

    let max_total = max_body_bytes.saturating_add(MAX_HTTP_HEADER_BYTES);
    let mut raw_resp = Vec::new();
    let mut buf = [0u8; 8192];
    let mut saw_header_end = false;
    loop {
        if cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw_resp.len().saturating_add(n) > max_total {
                    return Err(DomainError::Io(
                        "HTTP response exceeded maximum allowed bytes".to_string(),
                    ));
                }
                raw_resp.extend_from_slice(&buf[..n]);
                if !saw_header_end {
                    if raw_resp.windows(4).any(|w| w == b"\r\n\r\n") {
                        saw_header_end = true;
                    } else if raw_resp.len() > MAX_HTTP_HEADER_BYTES {
                        return Err(DomainError::Io(
                            "HTTP response headers exceeded MAX_HTTP_HEADER_BYTES".to_string(),
                        ));
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if cancel.is_cancelled() {
                    return Err(DomainError::Cancelled);
                }
                match deadline {
                    Some(dl) if Instant::now() < dl => continue,
                    _ => {
                        return Err(DomainError::Io("HTTP read timed out".to_string()));
                    }
                }
            }
            // TLS servers frequently close cleanly after sending JSON body without close_notify on short streams
            Err(e) if e.kind() == ErrorKind::UnexpectedEof && saw_header_end => {
                break;
            }
            Err(e) => {
                return Err(DomainError::Io(format!("HTTP read failed: {e}")));
            }
        }
    }

    if cancel.is_cancelled() {
        return Err(DomainError::Cancelled);
    }

    let Some(header_end) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(DomainError::Io("malformed HTTP response".to_string()));
    };
    if header_end > MAX_HTTP_HEADER_BYTES {
        return Err(DomainError::Io(
            "HTTP response headers exceeded MAX_HTTP_HEADER_BYTES".to_string(),
        ));
    }
    reject_bare_cr_or_lf(&raw_resp[..header_end])?;
    let head = std::str::from_utf8(&raw_resp[..header_end])
        .map_err(|e| DomainError::Io(format!("invalid UTF-8 HTTP response headers: {e}")))?;
    let raw_body = &raw_resp[header_end + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| DomainError::Io("empty HTTP response status line".to_string()))?;
    if !(status_line.starts_with("HTTP/1.1 ") || status_line.starts_with("HTTP/1.0 ")) {
        return Err(DomainError::Io(format!(
            "unsupported or invalid HTTP version in status line '{status_line}'"
        )));
    }
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|c| (100..600).contains(c))
        .ok_or_else(|| DomainError::Io(format!("invalid HTTP status line '{status_line}'")))?;

    let mut is_chunked = false;
    let mut transfer_encoding_seen = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(DomainError::Io(format!(
                "malformed HTTP header line '{line}'"
            )));
        };
        let lower = name.trim().to_ascii_lowercase();
        let v = val.trim();
        if lower == "transfer-encoding" {
            if transfer_encoding_seen {
                return Err(DomainError::Io(
                    "duplicate Transfer-Encoding headers".to_string(),
                ));
            }
            transfer_encoding_seen = true;
            if v.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(DomainError::Io(format!(
                    "unsupported Transfer-Encoding '{v}'"
                )));
            }
        } else if lower == "content-length" {
            let parsed = parse_content_length_digits(v)?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(DomainError::Io(
                    "conflicting duplicate Content-Length headers".to_string(),
                ));
            }
            content_length = Some(parsed);
        }
    }
    if transfer_encoding_seen && content_length.is_some() {
        return Err(DomainError::Io(
            "ambiguous HTTP response with both Transfer-Encoding and Content-Length".to_string(),
        ));
    }

    let decoded_body = if is_chunked {
        decode_chunked_body_bounded(raw_body, max_body_bytes)?
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(DomainError::Io(
                "HTTP Content-Length exceeds maximum allowed bytes".to_string(),
            ));
        }
        if raw_body.len() < len {
            return Err(DomainError::Io(format!(
                "truncated HTTP body: expected {len} bytes, got {}",
                raw_body.len()
            )));
        }
        raw_body[..len].to_vec()
    } else {
        if raw_body.len() > max_body_bytes {
            return Err(DomainError::Io(
                "HTTP response body exceeds maximum allowed bytes".to_string(),
            ));
        }
        raw_body.to_vec()
    };

    let body_str = String::from_utf8(decoded_body)
        .map_err(|e| DomainError::Io(format!("invalid UTF-8 HTTP body: {e}")))?;
    Ok((status_code, body_str))
}

/// Formats an HTTP/1.1 GraphQL `POST` wire request, optionally injecting a sanitized
/// W3C `traceparent` header.
pub fn format_http1_graphql_request(
    host_header: &str,
    path: &str,
    session_token: &str,
    graphql_query: &str,
    traceparent: Option<&str>,
) -> Zeroizing<String> {
    let body = Zeroizing::new(format!(
        "{{\"query\":{}}}",
        json_escape_string(graphql_query)
    ));
    let auth_b64: Zeroizing<String> = if !session_token.is_empty() {
        let mut auth_raw = Zeroizing::new(String::with_capacity(session_token.len() + 1));
        auth_raw.push_str(session_token);
        auth_raw.push(':');
        Zeroizing::new(encode_base64(auth_raw.as_bytes()))
    } else {
        Zeroizing::new(String::new())
    };
    let extra_hdr_len = traceparent.map_or(0, |tp| tp.len().saturating_add(32));
    let req_cap = path
        .len()
        .saturating_add(host_header.len())
        .saturating_add(auth_b64.len())
        .saturating_add(extra_hdr_len)
        .saturating_add(body.len())
        .saturating_add(256);
    let mut req = Zeroizing::new(String::with_capacity(req_cap));
    let _ = write!(&mut *req, "POST {path} HTTP/1.1\r\nHost: {host_header}\r\n");
    if !auth_b64.is_empty() {
        let _ = write!(&mut *req, "Authorization: Basic {}\r\n", auth_b64.as_str());
    }
    if let Some(tp) = traceparent
        && header_safe(tp.trim())
    {
        let _ = write!(&mut *req, "traceparent: {}\r\n", tp.trim());
    }
    let _ = write!(
        &mut *req,
        "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body.as_str(),
    );
    req
}

/// Executes a bounded HTTP/1.1 GraphQL `POST` over any [`Read`] + [`Write`] stream.
pub fn execute_http1_graphql<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    session_token: &str,
    graphql_query: &str,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<String, DomainError> {
    execute_http1_graphql_with_shutdown(
        stream,
        host_header,
        path,
        session_token,
        graphql_query,
        HttpCancel {
            caller: cancel_flag,
            shutdown: None,
            scope: None,
        },
        None,
    )
}

/// Dual cancellation handle for HTTP/1.1 operations (caller token + client shutdown + read-only scope observer).
#[derive(Clone, Copy, Default)]
pub struct HttpCancel<'a> {
    pub caller: Option<&'a Arc<AtomicBool>>,
    pub shutdown: Option<&'a Arc<AtomicBool>>,
    pub scope: Option<&'a CancelObserver>,
}

impl HttpCancel<'_> {
    #[must_use]
    pub fn is_cancelled(self) -> bool {
        any_cancelled(self.caller, self.shutdown)
            || self.scope.is_some_and(CancelObserver::is_cancelled)
    }
}

/// Connects synchronously to `addr` without spawning any detached background thread,
/// bounding each `TcpStream::connect_timeout` attempt to `CONNECT_CANCEL_SLICE` so stalled
/// SYNs observe cancellation and deadlines while Windows' ~2.078 s `WSAECONNREFUSED`
/// completes on the first attempt.
pub(crate) fn connect_tcp_bounded(
    addr: SocketAddr,
    deadline: Option<Instant>,
    fallback_timeout: Duration,
    cancel: HttpCancel<'_>,
) -> Result<TcpStream, DomainError> {
    loop {
        if cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        let remaining = deadline
            .map(|dl| dl.saturating_duration_since(Instant::now()))
            .unwrap_or(fallback_timeout);
        if remaining.is_zero() {
            return Err(DomainError::Io(format!("connect {addr}: timed out")));
        }
        match TcpStream::connect_timeout(&addr, remaining.min(CONNECT_CANCEL_SLICE)) {
            Ok(stream) => return Ok(stream),
            Err(e) if e.kind() == ErrorKind::TimedOut => {
                if cancel.is_cancelled() {
                    return Err(DomainError::Cancelled);
                }
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    return Err(DomainError::Io(format!("connect {addr}: timed out")));
                }
            }
            Err(e) => return Err(DomainError::Io(format!("connect {addr}: {e}"))),
        }
    }
}

/// Executes a bounded HTTP/1.1 GraphQL `POST` over any [`Read`] + [`Write`] stream,
/// checking both caller cancellation and client shutdown flags on every timeout slice.
pub fn execute_http1_graphql_with_shutdown<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    session_token: &str,
    graphql_query: &str,
    cancel: HttpCancel<'_>,
    max_timeout: Option<Duration>,
) -> Result<String, DomainError> {
    let deadline = max_timeout.and_then(|d| Instant::now().checked_add(d));
    execute_http1_graphql_with_deadline(
        stream,
        host_header,
        path,
        session_token,
        graphql_query,
        cancel,
        deadline,
    )
}

/// Executes a bounded HTTP/1.1 GraphQL `POST` over any [`Read`] + [`Write`] stream against
/// a caller-supplied [`Instant`] deadline and dual [`HttpCancel`] handle.
pub fn execute_http1_graphql_with_deadline<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    session_token: &str,
    graphql_query: &str,
    cancel: HttpCancel<'_>,
    deadline: Option<Instant>,
) -> Result<String, DomainError> {
    if has_crlf_or_nul(host_header) || has_crlf_or_nul(path) || has_crlf_or_nul(session_token) {
        return Err(DomainError::InvalidArgument(
            "HTTP request metadata contains CRLF or NUL".to_string(),
        ));
    }
    if cancel.is_cancelled() {
        return Err(DomainError::Cancelled);
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
    }
    let tp = std::env::var("TRACEPARENT").ok();
    let req = format_http1_graphql_request(
        host_header,
        path,
        session_token,
        graphql_query,
        tp.as_deref(),
    );
    let (status_code, body_str) = send_and_read_http1_response_bounded_with_cancel(
        stream,
        req.as_bytes(),
        cancel,
        MAX_HTTP_RESPONSE_BYTES,
        deadline,
    )?;
    if !(200..300).contains(&status_code) {
        let preview = truncate_utf8_prefix(&body_str, MAX_HTTP_ERROR_BODY_PREVIEW_BYTES);
        return Err(DomainError::Io(format!(
            "GraphQL session returned HTTP {status_code}: {preview}"
        )));
    }
    Ok(body_str)
}

/// HTTP/1.1 loopback GraphQL client for `dagger api with-session` (`127.0.0.1:<port>/query`).
#[derive(Debug, Clone)]
pub struct LoopbackSessionClient {
    pub host_port: String,
    pub path: String,
    session_token: Zeroizing<String>,
    pub timeout: Duration,
}

impl LoopbackSessionClient {
    pub fn from_http_uri(uri: &str, session_token: impl Into<String>) -> Result<Self, DomainError> {
        let token = Zeroizing::new(session_token.into());
        if has_crlf_or_nul(uri) || has_crlf_or_nul(&token) {
            return Err(DomainError::InvalidArgument(
                "HTTP URI or session token contains CRLF or NUL".to_string(),
            ));
        }
        let rest = uri.strip_prefix("http://").ok_or_else(|| {
            DomainError::InvalidArgument(format!("expected http:// URI, got {uri}"))
        })?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/query"),
        };
        let (host, port) = split_host_and_port(host_port, 0)?;
        if port == 0 {
            return Err(DomainError::InvalidArgument(format!(
                "loopback http:// URI requires explicit non-zero port, got {host_port}"
            )));
        }
        let norm_host = host.trim_start_matches('[').trim_end_matches(']');
        if !(norm_host == "127.0.0.1" || norm_host == "localhost" || norm_host == "::1") {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "plaintext http:// allowed only on loopback session, got {host_port}"
            )));
        }
        Ok(Self {
            host_port: format!("{host}:{port}"),
            path: if path.is_empty() {
                "/query".to_string()
            } else {
                path.to_string()
            },
            session_token: token,
            timeout: resolve_session_timeout(),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.clamp(Duration::from_secs(1), Duration::from_secs(86_400));
        self
    }

    pub fn execute_graphql(
        &self,
        graphql_query: &str,
        cancel_flag: Option<&Arc<AtomicBool>>,
    ) -> Result<String, DomainError> {
        self.execute_graphql_with_shutdown(graphql_query, cancel_flag, None)
    }

    /// Executes a GraphQL query using bounded `CONNECT_CANCEL_SLICE` (3 s) TCP connect
    /// slices and `CANCEL_POLL_SLICE` (100 ms) read/write slices so either `cancel_flag` or
    /// `shutdown_cancel` aborts slow I/O promptly. DNS resolution via `to_socket_addrs` is
    /// synchronous.
    pub fn execute_graphql_with_shutdown(
        &self,
        graphql_query: &str,
        cancel_flag: Option<&Arc<AtomicBool>>,
        shutdown_cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<String, DomainError> {
        let cancel = HttpCancel {
            caller: cancel_flag,
            shutdown: shutdown_cancel,
            scope: None,
        };
        if cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        let deadline = Instant::now().checked_add(self.timeout);
        let addrs: Vec<_> = self
            .host_port
            .to_socket_addrs()
            .map_err(|e| DomainError::Io(format!("resolve {}: {e}", self.host_port)))?
            .collect();
        validate_loopback_addrs(&self.host_port, &addrs)?;
        let mut connected = None;
        let mut last_err = None;
        for addr in addrs {
            match connect_tcp_bounded(addr, deadline, self.timeout, cancel) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(DomainError::Cancelled) => return Err(DomainError::Cancelled),
                Err(e) => last_err = Some(e),
            }
        }
        let mut stream = match connected {
            Some(s) => s,
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    DomainError::Io(format!("connect {}: connection failed", self.host_port))
                }));
            }
        };
        let remaining = deadline
            .map(|dl| dl.saturating_duration_since(Instant::now()))
            .unwrap_or(self.timeout);
        if remaining.is_zero() {
            return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
        }
        let slice = CANCEL_POLL_SLICE.min(remaining);
        stream
            .set_read_timeout(Some(slice))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(slice))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        execute_http1_graphql_with_deadline(
            &mut stream,
            &self.host_port,
            &self.path,
            &self.session_token,
            graphql_query,
            cancel,
            deadline,
        )
    }

    /// Executes a GraphQL query propagating [`WireScopeHeaders`] and clamping socket
    /// timeouts to `min(self.timeout, remaining deadline)`.
    pub fn execute_graphql_scoped(
        &self,
        graphql_query: &str,
        scope_headers: &WireScopeHeaders,
        cancel_flag: Option<&Arc<AtomicBool>>,
    ) -> Result<String, DomainError> {
        let eff_timeout = self
            .timeout
            .min(Duration::from_millis(scope_headers.deadline_remaining_ms));
        let deadline = Instant::now().checked_add(eff_timeout);
        self.execute_graphql_scoped_with_cancel_and_deadline(
            graphql_query,
            scope_headers,
            HttpCancel {
                caller: cancel_flag,
                shutdown: None,
                scope: None,
            },
            deadline,
        )
    }

    /// Executes a GraphQL query propagating [`WireScopeHeaders`] against an explicit
    /// monotonic [`Instant`] deadline and dual [`HttpCancel`] handle.
    pub fn execute_graphql_scoped_with_cancel_and_deadline(
        &self,
        graphql_query: &str,
        scope_headers: &WireScopeHeaders,
        cancel: HttpCancel<'_>,
        deadline: Option<Instant>,
    ) -> Result<String, DomainError> {
        if scope_headers.deadline_remaining_ms == 0 || cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        let scope_dl = Instant::now()
            .checked_add(self.timeout)
            .map(|t| deadline.map_or(t, |d| d.min(t)))
            .or(deadline);
        let eff_timeout = scope_dl
            .map(|dl| dl.saturating_duration_since(Instant::now()))
            .unwrap_or(self.timeout);
        if eff_timeout.is_zero() {
            return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
        }
        let addrs: Vec<_> = self
            .host_port
            .to_socket_addrs()
            .map_err(|e| DomainError::Io(format!("resolve {}: {e}", self.host_port)))?
            .collect();
        validate_loopback_addrs(&self.host_port, &addrs)?;
        let mut connected = None;
        let mut last_err = None;
        for addr in addrs {
            match connect_tcp_bounded(addr, scope_dl, eff_timeout, cancel) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(DomainError::Cancelled) => return Err(DomainError::Cancelled),
                Err(e) => last_err = Some(e),
            }
        }
        let mut stream = match connected {
            Some(s) => s,
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    DomainError::Io(format!("connect {}: connection failed", self.host_port))
                }));
            }
        };
        let remaining = scope_dl
            .map(|dl| dl.saturating_duration_since(Instant::now()))
            .unwrap_or(eff_timeout);
        if remaining.is_zero() {
            return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
        }
        let slice = CANCEL_POLL_SLICE.min(remaining);
        stream
            .set_read_timeout(Some(slice))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(slice))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        execute_http1_graphql_scoped_with_deadline(
            &mut stream,
            HttpTarget {
                host_header: &self.host_port,
                path: &self.path,
                session_token: &self.session_token,
            },
            graphql_query,
            scope_headers,
            cancel,
            scope_dl,
        )
    }
}

/// HTTP/1.1 GraphQL client over same-host Unix domain socket (`unix:///path/to/engine.sock`).
#[derive(Debug, Clone)]
pub struct UnixSessionClient {
    pub socket_path: PathBuf,
    pub path: String,
    #[cfg(unix)]
    session_token: Zeroizing<String>,
    pub timeout: Duration,
}

impl UnixSessionClient {
    pub fn from_unix_uri(uri: &str, session_token: impl Into<String>) -> Result<Self, DomainError> {
        let token = Zeroizing::new(session_token.into());
        if has_crlf_or_nul(uri) || has_crlf_or_nul(&token) {
            return Err(DomainError::InvalidArgument(
                "unix:// URI or session token contains CRLF or NUL".to_string(),
            ));
        }
        let sock_raw = uri.strip_prefix("unix://").ok_or_else(|| {
            DomainError::InvalidArgument(format!("expected unix:// URI, got {uri}"))
        })?;
        let sock_path = sock_raw.split('?').next().unwrap_or("");
        if sock_path.is_empty() || !sock_path.starts_with('/') {
            return Err(DomainError::InvalidArgument(format!(
                "unix:// engine URI requires an absolute socket path, got '{uri}'"
            )));
        }
        Ok(Self {
            socket_path: PathBuf::from(sock_path),
            path: "/query".to_string(),
            #[cfg(unix)]
            session_token: token,
            timeout: resolve_session_timeout(),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.clamp(Duration::from_secs(1), Duration::from_secs(86_400));
        self
    }

    /// Executes a GraphQL query on an already-connected Unix domain socket stream using
    /// bounded `CANCEL_POLL_SLICE` (100 ms) read/write slices.
    #[cfg(unix)]
    pub fn execute_graphql_on_stream(
        &self,
        stream: &mut UnixStream,
        graphql_query: &str,
        cancel: HttpCancel<'_>,
        deadline: Option<Instant>,
    ) -> Result<String, DomainError> {
        if cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        let remaining = deadline
            .map(|dl| dl.saturating_duration_since(Instant::now()))
            .unwrap_or(self.timeout);
        if remaining.is_zero() {
            return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
        }
        let slice = CANCEL_POLL_SLICE.min(remaining);
        stream
            .set_read_timeout(Some(slice))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(slice))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        execute_http1_graphql_with_deadline(
            stream,
            "dagger.local",
            &self.path,
            &self.session_token,
            graphql_query,
            cancel,
            deadline,
        )
    }

    /// Executes a scoped GraphQL query on an already-connected Unix domain socket stream
    /// using bounded `CANCEL_POLL_SLICE` (100 ms) read/write slices.
    #[cfg(unix)]
    pub fn execute_graphql_scoped_on_stream(
        &self,
        stream: &mut UnixStream,
        graphql_query: &str,
        scope_headers: &WireScopeHeaders,
        cancel: HttpCancel<'_>,
        deadline: Option<Instant>,
    ) -> Result<String, DomainError> {
        if scope_headers.deadline_remaining_ms == 0 || cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        let remaining = deadline
            .map(|dl| dl.saturating_duration_since(Instant::now()))
            .unwrap_or(self.timeout);
        if remaining.is_zero() {
            return Err(DomainError::Io("HTTP deadline exceeded".to_string()));
        }
        let slice = CANCEL_POLL_SLICE.min(remaining);
        stream
            .set_read_timeout(Some(slice))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(slice))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        execute_http1_graphql_scoped_with_deadline(
            stream,
            HttpTarget {
                host_header: "dagger.local",
                path: &self.path,
                session_token: &self.session_token,
            },
            graphql_query,
            scope_headers,
            cancel,
            deadline,
        )
    }

    #[cfg(not(unix))]
    pub fn execute_graphql(
        &self,
        _graphql_query: &str,
        _cancel_flag: Option<&Arc<AtomicBool>>,
    ) -> Result<String, DomainError> {
        Err(DomainError::Io(
            "unix:// domain sockets require a Unix host".to_string(),
        ))
    }

    #[cfg(not(unix))]
    pub fn execute_graphql_with_shutdown(
        &self,
        _graphql_query: &str,
        _cancel_flag: Option<&Arc<AtomicBool>>,
        _shutdown_cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<String, DomainError> {
        Err(DomainError::Io(
            "unix:// domain sockets require a Unix host".to_string(),
        ))
    }

    #[cfg(not(unix))]
    pub fn execute_graphql_scoped(
        &self,
        _graphql_query: &str,
        _scope_headers: &WireScopeHeaders,
        _cancel_flag: Option<&Arc<AtomicBool>>,
    ) -> Result<String, DomainError> {
        Err(DomainError::Io(
            "unix:// domain sockets require a Unix host".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn chunked_transfer_decoder_parses_rfc9112_body() {
        let raw = b"5\r\n{\"dat\r\n15\r\na\":{\"version\":\"1.0\"}}\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(raw).unwrap();
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            r#"{"data":{"version":"1.0"}}"#
        );
    }

    #[test]
    fn graphql_request_formats_traceparent_and_drops_crlf_injection() {
        let ok: Zeroizing<String> = format_http1_graphql_request(
            "127.0.0.1:8080",
            "/query",
            "tok",
            "{version}",
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        assert!(
            ok.contains("traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n")
        );

        let injected: Zeroizing<String> = format_http1_graphql_request(
            "127.0.0.1:8080",
            "/query",
            "tok",
            "{version}",
            Some("00-abc\r\nX-Evil: 1"),
        );
        assert!(!injected.contains("traceparent:"));
        assert!(!injected.contains("X-Evil"));

        let hdrs = WireScopeHeaders {
            traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
            lease_id: "lease-42".to_string(),
            deadline_remaining_ms: 5000,
            lease_token_b64: Some("fixture-token-01".to_string()),
        };
        let scoped: Zeroizing<String> = format_http1_graphql_request_scoped(
            "127.0.0.1:8080",
            "/query",
            "tok",
            "{version}",
            &hdrs,
        );
        assert!(scoped.contains("x-ckx-lease-token: fixture-token-01\r\n"));
        assert!(scoped.contains("x-ckx-lease-id: lease-42\r\n"));
        assert!(scoped.contains("x-ckx-lease-deadline-ms: 5000\r\n"));
    }

    #[test]
    fn expired_instant_deadline_fails_immediately_before_io() {
        struct FailIfTouched;
        impl Read for FailIfTouched {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("read must not be called"))
            }
        }
        impl Write for FailIfTouched {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("write must not be called"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("flush must not be called"))
            }
        }

        let expired = Instant::now().checked_sub(Duration::from_millis(10));
        let mut s = FailIfTouched;
        let err1 = execute_http1_graphql_with_deadline(
            &mut s,
            "127.0.0.1:8080",
            "/query",
            "tok",
            "{version}",
            HttpCancel::default(),
            expired,
        );
        assert!(matches!(err1, Err(DomainError::Io(ref m)) if m == "HTTP deadline exceeded"));

        let hdrs = WireScopeHeaders {
            traceparent: String::new(),
            lease_id: "l-exp".to_string(),
            deadline_remaining_ms: 60_000,
            lease_token_b64: Some("dG9r".to_string()),
        };
        let err2 = execute_http1_graphql_scoped_with_deadline(
            &mut s,
            HttpTarget {
                host_header: "127.0.0.1:8080",
                path: "/query",
                session_token: "tok",
            },
            "{version}",
            &hdrs,
            HttpCancel::default(),
            expired,
        );
        assert!(matches!(err2, Err(DomainError::Io(ref m)) if m == "HTTP deadline exceeded"));
    }

    fn drain_http_request<S: Read>(stream: &mut S) -> String {
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let header_end = loop {
            let n = match stream.read(&mut tmp) {
                Ok(n) => n,
                Err(_) => return String::from_utf8_lossy(&req_buf).to_string(),
            };
            if n == 0 {
                return String::from_utf8_lossy(&req_buf).to_string();
            }
            req_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&req_buf[..header_end]).to_string();
        let cl = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
            .and_then(|l| l.split_once(':'))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while req_buf.len().saturating_sub(header_end) < cl {
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => req_buf.extend_from_slice(&tmp[..n]),
            }
        }
        String::from_utf8_lossy(&req_buf).to_string()
    }

    #[test]
    fn loopback_session_client_roundtrip_chunked_and_cancellation() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let req = drain_http_request(&mut sock);
            assert!(req.contains("POST /query HTTP/1.1"), "got req={req:?}");
            assert!(req.contains("Authorization: Basic dG9rZW4tMTIzOg=="));
            let chunk_body = "1d\r\n{\"data\":{\"version\":\"v1.0.0\"}}\r\n0\r\n\r\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunk_body}"
            );
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 256];
            let _ = sock.read(&mut drain);
        });

        let client =
            LoopbackSessionClient::from_http_uri(&format!("http://{addr}/query"), "token-123")
                .unwrap();

        let cancel = Arc::new(AtomicBool::new(true));
        assert!(matches!(
            client.execute_graphql("{version}", Some(&cancel)),
            Err(DomainError::Cancelled)
        ));

        cancel.store(false, Ordering::SeqCst);
        let resp = client.execute_graphql("{version}", Some(&cancel)).unwrap();
        assert_eq!(resp, r#"{"data":{"version":"v1.0.0"}}"#);
        handle.join().unwrap();

        assert!(matches!(
            LoopbackSessionClient::from_http_uri("http://10.0.0.9:8080/query", "tok"),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
        assert!(
            LoopbackSessionClient::from_http_uri("http://127.0.0.1:8080/q\r\n", "tok").is_err()
        );
        assert!(LoopbackSessionClient::from_http_uri("http://127.0.0.1:8080/q", "tok\0").is_err());
        assert!(json_escape_string("a\x01b").contains("\\u0001"));
    }

    #[test]
    fn http1_framing_rejects_smuggling_and_duplicate_content_length() {
        let cases = [
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: bad\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok",
            "HTTP/2 200 OK\r\nContent-Length: 2\r\n\r\nok",
            "EVIL/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        ];
        for raw in cases {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let payload = raw.to_string();
            let h = thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let _ = drain_http_request(&mut sock);
                let _ = sock.write_all(payload.as_bytes());
                let _ = sock.flush();
                let _ = sock.shutdown(std::net::Shutdown::Write);
                let mut drain = [0u8; 64];
                let _ = sock.read(&mut drain);
            });
            let mut cli = TcpStream::connect(addr).unwrap();
            assert!(
                send_and_read_http1_response(&mut cli, b"GET / HTTP/1.1\r\n\r\n", None).is_err(),
                "expected framing error for {raw:?}"
            );
            drop(cli);
            h.join().unwrap();
        }

        // HTTP/1.0 response with digits-only Content-Length is accepted.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = drain_http_request(&mut sock);
            let _ = sock.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok");
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            let _ = sock.read(&mut drain);
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        let (code, body) =
            send_and_read_http1_response(&mut cli, b"GET / HTTP/1.1\r\n\r\n", None).unwrap();
        assert_eq!(code, 200);
        assert_eq!(body, "ok");
        drop(cli);
        h.join().unwrap();

        // Scoped GraphQL rejects CRLF/NUL metadata before writing to stream.
        let hdrs = WireScopeHeaders {
            traceparent: String::new(),
            lease_id: "l1".to_string(),
            deadline_remaining_ms: 1000,
            lease_token_b64: None,
        };
        let mut buf = std::io::Cursor::new(Vec::<u8>::new());
        for (h_in, p_in, tok_in) in [
            ("127.0.0.1\r\nX: 1", "/query", "tok"),
            ("127.0.0.1", "/query\nX: 1", "tok"),
            ("127.0.0.1", "/query", "tok\0"),
        ] {
            assert!(matches!(
                execute_http1_graphql_scoped(&mut buf, h_in, p_in, tok_in, "{v}", &hdrs, None),
                Err(DomainError::InvalidArgument(_))
            ));
        }
        assert!(buf.into_inner().is_empty());
    }

    #[test]
    fn reject_bare_cr_or_lf_and_bad_http_status_version() {
        assert!(reject_bare_cr_or_lf(b"HTTP/1.1 200 OK\r\nContent-Length: 0").is_ok());
        assert!(reject_bare_cr_or_lf(b"HTTP/1.1 200 OK\nContent-Length: 0").is_err());
        assert!(reject_bare_cr_or_lf(b"HTTP/1.1 200 OK\rContent-Length: 0").is_err());
        assert!(reject_bare_cr_or_lf(b"\nHTTP/1.1 200 OK").is_err());
        assert!(reject_bare_cr_or_lf(b"HTTP/1.1 200 OK\r").is_err());

        struct MockStream {
            resp: Vec<u8>,
            pos: usize,
        }
        impl Read for MockStream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.resp.len() {
                    return Ok(0);
                }
                let n = std::cmp::min(buf.len(), self.resp.len() - self.pos);
                buf[..n].copy_from_slice(&self.resp[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
        impl Write for MockStream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        for bad in [
            b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\rContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 20 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
        ] {
            let mut s = MockStream {
                resp: bad.to_vec(),
                pos: 0,
            };
            assert!(
                send_and_read_http1_response_bounded(&mut s, b"GET / HTTP/1.1\r\n\r\n", None, 1024)
                    .is_err()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_session_client_roundtrip() {
        let (mut client_stream, mut server_stream) = UnixStream::pair().unwrap();

        let handle = thread::spawn(move || {
            let req = drain_http_request(&mut server_stream);
            assert!(req.contains("POST /query HTTP/1.1"));
            assert!(req.contains("Host: dagger.local"));
            let body = r#"{"data":{"uds":"unix-ok"}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            server_stream.write_all(resp.as_bytes()).unwrap();
            let _ = server_stream.flush();
            let _ = server_stream.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 256];
            let _ = server_stream.read(&mut drain);
        });

        let client =
            UnixSessionClient::from_unix_uri("unix:///tmp/pair.sock", "uds-token").unwrap();
        let resp = client
            .execute_graphql_on_stream(
                &mut client_stream,
                "{uds}",
                HttpCancel::default(),
                Instant::now().checked_add(Duration::from_secs(5)),
            )
            .unwrap();
        drop(client_stream);
        assert_eq!(resp, r#"{"data":{"uds":"unix-ok"}}"#);

        handle.join().unwrap();
    }

    #[test]
    fn shutdown_cancel_aborts_slow_loopback_read_promptly() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = drain_http_request(&mut sock);
            thread::sleep(Duration::from_secs(3));
        });

        let client =
            LoopbackSessionClient::from_http_uri(&format!("http://{addr}/query"), "tok-slow")
                .unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let trigger = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            shutdown_bg.store(true, Ordering::SeqCst);
        });

        let started = Instant::now();
        let res = client.execute_graphql_with_shutdown("{slow}", None, Some(&shutdown));
        let elapsed = started.elapsed();

        assert!(matches!(res, Err(DomainError::Cancelled)), "got {res:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "shutdown_cancel took too long: {elapsed:?}"
        );
        trigger.join().unwrap();
        srv.join().unwrap();
    }

    #[test]
    fn debug_redacts_wire_scope_headers_and_http_target_secrets() {
        let hdrs = WireScopeHeaders {
            traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
            lease_id: "lease-redact".to_string(),
            deadline_remaining_ms: 1234,
            lease_token_b64: Some("SUPER_SECRET_LEASE_TOKEN_999".to_string()),
        };
        let hdrs_dbg = format!("{hdrs:?}");
        assert!(!hdrs_dbg.contains("SUPER_SECRET_LEASE_TOKEN_999"));
        assert!(hdrs_dbg.contains("[REDACTED]"));

        let target = HttpTarget {
            host_header: "127.0.0.1:8080",
            path: "/query",
            session_token: "SUPER_SECRET_SESSION_TOKEN_888",
        };
        let target_dbg = format!("{target:?}");
        assert!(!target_dbg.contains("SUPER_SECRET_SESSION_TOKEN_888"));
        assert!(target_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn format_http1_graphql_requests_preallocate_without_reallocation() {
        let large_token = "T".repeat(4096);
        let large_traceparent = format!("00-{}-00f067aa0ba902b7-01", "a".repeat(256));
        let large_lease_tok = "L".repeat(4096);
        let query = "{version}";

        let req = format_http1_graphql_request(
            "127.0.0.1:8080",
            "/query",
            &large_token,
            query,
            Some(&large_traceparent),
        );
        let body = format!("{{\"query\":{}}}", json_escape_string(query));
        let auth_b64 = encode_base64(format!("{large_token}:").as_bytes());
        let expected_cap = "/query".len()
            + "127.0.0.1:8080".len()
            + auth_b64.len()
            + (large_traceparent.len() + 32)
            + body.len()
            + 256;
        assert_eq!(req.capacity(), expected_cap);
        assert!(req.capacity() >= req.len());

        let hdrs = WireScopeHeaders {
            traceparent: large_traceparent,
            lease_id: "lease-big-123".to_string(),
            deadline_remaining_ms: u64::MAX,
            lease_token_b64: Some(large_lease_tok),
        };
        let scoped = format_http1_graphql_request_scoped(
            "127.0.0.1:8080",
            "/query",
            &large_token,
            query,
            &hdrs,
        );
        let scope_len = format!(
            "traceparent: {}\r\nx-ckx-lease-id: {}\r\nx-ckx-lease-deadline-ms: {}\r\nx-ckx-lease-token: {}\r\n",
            hdrs.traceparent.trim(),
            hdrs.lease_id.trim(),
            hdrs.deadline_remaining_ms,
            hdrs.lease_token_b64.as_deref().unwrap().trim(),
        )
        .len();
        let expected_scoped_cap =
            "/query".len() + "127.0.0.1:8080".len() + auth_b64.len() + scope_len + body.len() + 256;
        assert_eq!(scoped.capacity(), expected_scoped_cap);
        assert!(scoped.capacity() >= scoped.len());
    }

    #[test]
    fn validate_loopback_addrs_rejects_non_loopback_and_empty() {
        let v4_loop: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let v6_loop: SocketAddr = "[::1]:8080".parse().unwrap();
        let ext_v4: SocketAddr = "192.0.2.10:8080".parse().unwrap();
        let ext_v6: SocketAddr = "[2001:db8::1]:8080".parse().unwrap();

        assert!(validate_loopback_addrs("127.0.0.1:8080", &[v4_loop]).is_ok());
        assert!(validate_loopback_addrs("[::1]:8080", &[v6_loop]).is_ok());
        assert!(validate_loopback_addrs("localhost:8080", &[v4_loop, v6_loop]).is_ok());

        assert!(matches!(
            validate_loopback_addrs("localhost:8080", &[]),
            Err(DomainError::Io(_))
        ));
        assert!(matches!(
            validate_loopback_addrs("localhost:8080", &[ext_v4]),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
        assert!(matches!(
            validate_loopback_addrs("localhost:8080", &[v4_loop, ext_v4]),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
        assert!(matches!(
            validate_loopback_addrs("localhost:8080", &[ext_v6]),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
    }

    #[test]
    fn truncate_utf8_prefix_respects_char_boundaries() {
        assert_eq!(truncate_utf8_prefix("hello", 10), "hello");
        assert_eq!(truncate_utf8_prefix("héllo", 2), "h");
        assert_eq!(truncate_utf8_prefix("héllo", 3), "hé");
    }
}
