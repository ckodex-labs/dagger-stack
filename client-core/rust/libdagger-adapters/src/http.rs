#![forbid(unsafe_code)]
//! Bounded HTTP/1.1 GraphQL wire codecs and transports for `http://127.0.0.1`
//! (`dagger api with-session`) and `unix://` domain sockets.

use std::io::{Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use libdagger_domain::DomainError;

/// Hard upper bound on HTTP response payloads (64 MiB).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireScopeHeaders {
    pub traceparent: String,
    pub lease_id: String,
    pub deadline_remaining_ms: u64,
    pub lease_token_b64: Option<String>,
}

fn header_safe(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Formats an HTTP/1.1 GraphQL `POST` wire request with optional `WireScopeHeaders`.
pub fn format_http1_graphql_request_scoped(
    host_header: &str,
    path: &str,
    session_token: &str,
    graphql_query: &str,
    scope_headers: &WireScopeHeaders,
) -> String {
    let body = format!("{{\"query\":{}}}", json_escape_string(graphql_query));
    let auth_header = if session_token.is_empty() {
        String::new()
    } else {
        let auth_raw = format!("{session_token}:");
        let auth_b64 = encode_base64(auth_raw.as_bytes());
        format!("Authorization: Basic {auth_b64}\r\n")
    };
    let mut scope_hdrs = String::new();
    if header_safe(scope_headers.traceparent.trim()) {
        scope_hdrs.push_str(&format!(
            "traceparent: {}\r\n",
            scope_headers.traceparent.trim()
        ));
    }
    if header_safe(scope_headers.lease_id.trim()) {
        scope_hdrs.push_str(&format!(
            "x-ckx-lease-id: {}\r\n",
            scope_headers.lease_id.trim()
        ));
    }
    scope_hdrs.push_str(&format!(
        "x-ckx-lease-deadline-ms: {}\r\n",
        scope_headers.deadline_remaining_ms
    ));
    if let Some(tok) = &scope_headers.lease_token_b64
        && header_safe(tok.trim())
    {
        scope_hdrs.push_str(&format!("x-ckx-lease-token: {}\r\n", tok.trim()));
    }

    format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\n{auth_header}{scope_hdrs}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    )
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
    if scope_headers.deadline_remaining_ms == 0 {
        return Err(DomainError::Cancelled);
    }
    let req = format_http1_graphql_request_scoped(
        host_header,
        path,
        session_token,
        graphql_query,
        scope_headers,
    );
    let (status_code, body_str) =
        send_and_read_http1_response(stream, req.as_bytes(), cancel_flag)?;
    if !(200..300).contains(&status_code) {
        return Err(DomainError::Io(format!(
            "GraphQL session returned HTTP {status_code}: {body_str}"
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
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Decodes an RFC 9112 `Transfer-Encoding: chunked` body.
pub fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, DomainError> {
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
        if out.len().saturating_add(chunk_len) > MAX_HTTP_RESPONSE_BYTES {
            return Err(DomainError::Io(
                "chunked HTTP response exceeds MAX_HTTP_RESPONSE_BYTES".to_string(),
            ));
        }
        if pos.saturating_add(chunk_len + 2) > raw.len() {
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
    if let Some(flag) = cancel_flag
        && flag.load(Ordering::SeqCst)
    {
        return Err(DomainError::Cancelled);
    }

    stream
        .write_all(raw_request)
        .map_err(|e| DomainError::Io(format!("HTTP write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| DomainError::Io(format!("HTTP flush failed: {e}")))?;

    let mut raw_resp = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw_resp.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
                    return Err(DomainError::Io(
                        "HTTP response exceeded MAX_HTTP_RESPONSE_BYTES".to_string(),
                    ));
                }
                raw_resp.extend_from_slice(&buf[..n]);
            }
            // TLS servers frequently close cleanly after sending JSON body without close_notify on short streams
            Err(e)
                if e.kind() == std::io::ErrorKind::UnexpectedEof
                    && raw_resp.windows(4).any(|w| w == b"\r\n\r\n") =>
            {
                break;
            }
            Err(e) => {
                return Err(DomainError::Io(format!("HTTP read failed: {e}")));
            }
        }
    }

    if let Some(flag) = cancel_flag
        && flag.load(Ordering::SeqCst)
    {
        return Err(DomainError::Cancelled);
    }

    let Some(header_end) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(DomainError::Io("malformed HTTP response".to_string()));
    };
    let head = std::str::from_utf8(&raw_resp[..header_end])
        .map_err(|e| DomainError::Io(format!("invalid UTF-8 HTTP response headers: {e}")))?;
    let raw_body = &raw_resp[header_end + 4..];

    let status_line = head.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in head.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let v = val.trim();
            if lower == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if lower == "content-length" {
                content_length = v.parse::<usize>().ok();
            }
        }
    }

    let decoded_body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else if let Some(len) = content_length {
        if raw_body.len() < len {
            return Err(DomainError::Io(format!(
                "truncated HTTP body: expected {len} bytes, got {}",
                raw_body.len()
            )));
        }
        raw_body[..len].to_vec()
    } else {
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
) -> String {
    let body = format!("{{\"query\":{}}}", json_escape_string(graphql_query));
    let auth_header = if session_token.is_empty() {
        String::new()
    } else {
        let auth_raw = format!("{session_token}:");
        let auth_b64 = encode_base64(auth_raw.as_bytes());
        format!("Authorization: Basic {auth_b64}\r\n")
    };
    let trace_hdr = match traceparent {
        Some(tp) if !tp.trim().is_empty() && !tp.contains('\r') && !tp.contains('\n') => {
            format!("traceparent: {}\r\n", tp.trim())
        }
        _ => String::new(),
    };

    format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\n{auth_header}{trace_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    )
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
    let tp = std::env::var("TRACEPARENT").ok();
    let req = format_http1_graphql_request(
        host_header,
        path,
        session_token,
        graphql_query,
        tp.as_deref(),
    );
    let (status_code, body_str) =
        send_and_read_http1_response(stream, req.as_bytes(), cancel_flag)?;
    if !(200..300).contains(&status_code) {
        return Err(DomainError::Io(format!(
            "GraphQL session returned HTTP {status_code}: {body_str}"
        )));
    }
    Ok(body_str)
}

/// HTTP/1.1 loopback GraphQL client for `dagger api with-session` (`127.0.0.1:<port>/query`).
#[derive(Debug, Clone)]
pub struct LoopbackSessionClient {
    pub host_port: String,
    pub path: String,
    pub session_token: String,
    pub timeout: Duration,
}

impl LoopbackSessionClient {
    pub fn from_http_uri(uri: &str, session_token: impl Into<String>) -> Result<Self, DomainError> {
        let rest = uri.strip_prefix("http://").ok_or_else(|| {
            DomainError::InvalidArgument(format!("expected http:// URI, got {uri}"))
        })?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/query"),
        };
        if !(host_port.starts_with("127.0.0.1:") || host_port.starts_with("localhost:")) {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "plaintext http:// allowed only on loopback session, got {host_port}"
            )));
        }
        Ok(Self {
            host_port: host_port.to_string(),
            path: if path.is_empty() {
                "/query".to_string()
            } else {
                path.to_string()
            },
            session_token: session_token.into(),
            timeout: resolve_session_timeout(),
        })
    }

    pub fn execute_graphql(
        &self,
        graphql_query: &str,
        cancel_flag: Option<&Arc<AtomicBool>>,
    ) -> Result<String, DomainError> {
        if let Some(flag) = cancel_flag
            && flag.load(Ordering::SeqCst)
        {
            return Err(DomainError::Cancelled);
        }
        let mut stream = TcpStream::connect(&self.host_port)
            .map_err(|e| DomainError::Io(format!("connect {}: {e}", self.host_port)))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        execute_http1_graphql(
            &mut stream,
            &self.host_port,
            &self.path,
            &self.session_token,
            graphql_query,
            cancel_flag,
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
        if scope_headers.deadline_remaining_ms == 0 {
            return Err(DomainError::Cancelled);
        }
        if let Some(flag) = cancel_flag
            && flag.load(Ordering::SeqCst)
        {
            return Err(DomainError::Cancelled);
        }
        let eff_timeout = self
            .timeout
            .min(Duration::from_millis(scope_headers.deadline_remaining_ms));
        let mut stream = TcpStream::connect(&self.host_port)
            .map_err(|e| DomainError::Io(format!("connect {}: {e}", self.host_port)))?;
        stream
            .set_read_timeout(Some(eff_timeout))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(eff_timeout))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        execute_http1_graphql_scoped(
            &mut stream,
            &self.host_port,
            &self.path,
            &self.session_token,
            graphql_query,
            scope_headers,
            cancel_flag,
        )
    }
}

/// HTTP/1.1 GraphQL client over same-host Unix domain socket (`unix:///path/to/engine.sock`).
#[derive(Debug, Clone)]
pub struct UnixSessionClient {
    pub socket_path: PathBuf,
    pub path: String,
    pub session_token: String,
    pub timeout: Duration,
}

impl UnixSessionClient {
    pub fn from_unix_uri(uri: &str, session_token: impl Into<String>) -> Result<Self, DomainError> {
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
            session_token: session_token.into(),
            timeout: resolve_session_timeout(),
        })
    }

    #[cfg(unix)]
    pub fn execute_graphql(
        &self,
        graphql_query: &str,
        cancel_flag: Option<&Arc<AtomicBool>>,
    ) -> Result<String, DomainError> {
        if let Some(flag) = cancel_flag
            && flag.load(Ordering::SeqCst)
        {
            return Err(DomainError::Cancelled);
        }
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            DomainError::Io(format!(
                "connect unix://{}: {e}",
                self.socket_path.display()
            ))
        })?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        execute_http1_graphql(
            &mut stream,
            "dagger.local",
            &self.path,
            &self.session_token,
            graphql_query,
            cancel_flag,
        )
    }

    #[cfg(unix)]
    pub fn execute_graphql_scoped(
        &self,
        graphql_query: &str,
        scope_headers: &WireScopeHeaders,
        cancel_flag: Option<&Arc<AtomicBool>>,
    ) -> Result<String, DomainError> {
        if scope_headers.deadline_remaining_ms == 0 {
            return Err(DomainError::Cancelled);
        }
        if let Some(flag) = cancel_flag
            && flag.load(Ordering::SeqCst)
        {
            return Err(DomainError::Cancelled);
        }
        let eff_timeout = self
            .timeout
            .min(Duration::from_millis(scope_headers.deadline_remaining_ms));
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            DomainError::Io(format!(
                "connect unix://{}: {e}",
                self.socket_path.display()
            ))
        })?;
        stream
            .set_read_timeout(Some(eff_timeout))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(eff_timeout))
            .map_err(|e| DomainError::Io(e.to_string()))?;
        execute_http1_graphql_scoped(
            &mut stream,
            "dagger.local",
            &self.path,
            &self.session_token,
            graphql_query,
            scope_headers,
            cancel_flag,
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
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;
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
        let ok = format_http1_graphql_request(
            "127.0.0.1:8080",
            "/query",
            "tok",
            "{version}",
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        assert!(
            ok.contains("traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n")
        );

        let injected = format_http1_graphql_request(
            "127.0.0.1:8080",
            "/query",
            "tok",
            "{version}",
            Some("00-abc\r\nX-Evil: 1"),
        );
        assert!(!injected.contains("traceparent:"));
        assert!(!injected.contains("X-Evil"));
    }

    #[test]
    fn loopback_session_client_roundtrip_chunked_and_cancellation() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 2048];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
            }
            let req = String::from_utf8_lossy(&req_buf).to_string();
            assert!(req.contains("POST /query HTTP/1.1"), "got req={req:?}");
            assert!(req.contains("Authorization: Basic dG9rZW4tMTIzOg=="));
            let chunk_body = "25\r\n{\"data\":{\"version\":\"v1.0.0-beta.32\"}}\r\n0\r\n\r\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunk_body}"
            );
            sock.write_all(resp.as_bytes()).unwrap();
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
        assert_eq!(resp, r#"{"data":{"version":"v1.0.0-beta.32"}}"#);
        handle.join().unwrap();

        assert!(matches!(
            LoopbackSessionClient::from_http_uri("http://10.0.0.9:8080/query", "tok"),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_session_client_roundtrip() {
        let sock_path = std::env::temp_dir().join(format!(
            "libdagger-uds-test-{}-{}.sock",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("POST /query HTTP/1.1"));
            assert!(req.contains("Host: dagger.local"));
            let body = r#"{"data":{"uds":"unix-ok"}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });

        let client = UnixSessionClient::from_unix_uri(
            &format!("unix://{}", sock_path.display()),
            "uds-token",
        )
        .unwrap();
        let resp = client.execute_graphql("{uds}", None).unwrap();
        assert_eq!(resp, r#"{"data":{"uds":"unix-ok"}}"#);

        handle.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }
}
