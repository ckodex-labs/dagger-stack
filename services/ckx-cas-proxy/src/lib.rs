#![forbid(unsafe_code)]
//! Zone Z3: Distributed Two-Tier Sovereign CAS Proxy (`ckx-cas-proxy`).
//!
//! Enforces strict trust-tier separation in front of an OCI 1.1 / BuildKit L2 CAS backend
//! (e.g., `ckodex-zot` or internal Harbor):
//! - `protected-rw` engines (`spiffe://ckodex.internal/engines/protected-rw`) MAY read & write.
//! - `isolated-pr-ro` engines (`spiffe://ckodex.internal/engines/isolated-pr-ro`) MAY read warm
//!   `protected-rw` blobs/manifests downward when digests, policy/trust epochs, TTL, and
//!   invalidation state verify, and are HARD-DENIED (`403 Forbidden`, `QUARANTINED`) on ANY write.
//! - Every read and write consults `ckodex-gate` (`POST /v1/cas/authorize`) fail-closed and
//!   records an `ML-DSA-87` signed receipt in the RFC 9162 SHA-384 Merkle ledger.

use std::collections::{BTreeMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libdagger_adapters::{Cnsa2TlsAcceptor, RotatingSvidSource, decode_chunked_body};
use libdagger_domain::sha384_hex;
use serde::{Deserialize, Serialize};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_GATE_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_METADATA_ENTRIES: usize = 16_384;
const GATE_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Default upstream HTTP/1.1 read/write timeout for large OCI layer transfers (1 hour).
pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3600);
/// Default maximum concurrent client connections.
pub const DEFAULT_MAX_INFLIGHT: usize = 256;
/// Default cached entry TTL (24 hours).
pub const DEFAULT_TTL_SECS: u64 = 86_400;

struct InflightGuard(Arc<AtomicUsize>);

impl InflightGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let prev = counter.fetch_add(1, Ordering::SeqCst);
        if prev >= limit {
            counter.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self(Arc::clone(counter)))
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone)]
pub struct CasProxyConfig {
    pub upstream_addr: String,
    pub gate_addr: String,
    pub active_policy_epoch: String,
    pub active_trust_epoch: String,
    pub default_ttl_secs: u64,
    pub upstream_timeout: Duration,
    pub max_inflight: usize,
}

impl CasProxyConfig {
    #[must_use]
    pub fn new(upstream_addr: impl Into<String>, gate_addr: impl Into<String>) -> Self {
        Self {
            upstream_addr: upstream_addr.into(),
            gate_addr: gate_addr.into(),
            active_policy_epoch: "epoch-2026-04".to_string(),
            active_trust_epoch: "trust-2026-04".to_string(),
            default_ttl_secs: DEFAULT_TTL_SECS,
            upstream_timeout: DEFAULT_UPSTREAM_TIMEOUT,
            max_inflight: DEFAULT_MAX_INFLIGHT,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GateCasEntry {
    key: String,
    capsule_sha384: String,
    input_commitments_sha384: String,
    runtime_sha384: String,
    policy_epoch: String,
    trust_epoch: String,
    trust_tier: String,
    state_coherent: bool,
    created_at_unix_s: u64,
    expires_at_unix_s: u64,
    invalidated: bool,
    invalidation_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct GateCasRequest {
    caller_spiffe_id: String,
    caller_tier: String,
    mode: String,
    object_key: String,
    target_capsule_sha384: String,
    input_commitments_sha384: String,
    runtime_sha384: String,
    current_policy_epoch: String,
    current_trust_epoch: String,
    now_unix_s: u64,
    entry: Option<GateCasEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct GateCasResponse {
    allowed: bool,
    poisoning_attempt: bool,
    mode: String,
    denial_reasons: Vec<String>,
    merkle_root_sha384: String,
}

#[derive(Debug, Default)]
struct CasCounters {
    allowed_reads: AtomicU64,
    allowed_writes: AtomicU64,
    denied_requests: AtomicU64,
    quarantined_poisoning_attempts: AtomicU64,
}

#[derive(Debug, Default)]
struct CasMetadataStore {
    entries: BTreeMap<String, GateCasEntry>,
    order: VecDeque<String>,
}

impl CasMetadataStore {
    fn insert(&mut self, entry: GateCasEntry) {
        let key = entry.key.clone();
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= MAX_METADATA_ENTRIES
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
            self.order.push_back(key.clone());
        }
        self.entries.insert(key, entry);
    }

    fn get(&self, key: &str) -> Option<GateCasEntry> {
        self.entries.get(key).cloned()
    }

    fn invalidate(&mut self, key: &str, reason: &str) -> bool {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.invalidated = true;
            entry.invalidation_reason = Some(reason.to_string());
            true
        } else {
            false
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

struct ProxyState {
    config: CasProxyConfig,
    store: Mutex<CasMetadataStore>,
    counters: CasCounters,
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct HttpResponse {
    status_code: u16,
    status_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum ListenerMode {
    PlaintextLoopback,
    Tls(Arc<Cnsa2TlsAcceptor>),
    TlsRotating(Arc<RotatingSvidSource>),
}

/// Running Two-Tier Sovereign CAS HTTP/1.1 proxy server.
pub struct CkxCasProxyServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl CkxCasProxyServer {
    /// Starts a plaintext loopback-only listener (intended for localhost tests and sidecars).
    /// Fails closed if `bind_addr` is non-loopback.
    pub fn start_loopback(bind_addr: &str, config: CasProxyConfig) -> std::io::Result<Self> {
        let addr: SocketAddr = bind_addr
            .parse()
            .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, format!("{e}")))?;
        if !is_loopback_ip(addr.ip()) {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "refusing plaintext non-loopback bind; configure CNSA 2.0 TLS 1.3 mTLS",
            ));
        }
        Self::spawn(addr, config, ListenerMode::PlaintextLoopback)
    }

    /// Starts a CNSA 2.0 TLS 1.3 mTLS listener using a fixed `Cnsa2TlsAcceptor`.
    pub fn start_tls(
        bind_addr: &str,
        config: CasProxyConfig,
        acceptor: Arc<Cnsa2TlsAcceptor>,
    ) -> std::io::Result<Self> {
        let addr: SocketAddr = bind_addr
            .parse()
            .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, format!("{e}")))?;
        Self::spawn(addr, config, ListenerMode::Tls(acceptor))
    }

    /// Starts a CNSA 2.0 TLS 1.3 mTLS listener with live SPIRE SVID hot-reload.
    pub fn start_tls_rotating(
        bind_addr: &str,
        config: CasProxyConfig,
        svid_source: Arc<RotatingSvidSource>,
    ) -> std::io::Result<Self> {
        let addr: SocketAddr = bind_addr
            .parse()
            .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, format!("{e}")))?;
        Self::spawn(addr, config, ListenerMode::TlsRotating(svid_source))
    }

    fn spawn(
        bind_addr: SocketAddr,
        config: CasProxyConfig,
        mode: ListenerMode,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let inflight = Arc::new(AtomicUsize::new(0));
        let max_inflight = config.max_inflight.max(1);
        let state = Arc::new(ProxyState {
            config,
            store: Mutex::new(CasMetadataStore::default()),
            counters: CasCounters::default(),
        });

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let Some(_guard) = InflightGuard::try_acquire(&inflight, max_inflight)
                        else {
                            let mut s = stream;
                            let _ = s.set_nonblocking(false);
                            let _ = write_json(
                                &mut s,
                                "503 Service Unavailable",
                                r#"{"error":"cas proxy concurrency ceiling reached"}"#,
                                &[],
                            );
                            continue;
                        };
                        let st = Arc::clone(&state);
                        let acc_opt = match &mode {
                            ListenerMode::PlaintextLoopback => None,
                            ListenerMode::Tls(acc) => Some(Arc::clone(acc)),
                            ListenerMode::TlsRotating(src) => Some(Arc::new(src.acceptor())),
                        };
                        thread::spawn(move || {
                            let _g = _guard;
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
                            let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
                            match acc_opt {
                                None => {
                                    let _ = handle_connection(&mut { stream }, None, &st);
                                }
                                Some(acc) => match acc.accept(stream) {
                                    Ok(mut tls_stream) => {
                                        let peer_spiffe =
                                            tls_stream.peer_spiffe_id().map(str::to_string);
                                        let Some(spiffe) = peer_spiffe else {
                                            let _ = write_json(
                                                &mut tls_stream,
                                                "403 Forbidden",
                                                r#"{"error":"missing SPIFFE URI SAN in peer certificate"}"#,
                                                &[],
                                            );
                                            return;
                                        };
                                        let _ =
                                            handle_connection(&mut tls_stream, Some(&spiffe), &st);
                                    }
                                    Err(_) => {
                                        // Fail closed on invalid TLS 1.2 / 256-bit ECC / bad cert handshake.
                                    }
                                },
                            }
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for CkxCasProxyServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    ip.is_loopback()
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn has_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn normalize_object_path(target: &str) -> Result<String, &'static str> {
    let path = target.split('?').next().unwrap_or(target);
    if !path.starts_with('/') || path.contains("..") || path.contains('\\') || has_crlf_or_nul(path)
    {
        return Err("invalid or unsafe request path");
    }
    Ok(path.to_string())
}

fn extract_query_param(target: &str, name: &str) -> Option<String> {
    let query = target.split_once('?')?.1;
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == name && !v.is_empty() && !has_crlf_or_nul(v) {
            return Some(v.to_string());
        }
    }
    None
}

fn derive_tier_from_spiffe(spiffe_id: &str) -> &'static str {
    if spiffe_id == "spiffe://ckodex.internal/engines/protected-rw"
        || spiffe_id.starts_with("spiffe://ckodex.internal/ci/protected/")
    {
        "protected-rw"
    } else if spiffe_id == "spiffe://ckodex.internal/engines/isolated-pr-ro"
        || spiffe_id.starts_with("spiffe://ckodex.internal/ci/pr/")
    {
        "isolated-pr-ro"
    } else {
        "untrusted-sandbox"
    }
}

fn default_digest_for(label: &str) -> String {
    sha384_hex(label.as_bytes())
}

fn read_http_request<R: Read>(stream: &mut R) -> Result<HttpRequest, (&'static str, &'static str)> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|_| ("400 Bad Request", "socket read error"))?;
        if n == 0 {
            return Err(("400 Bad Request", "unexpected EOF before headers"));
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err((
                "431 Request Header Fields Too Large",
                "HTTP headers exceed 64 KiB limit",
            ));
        }
    }

    let head = std::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| ("400 Bad Request", "invalid UTF-8 in HTTP headers"))?;
    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(("400 Bad Request", "missing request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(("400 Bad Request", "missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or(("400 Bad Request", "missing request target"))?
        .to_string();
    if has_crlf_or_nul(&method) || has_crlf_or_nul(&target) {
        return Err(("400 Bad Request", "CRLF injection rejected"));
    }

    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut has_te = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(("400 Bad Request", "malformed HTTP header"));
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || has_crlf_or_nul(key) || has_crlf_or_nul(val) {
            return Err(("400 Bad Request", "invalid HTTP header"));
        }
        if key.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        }
        if key.eq_ignore_ascii_case("content-length") {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| ("400 Bad Request", "invalid content-length"))?;
            if let Some(prev) = content_len
                && prev != parsed
            {
                return Err(("400 Bad Request", "conflicting duplicate content-length"));
            }
            if parsed > MAX_BODY_BYTES {
                return Err(("413 Payload Too Large", "body exceeds 64 MiB limit"));
            }
            content_len = Some(parsed);
        }
        headers.push((key.to_string(), val.to_string()));
    }

    if has_te && content_len.is_some() {
        return Err((
            "400 Bad Request",
            "ambiguous Transfer-Encoding with Content-Length",
        ));
    }

    let mut body = raw[header_end..].to_vec();
    if has_te {
        // Parse structurally with decode_chunked_body so embedded `0\r\n\r\n` inside a binary
        // chunk payload never terminates framing early.
        body = loop {
            match decode_chunked_body(&body) {
                Ok(decoded) => break decoded,
                Err(_) => {
                    let n = stream
                        .read(&mut chunk)
                        .map_err(|_| ("400 Bad Request", "chunked body read error"))?;
                    if n == 0 {
                        return Err(("400 Bad Request", "invalid chunked request body"));
                    }
                    if body.len() + n > MAX_BODY_BYTES + 1024 * 1024 {
                        return Err(("413 Payload Too Large", "chunked body exceeds limit"));
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
            }
        };
        if body.len() > MAX_BODY_BYTES {
            return Err(("413 Payload Too Large", "decoded body exceeds 64 MiB"));
        }
    } else {
        let want = content_len.unwrap_or(0);
        while body.len() < want {
            let n = stream
                .read(&mut chunk)
                .map_err(|_| ("400 Bad Request", "body read error"))?;
            if n == 0 {
                return Err(("400 Bad Request", "unexpected EOF in request body"));
            }
            body.extend_from_slice(&chunk[..n]);
            if body.len() > want + 1024 * 1024 {
                break;
            }
        }
        body.truncate(want);
    }

    Ok(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn write_json<W: Write>(
    stream: &mut W,
    status: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        if !has_crlf_or_nul(k) && !has_crlf_or_nul(v) {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn write_forwarded_response<W: Write>(
    stream: &mut W,
    resp: &HttpResponse,
    is_head: bool,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {}\r\n", resp.status_line);
    let mut wrote_cl = false;
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("keep-alive")
            || has_crlf_or_nul(k)
            || has_crlf_or_nul(v)
        {
            continue;
        }
        if k.eq_ignore_ascii_case("content-length") {
            wrote_cl = true;
            if is_head {
                head.push_str(&format!("Content-Length: {v}\r\n"));
            } else {
                head.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
            }
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !wrote_cl && !matches!(resp.status_code, 204 | 304) && !is_head {
        head.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    }
    for (k, v) in extra_headers {
        if !has_crlf_or_nul(k) && !has_crlf_or_nul(v) {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str("Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes())?;
    if !is_head && !matches!(resp.status_code, 204 | 304) && !resp.body.is_empty() {
        stream.write_all(&resp.body)?;
    }
    stream.flush()
}

fn consult_gate(gate_addr: &str, req: &GateCasRequest) -> Result<GateCasResponse, String> {
    let body = serde_json::to_vec(req).map_err(|e| format!("serialize gate req: {e}"))?;
    let mut stream = TcpStream::connect(gate_addr).map_err(|e| format!("gate connect: {e}"))?;
    stream
        .set_read_timeout(Some(GATE_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(GATE_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let raw_req = format!(
        "POST /v1/cas/authorize HTTP/1.1\r\nHost: {gate_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(raw_req.as_bytes())
        .map_err(|e| format!("gate write head: {e}"))?;
    stream
        .write_all(&body)
        .map_err(|e| format!("gate write body: {e}"))?;
    stream.flush().map_err(|e| format!("gate flush: {e}"))?;

    let mut resp_buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("gate read: {e}"))?;
        if n == 0 {
            break;
        }
        if resp_buf.len() + n > MAX_GATE_RESPONSE_BYTES {
            return Err("gate response exceeded 1 MiB bound".to_string());
        }
        resp_buf.extend_from_slice(&chunk[..n]);
    }
    let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("malformed gate HTTP response".to_string());
    };
    let head = std::str::from_utf8(&resp_buf[..pos]).map_err(|e| e.to_string())?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains("200") && !status_line.contains("403") {
        return Err(format!("unexpected gate status '{status_line}'"));
    }
    serde_json::from_slice(&resp_buf[pos + 4..]).map_err(|e| format!("gate json parse: {e}"))
}

fn forward_to_upstream(
    upstream_addr: &str,
    req: &HttpRequest,
    timeout: Duration,
) -> Result<HttpResponse, String> {
    let mut stream =
        TcpStream::connect(upstream_addr).map_err(|e| format!("upstream connect: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;

    let mut raw_head = format!(
        "{} {} HTTP/1.1\r\nHost: {upstream_addr}\r\n",
        req.method, req.target
    );
    let forward_headers = [
        "content-type",
        "accept",
        "range",
        "docker-content-digest",
        "content-range",
        "upload-offset",
        "if-none-match",
        "if-match",
    ];
    for (k, v) in &req.headers {
        if forward_headers.iter().any(|h| k.eq_ignore_ascii_case(h))
            && !has_crlf_or_nul(k)
            && !has_crlf_or_nul(v)
        {
            raw_head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !req.body.is_empty() || matches!(req.method.as_str(), "PUT" | "POST" | "PATCH") {
        raw_head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    raw_head.push_str("Connection: close\r\n\r\n");

    stream
        .write_all(raw_head.as_bytes())
        .map_err(|e| format!("upstream write head: {e}"))?;
    if !req.body.is_empty() {
        stream
            .write_all(&req.body)
            .map_err(|e| format!("upstream write body: {e}"))?;
    }
    stream.flush().map_err(|e| format!("upstream flush: {e}"))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("upstream read head: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF from upstream before headers".to_string());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err("upstream response headers exceeded 64 KiB".to_string());
        }
    }

    let head_str =
        std::str::from_utf8(&raw[..header_end - 4]).map_err(|e| format!("bad head utf8: {e}"))?;
    let mut lines = head_str.split("\r\n");
    let first = lines.next().ok_or("missing upstream status line")?;
    let mut parts = first.splitn(3, ' ');
    let _proto = parts.next();
    let status_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("invalid upstream status code")?;
    let reason = parts.next().unwrap_or("");
    let status_line = if reason.is_empty() {
        status_code.to_string()
    } else {
        format!("{status_code} {reason}")
    };

    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse::<usize>().ok();
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((key.to_string(), val.to_string()));
        }
    }

    let is_head = req.method == "HEAD";
    if is_head || matches!(status_code, 204 | 304) || (100..200).contains(&status_code) {
        return Ok(HttpResponse {
            status_code,
            status_line,
            headers,
            body: Vec::new(),
        });
    }

    let mut body = raw[header_end..].to_vec();
    if is_chunked {
        loop {
            if body.len() > MAX_BODY_BYTES + 1024 * 1024 {
                return Err("upstream chunked body exceeded 64 MiB".to_string());
            }
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("upstream read chunk: {e}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body = decode_chunked_body(&body).map_err(|e| format!("upstream chunk decode: {e}"))?;
    } else if let Some(want) = content_len {
        if want > MAX_BODY_BYTES {
            return Err("upstream content-length exceeded 64 MiB".to_string());
        }
        while body.len() < want {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("upstream read body: {e}"))?;
            if n == 0 {
                return Err(format!(
                    "upstream premature EOF: received {} of {want} bytes",
                    body.len()
                ));
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(want);
    } else {
        loop {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("upstream read eof body: {e}"))?;
            if n == 0 {
                break;
            }
            if body.len() + n > MAX_BODY_BYTES {
                return Err("upstream body exceeded 64 MiB".to_string());
            }
            body.extend_from_slice(&chunk[..n]);
        }
    }

    Ok(HttpResponse {
        status_code,
        status_line,
        headers,
        body,
    })
}

fn canonical_stored_key_for_write(path: &str, target: &str) -> String {
    if let Some(idx) = path.find("/blobs/uploads/")
        && let Some(digest) = extract_query_param(target, "digest")
    {
        return format!("{}/blobs/{digest}", &path[..idx]);
    }
    path.to_string()
}

fn handle_connection<S: Read + Write>(
    stream: &mut S,
    mtls_spiffe: Option<&str>,
    state: &ProxyState,
) -> std::io::Result<()> {
    let req = match read_http_request(stream) {
        Ok(r) => r,
        Err((status, msg)) => {
            return write_json(stream, status, &format!("{{\"error\":\"{msg}\"}}"), &[]);
        }
    };

    let path = match normalize_object_path(&req.target) {
        Ok(p) => p,
        Err(msg) => {
            return write_json(
                stream,
                "400 Bad Request",
                &format!("{{\"error\":\"{msg}\"}}"),
                &[],
            );
        }
    };

    if req.method == "GET" && path == "/healthz" {
        let tracked = state
            .store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        let body = format!(
            "{{\"status\":\"ok\",\"service\":\"ckx-cas-proxy\",\"active_policy_epoch\":\"{}\",\"allowed_reads\":{},\"allowed_writes\":{},\"denied_requests\":{},\"quarantined_poisoning_attempts\":{},\"tracked_entries\":{}}}",
            state.config.active_policy_epoch,
            state.counters.allowed_reads.load(Ordering::Relaxed),
            state.counters.allowed_writes.load(Ordering::Relaxed),
            state.counters.denied_requests.load(Ordering::Relaxed),
            state
                .counters
                .quarantined_poisoning_attempts
                .load(Ordering::Relaxed),
            tracked,
        );
        return write_json(stream, "200 OK", &body, &[]);
    }

    // Determine caller identity: mTLS X.509-SVID SAN wins exclusively; reject spoofed header.
    let header_spiffe = find_header(&req.headers, "x-spiffe-id");
    let caller_spiffe = match (mtls_spiffe, header_spiffe) {
        (Some(verified), Some(claimed)) if claimed != verified => {
            state
                .counters
                .denied_requests
                .fetch_add(1, Ordering::Relaxed);
            state
                .counters
                .quarantined_poisoning_attempts
                .fetch_add(1, Ordering::Relaxed);
            return write_json(
                stream,
                "403 Forbidden",
                r#"{"error":"X-Spiffe-Id header does not match verified mTLS X.509-SVID"}"#,
                &[("X-Ckodex-Cas-Mode", "QUARANTINED")],
            );
        }
        (Some(verified), _) => verified.to_string(),
        (None, Some(claimed)) => claimed.to_string(),
        (None, None) => {
            state
                .counters
                .denied_requests
                .fetch_add(1, Ordering::Relaxed);
            return write_json(
                stream,
                "403 Forbidden",
                r#"{"error":"missing caller SPIFFE identity"}"#,
                &[],
            );
        }
    };
    let caller_tier = derive_tier_from_spiffe(&caller_spiffe);

    if req.method == "POST" && path == "/admin/invalidate" {
        if caller_tier != "protected-rw" {
            state
                .counters
                .denied_requests
                .fetch_add(1, Ordering::Relaxed);
            state
                .counters
                .quarantined_poisoning_attempts
                .fetch_add(1, Ordering::Relaxed);
            return write_json(
                stream,
                "403 Forbidden",
                r#"{"error":"only protected-rw may invalidate CAS entries"}"#,
                &[("X-Ckodex-Cas-Mode", "QUARANTINED")],
            );
        }
        let Some(key) = extract_query_param(&req.target, "key") else {
            return write_json(
                stream,
                "400 Bad Request",
                r#"{"error":"missing key query parameter"}"#,
                &[],
            );
        };
        let found = state
            .store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate(&key, "operator invalidation");
        let resp_body = format!("{{\"invalidated\":{found},\"key\":\"{key}\"}}");
        return write_json(stream, "200 OK", &resp_body, &[]);
    }

    if !path.starts_with("/v2/") && path != "/v2" {
        return write_json(
            stream,
            "404 Not Found",
            r#"{"error":"only OCI 1.1 /v2/ CAS routes are served"}"#,
            &[],
        );
    }

    let cas_mode = match req.method.as_str() {
        "GET" | "HEAD" => "read-only",
        "PUT" | "POST" | "PATCH" | "DELETE" => "read-write",
        _ => {
            return write_json(
                stream,
                "405 Method Not Allowed",
                r#"{"error":"unsupported HTTP method"}"#,
                &[],
            );
        }
    };

    let now = now_unix_s();
    let policy_epoch = find_header(&req.headers, "x-ckodex-policy-epoch")
        .unwrap_or(&state.config.active_policy_epoch)
        .to_string();
    let trust_epoch = find_header(&req.headers, "x-ckodex-trust-epoch")
        .unwrap_or(&state.config.active_trust_epoch)
        .to_string();
    let capsule_sha = find_header(&req.headers, "x-ckodex-capsule-sha384")
        .map(str::to_string)
        .unwrap_or_else(|| default_digest_for("ckodex-default-capsule"));
    let input_sha = find_header(&req.headers, "x-ckodex-input-sha384")
        .map(str::to_string)
        .unwrap_or_else(|| default_digest_for("ckodex-default-inputs"));
    let runtime_sha = find_header(&req.headers, "x-ckodex-runtime-sha384")
        .map(str::to_string)
        .unwrap_or_else(|| default_digest_for("ckodex-default-runtime"));

    let entry_for_gate = if cas_mode == "read-only" {
        let lookup_key = if let Some((repo_prefix, digest_part)) = path.split_once("/referrers/") {
            format!("{repo_prefix}/manifests/{digest_part}")
        } else {
            path.clone()
        };
        state
            .store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&lookup_key)
    } else {
        None
    };

    let gate_req = GateCasRequest {
        caller_spiffe_id: caller_spiffe,
        caller_tier: caller_tier.to_string(),
        mode: cas_mode.to_string(),
        object_key: path.clone(),
        target_capsule_sha384: capsule_sha.clone(),
        input_commitments_sha384: input_sha.clone(),
        runtime_sha384: runtime_sha.clone(),
        current_policy_epoch: policy_epoch.clone(),
        current_trust_epoch: trust_epoch.clone(),
        now_unix_s: now,
        entry: entry_for_gate,
    };

    let gate_resp = match consult_gate(&state.config.gate_addr, &gate_req) {
        Ok(r) => r,
        Err(err) => {
            state
                .counters
                .denied_requests
                .fetch_add(1, Ordering::Relaxed);
            let msg = serde_json::json!({
                "error": "ckodex-gate unavailable (fail-closed)",
                "detail": err,
            })
            .to_string();
            return write_json(stream, "503 Service Unavailable", &msg, &[]);
        }
    };

    if !gate_resp.allowed {
        state
            .counters
            .denied_requests
            .fetch_add(1, Ordering::Relaxed);
        if gate_resp.poisoning_attempt {
            state
                .counters
                .quarantined_poisoning_attempts
                .fetch_add(1, Ordering::Relaxed);
        }
        let body = serde_json::json!({
            "error": "CAS access denied by ckodex-gate",
            "mode": gate_resp.mode,
            "poisoning_attempt": gate_resp.poisoning_attempt,
            "denial_reasons": gate_resp.denial_reasons,
            "merkle_root_sha384": gate_resp.merkle_root_sha384,
        })
        .to_string();
        return write_json(
            stream,
            "403 Forbidden",
            &body,
            &[
                ("X-Ckodex-Cas-Mode", &gate_resp.mode),
                ("X-Ckodex-Gate-Receipt-Root", &gate_resp.merkle_root_sha384),
            ],
        );
    }

    let upstream_resp = match forward_to_upstream(
        &state.config.upstream_addr,
        &req,
        state.config.upstream_timeout,
    ) {
        Ok(r) => r,
        Err(err) => {
            let msg = serde_json::json!({
                "error": "upstream CAS error",
                "detail": err,
            })
            .to_string();
            return write_json(stream, "502 Bad Gateway", &msg, &[]);
        }
    };

    if cas_mode == "read-write" {
        state
            .counters
            .allowed_writes
            .fetch_add(1, Ordering::Relaxed);
        if (200..300).contains(&upstream_resp.status_code) {
            let store_key = canonical_stored_key_for_write(&path, &req.target);
            if store_key.contains("/blobs/sha256:") || store_key.contains("/manifests/") {
                let entry = GateCasEntry {
                    key: store_key,
                    capsule_sha384: capsule_sha,
                    input_commitments_sha384: input_sha,
                    runtime_sha384: runtime_sha,
                    policy_epoch,
                    trust_epoch,
                    trust_tier: "protected-rw".to_string(),
                    state_coherent: true,
                    created_at_unix_s: now,
                    expires_at_unix_s: now.saturating_add(state.config.default_ttl_secs),
                    invalidated: false,
                    invalidation_reason: None,
                };
                state
                    .store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(entry);
            }
        }
    } else {
        state.counters.allowed_reads.fetch_add(1, Ordering::Relaxed);
    }

    write_forwarded_response(
        stream,
        &upstream_resp,
        req.method == "HEAD",
        &[
            ("X-Ckodex-Cas-Mode", cas_mode),
            ("X-Ckodex-Gate-Receipt-Root", &gate_resp.merkle_root_sha384),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_query_param_skips_flag_only_params() {
        assert_eq!(
            extract_query_param("/v2/repo/blobs/uploads/?flag&digest=sha256:abc", "digest")
                .as_deref(),
            Some("sha256:abc")
        );
        assert_eq!(extract_query_param("/v2/repo?flagonly", "digest"), None);
    }

    #[test]
    fn read_http_request_handles_chunked_binary_containing_end_marker() {
        let payload = b"prefix0\r\n\r\nsuffix";
        let mut raw = format!(
            "PUT /v2/test/blobs/uploads/1?digest=sha256:abc HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            payload.len()
        )
        .into_bytes();
        raw.extend_from_slice(payload);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");

        let mut cursor = std::io::Cursor::new(raw);
        let req = read_http_request(&mut cursor).expect("chunked binary request must decode");
        assert_eq!(req.body, payload);
    }
}
