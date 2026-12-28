//! L7 Session-Affine Reverse Proxy for Dagger 1.0 Engines.

use std::collections::HashSet;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use libdagger_adapters::{Cnsa2TlsAcceptor, Cnsa2TlsProfile, TlsEngineConfig, TlsSessionClient};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditRecord, AuditSink, AuditVerdict};
use crate::h2::{self, DuplexIo, HTTP2_PREFACE};
use crate::{EnginePool, RendezvousRouter, RouteDecision, SessionRouterPort};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_GATE_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CONSECUTIVE_ACCEPT_ERRORS: u32 = 50;
const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const GATE_IO_TIMEOUT: Duration = Duration::from_secs(3);

fn is_transient_accept_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::TimedOut
            | ErrorKind::OutOfMemory
    )
}

fn drain_finished_workers(workers: &Mutex<Vec<JoinHandle<()>>>) {
    let finished: Vec<JoinHandle<()>> = match workers.lock() {
        Ok(mut guard) => {
            let mut keep = Vec::with_capacity(guard.len());
            let mut done = Vec::new();
            for h in guard.drain(..) {
                if h.is_finished() {
                    done.push(h);
                } else {
                    keep.push(h);
                }
            }
            *guard = keep;
            done
        }
        Err(_) => {
            eprintln!("dagger-lb-rs: worker tracking mutex poisoned");
            return;
        }
    };
    for h in finished {
        if h.join().is_err() {
            eprintln!("dagger-lb-rs: connection worker panicked");
        }
    }
}

fn join_all_workers(workers: &Mutex<Vec<JoinHandle<()>>>) {
    let remaining: Vec<JoinHandle<()>> = match workers.lock() {
        Ok(mut guard) => guard.drain(..).collect(),
        Err(_) => {
            eprintln!("dagger-lb-rs: worker tracking mutex poisoned during shutdown");
            return;
        }
    };
    for h in remaining {
        if h.join().is_err() {
            eprintln!("dagger-lb-rs: connection worker panicked during shutdown");
        }
    }
}

fn is_reserved_ckodex_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("x-ckodex-")
}

fn is_singleton_security_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | ":authority"
            | ":method"
            | ":path"
            | ":scheme"
            | "content-length"
            | "transfer-encoding"
            | "x-ckodex-spiffe-id"
            | "x-ckodex-auth-identity"
            | "x-ckodex-branch-tier"
            | "x-ckodex-workspace"
            | "x-ckodex-check-target"
            | "x-ckodex-policy-epoch"
            | "x-ckodex-artifact-ref"
            | "x-ckodex-anti-violations"
            | "x-ckodex-cache-mode"
            | "x-ckodex-cache-partition"
            | "x-ckodex-gate-receipt-root"
            | "x-ckodex-gate-leaf-index"
            | "x-ckodex-selected-engine"
            | "x-ckodex-pool"
            | "x-docker-expose-session-uuid"
            | "x-dagger-session-id"
            | "x-ckx-lease-id"
            | "x-ckx-lease-deadline-ms"
    )
}

fn has_header_ctl(key: &str, val: &str) -> bool {
    key.is_empty()
        || key.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn connect_tcp_with_timeout(target_addr: &str, timeout: Duration) -> std::io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = target_addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            ErrorKind::AddrNotAvailable,
            format!("no socket addresses resolved for '{target_addr}'"),
        ));
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err
        .unwrap_or_else(|| std::io::Error::new(ErrorKind::ConnectionRefused, "TCP connect failed")))
}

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

struct HttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct UpstreamTlsSpec {
    pub ca_path: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub profile: Cnsa2TlsProfile,
    pub server_name_override: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub enum UpstreamTransport {
    #[default]
    Plaintext,
    Cnsa2Mtls(UpstreamTlsSpec),
}

/// Default upstream HTTP/1.1 read/write timeout for long-running Dagger builds (1 hour).
pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3600);
/// Default HTTP/2 gRPC idle streaming timeout (1 hour).
pub const DEFAULT_H2_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct ProxyGovernanceConfig {
    pub gate_addr: Option<String>,
    pub upstream: UpstreamTransport,
    pub upstream_timeout: Duration,
    pub h2_idle_timeout: Duration,
}

impl Default for ProxyGovernanceConfig {
    fn default() -> Self {
        Self {
            gate_addr: None,
            upstream: UpstreamTransport::default(),
            upstream_timeout: DEFAULT_UPSTREAM_TIMEOUT,
            h2_idle_timeout: DEFAULT_H2_IDLE_TIMEOUT,
        }
    }
}

pub struct DaggerLoadBalancerServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl DaggerLoadBalancerServer {
    fn start_with_handler<F>(
        bind_addr: &str,
        router: Arc<RwLock<RendezvousRouter>>,
        audit: Arc<dyn AuditSink>,
        max_inflight: usize,
        on_conn: F,
    ) -> std::io::Result<Self>
    where
        F: Fn(TcpStream, &RwLock<RendezvousRouter>, &dyn AuditSink) + Send + Sync + 'static,
    {
        if max_inflight == 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "max_inflight must be >= 1",
            ));
        }
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let inflight = Arc::new(AtomicUsize::new(0));
        let workers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        let workers_bg = Arc::clone(&workers);
        let handler = Arc::new(on_conn);

        let handle = thread::spawn(move || {
            let mut consecutive_errs = 0u32;
            while !stop_bg.load(Ordering::SeqCst) {
                drain_finished_workers(&workers_bg);
                match listener.accept() {
                    Ok((stream, _)) => {
                        consecutive_errs = 0;
                        let Some(_guard) = InflightGuard::try_acquire(&inflight, max_inflight)
                        else {
                            let mut s = stream;
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_write_timeout(Some(Duration::from_millis(250)));
                            let _ = write_simple_response(
                                &mut s,
                                "503 Service Unavailable",
                                "{\"error\":\"concurrency ceiling reached\"}",
                                &[],
                            );
                            continue;
                        };
                        let r_clone = Arc::clone(&router);
                        let a_clone = Arc::clone(&audit);
                        let h_clone = Arc::clone(&handler);
                        let worker = thread::spawn(move || {
                            let _g = _guard;
                            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                h_clone(stream, &r_clone, a_clone.as_ref());
                            }))
                            .is_err()
                            {
                                eprintln!("dagger-lb-rs: connection worker panicked");
                            }
                        });
                        match workers_bg.lock() {
                            Ok(mut guard) => guard.push(worker),
                            Err(_) => {
                                eprintln!("dagger-lb-rs: worker tracking mutex poisoned");
                                let _ = worker.join();
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        consecutive_errs = 0;
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) if is_transient_accept_error(&e) => {
                        consecutive_errs = 0;
                        eprintln!("dagger-lb-rs: transient accept error: {e}");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => {
                        consecutive_errs = consecutive_errs.saturating_add(1);
                        eprintln!(
                            "dagger-lb-rs: accept error ({consecutive_errs}/{MAX_CONSECUTIVE_ACCEPT_ERRORS}): {e}"
                        );
                        if consecutive_errs >= MAX_CONSECUTIVE_ACCEPT_ERRORS {
                            break;
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
            workers,
        })
    }

    pub fn start(
        bind_addr: &str,
        router: Arc<RwLock<RendezvousRouter>>,
        audit: Arc<dyn AuditSink>,
        max_inflight: usize,
    ) -> std::io::Result<Self> {
        Self::start_governed(
            bind_addr,
            router,
            audit,
            ProxyGovernanceConfig::default(),
            max_inflight,
        )
    }

    pub fn start_governed(
        bind_addr: &str,
        router: Arc<RwLock<RendezvousRouter>>,
        audit: Arc<dyn AuditSink>,
        governance: ProxyGovernanceConfig,
        max_inflight: usize,
    ) -> std::io::Result<Self> {
        let gov = Arc::new(governance);
        Self::start_with_handler(
            bind_addr,
            router,
            audit,
            max_inflight,
            move |mut stream, r, a| {
                if let Err(e) = stream.set_nonblocking(false) {
                    eprintln!("dagger-lb-rs: failed to clear nonblocking mode: {e}");
                    return;
                }
                if let Err(e) = stream.set_read_timeout(Some(Duration::from_secs(5))) {
                    eprintln!("dagger-lb-rs: failed to set client read timeout: {e}");
                    return;
                }
                if let Err(e) = stream.set_write_timeout(Some(Duration::from_secs(5))) {
                    eprintln!("dagger-lb-rs: failed to set client write timeout: {e}");
                    return;
                }
                if let Err(e) = handle_stream(
                    &mut stream,
                    IdentityAuthMode::PlaintextHeaderOnly,
                    r,
                    a,
                    &gov,
                ) {
                    eprintln!("dagger-lb-rs: plaintext stream error: {e}");
                }
            },
        )
    }

    /// Starts the production CNSA 2.0 TLS 1.3 mTLS reverse proxy terminating TLS in `Cnsa2TlsAcceptor`.
    pub fn start_tls(
        bind_addr: &str,
        acceptor: Arc<Cnsa2TlsAcceptor>,
        router: Arc<RwLock<RendezvousRouter>>,
        audit: Arc<dyn AuditSink>,
        max_inflight: usize,
    ) -> std::io::Result<Self> {
        Self::start_tls_governed(
            bind_addr,
            acceptor,
            router,
            audit,
            ProxyGovernanceConfig::default(),
            max_inflight,
        )
    }

    /// Starts the production CNSA 2.0 TLS 1.3 mTLS reverse proxy with live `ckodex-gate`
    /// consultation and optional upstream CNSA 2.0 mTLS forwarding.
    pub fn start_tls_governed(
        bind_addr: &str,
        acceptor: Arc<Cnsa2TlsAcceptor>,
        router: Arc<RwLock<RendezvousRouter>>,
        audit: Arc<dyn AuditSink>,
        governance: ProxyGovernanceConfig,
        max_inflight: usize,
    ) -> std::io::Result<Self> {
        let gov = Arc::new(governance);
        Self::start_with_handler(
            bind_addr,
            router,
            audit,
            max_inflight,
            move |stream, r, a| {
                if let Err(e) = stream.set_nonblocking(false) {
                    eprintln!("dagger-lb-rs: failed to clear nonblocking mode: {e}");
                    return;
                }
                if let Err(e) = stream.set_read_timeout(Some(Duration::from_secs(5))) {
                    eprintln!("dagger-lb-rs: failed to set client read timeout: {e}");
                    return;
                }
                if let Err(e) = stream.set_write_timeout(Some(Duration::from_secs(5))) {
                    eprintln!("dagger-lb-rs: failed to set client write timeout: {e}");
                    return;
                }
                let Ok(mut tls_stream) = acceptor.accept(stream) else {
                    // Handshake violations (TLS 1.2, 256-bit ECC, missing client cert) fail closed.
                    return;
                };
                let peer_spiffe = tls_stream.peer_spiffe_id().map(str::to_string);
                if let Err(e) = handle_stream(
                    &mut tls_stream,
                    IdentityAuthMode::VerifiedMtlsSvid(peer_spiffe.as_deref()),
                    r,
                    a,
                    &gov,
                ) {
                    eprintln!("dagger-lb-rs: TLS stream error: {e}");
                }
                if let Err(e) = tls_stream.set_nonblocking(false) {
                    eprintln!(
                        "dagger-lb-rs: failed to restore blocking mode before TLS close: {e}"
                    );
                }
                tls_stream.close_gracefully();
            },
        )
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take()
            && h.join().is_err()
        {
            eprintln!("dagger-lb-rs: accept loop panicked during shutdown");
        }
        join_all_workers(&self.workers);
    }
}

impl Drop for DaggerLoadBalancerServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take()
            && h.join().is_err()
        {
            eprintln!("dagger-lb-rs: accept loop panicked during drop");
        }
        join_all_workers(&self.workers);
    }
}

fn read_http_request<R: Read>(
    stream: &mut R,
    pre_read: &[u8],
) -> Result<HttpRequest, &'static str> {
    let mut raw = pre_read.to_vec();
    let mut chunk = [0u8; 4096];
    let header_end = if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        pos + 4
    } else {
        loop {
            let n = stream.read(&mut chunk).map_err(|_| "socket read error")?;
            if n == 0 {
                return Err("unexpected EOF before HTTP headers");
            }
            raw.extend_from_slice(&chunk[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if raw.len() > MAX_HEADER_BYTES {
                return Err("HTTP headers exceed maximum bound");
            }
        }
    };

    let header_str = std::str::from_utf8(&raw[..header_end - 4]).map_err(|_| "invalid UTF-8")?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or("missing request line")?;
    if !req_line.is_ascii()
        || req_line.bytes().any(|b| b < 0x20 || b == 0x7f)
        || req_line.split(' ').count() != 3
    {
        return Err("malformed HTTP request line");
    }
    let mut parts = req_line.split(' ');
    let (Some(method_raw), Some(path_raw), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed HTTP request line");
    };
    if method_raw.is_empty() || path_raw.is_empty() || !path_raw.starts_with('/') {
        return Err("invalid HTTP method or path");
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err("unsupported HTTP version");
    }
    let method = method_raw.to_string();
    let path = path_raw.to_string();

    let mut headers = Vec::new();
    let mut seen_singletons: HashSet<String> = HashSet::new();
    let mut content_len: Option<usize> = None;
    let mut has_transfer_encoding = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed HTTP header line");
        };
        let key = k.trim().to_string();
        let val = v.trim().to_string();
        if has_header_ctl(&key, &val) {
            return Err("CTL or invalid character rejected in HTTP header");
        }
        if is_singleton_security_header(&key) && !seen_singletons.insert(key.to_ascii_lowercase()) {
            return Err("duplicate security or routing HTTP header rejected");
        }
        if key.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        }
        if key.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid content-length");
            }
            let parsed = val.parse::<usize>().map_err(|_| "invalid content-length")?;
            if parsed > MAX_BODY_BYTES {
                return Err("request body exceeds maximum bound");
            }
            if content_len.is_some() {
                return Err("duplicate content-length header");
            }
            content_len = Some(parsed);
        }
        headers.push((key, val));
    }
    if has_transfer_encoding {
        if content_len.is_some() {
            return Err("ambiguous request with both Transfer-Encoding and Content-Length");
        }
        return Err("Transfer-Encoding not supported on HTTP/1.1 gateway");
    }
    let content_len = content_len.unwrap_or(0);

    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).map_err(|_| "body read error")?;
        if n == 0 {
            return Err("unexpected EOF in request body");
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);

    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn write_simple_response<W: Write>(
    stream: &mut W,
    status: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    resp.push_str(body);
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

enum IdentityAuthMode<'a> {
    PlaintextHeaderOnly,
    VerifiedMtlsSvid(Option<&'a str>),
}

#[derive(Serialize)]
struct GateRouteRequest<'a> {
    spiffe_id: &'a str,
    branch_tier: &'a str,
    workspace: &'a str,
    check_target: &'a str,
    policy_epoch: &'a str,
    artifact_ref: Option<&'a str>,
    anti_violations: Vec<&'a str>,
    scope_lease_id: Option<&'a str>,
}

#[derive(Deserialize)]
struct GateRouteResponse {
    allowed: bool,
    decision: String,
    merkle_leaf_index: usize,
    merkle_root_sha384: String,
}

enum GateError {
    Unavailable(String),
    Denied(String),
}

fn consult_ckodex_gate(
    gate_addr: &str,
    req_payload: &GateRouteRequest<'_>,
) -> Result<GateRouteResponse, GateError> {
    let addrs: Vec<SocketAddr> = gate_addr
        .to_socket_addrs()
        .map_err(|e| {
            GateError::Unavailable(format!("invalid ckodex-gate address '{gate_addr}': {e}"))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(GateError::Unavailable(format!(
            "ckodex-gate address '{gate_addr}' resolved to zero endpoints"
        )));
    }
    if addrs.iter().any(|a| !a.ip().is_loopback()) {
        return Err(GateError::Unavailable(format!(
            "ckodex-gate address '{gate_addr}' must be loopback-only"
        )));
    }

    let body = serde_json::to_string(req_payload)
        .map_err(|e| GateError::Unavailable(format!("gate request serialize failed: {e}")))?;
    let mut stream = connect_tcp_with_timeout(gate_addr, GATE_IO_TIMEOUT).map_err(|e| {
        GateError::Unavailable(format!("ckodex-gate unreachable at {gate_addr}: {e}"))
    })?;
    stream
        .set_read_timeout(Some(GATE_IO_TIMEOUT))
        .map_err(|e| GateError::Unavailable(format!("ckodex-gate set read timeout failed: {e}")))?;
    stream
        .set_write_timeout(Some(GATE_IO_TIMEOUT))
        .map_err(|e| {
            GateError::Unavailable(format!("ckodex-gate set write timeout failed: {e}"))
        })?;

    let http_req = format!(
        "POST /v1/authorize-route HTTP/1.1\r\nHost: {gate_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(http_req.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| GateError::Unavailable(format!("ckodex-gate write error: {e}")))?;

    let mut raw = Vec::new();
    stream
        .take((MAX_GATE_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| GateError::Unavailable(format!("ckodex-gate read error: {e}")))?;
    if raw.len() > MAX_GATE_RESPONSE_BYTES {
        return Err(GateError::Unavailable(
            "ckodex-gate response exceeded MAX_GATE_RESPONSE_BYTES".to_string(),
        ));
    }
    let raw_str = String::from_utf8_lossy(&raw);
    let (resp_head, resp_body) = raw_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| GateError::Unavailable("malformed ckodex-gate HTTP response".to_string()))?;
    let status_line = resp_head.lines().next().unwrap_or("");
    let status_code = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .and_then(|r| r.split_whitespace().next())
        .unwrap_or("");
    match status_code {
        "200" => {
            let parsed: GateRouteResponse = serde_json::from_str(resp_body)
                .map_err(|e| GateError::Unavailable(format!("malformed ckodex-gate JSON: {e}")))?;
            if !parsed.allowed {
                return Err(GateError::Denied(parsed.decision));
            }
            Ok(parsed)
        }
        "403" => {
            let parsed: GateRouteResponse = serde_json::from_str(resp_body).map_err(|e| {
                GateError::Unavailable(format!("malformed ckodex-gate 403 JSON: {e}"))
            })?;
            Err(GateError::Denied(parsed.decision))
        }
        other => Err(GateError::Unavailable(format!(
            "unexpected ckodex-gate HTTP status '{other}'"
        ))),
    }
}

enum ForwardError {
    BeforeClientWrite(std::io::Error),
    ClientWrite(std::io::Error),
}

fn forward_over_stream<U: Read + Write, C: Read + Write>(
    upstream: &mut U,
    client: &mut C,
    req: &HttpRequest,
    route: &AuthorizedRoute,
) -> Result<(), ForwardError> {
    let cache_mode = if route.decision.cache_read_only {
        "read-only"
    } else {
        "read-write"
    };
    let pool_str = match route.decision.pool {
        EnginePool::ProtectedRw => "PROTECTED_RW",
        EnginePool::IsolatedPrRo => "ISOLATED_PR_RO",
    };
    let mut fwd = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nX-Ckodex-Cache-Mode: {}\r\nX-Ckodex-Cache-Partition: {}\r\nX-Ckodex-Policy-Epoch: {}\r\n",
        req.method,
        req.path,
        route.target_addr,
        cache_mode,
        route.cache_partition,
        route.policy_epoch
    );
    if route.mtls_authenticated {
        fwd.push_str(&format!("X-Ckodex-Auth-Identity: {}\r\n", route.spiffe_id));
    }
    if let Some(gate) = route.gate_receipt.as_ref() {
        fwd.push_str(&format!(
            "X-Ckodex-Gate-Receipt-Root: {}\r\nX-Ckodex-Gate-Leaf-Index: {}\r\n",
            gate.merkle_root_sha384, gate.merkle_leaf_index
        ));
    }
    for (k, v) in &req.headers {
        if !k.eq_ignore_ascii_case("connection")
            && !k.eq_ignore_ascii_case("host")
            && !is_reserved_ckodex_header(k)
        {
            fwd.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    fwd.push_str("\r\n");
    if req.body.len() <= 64 * 1024 {
        let mut combined = Vec::with_capacity(fwd.len() + req.body.len());
        combined.extend_from_slice(fwd.as_bytes());
        combined.extend_from_slice(&req.body);
        upstream
            .write_all(&combined)
            .map_err(ForwardError::BeforeClientWrite)?;
    } else {
        upstream
            .write_all(fwd.as_bytes())
            .map_err(ForwardError::BeforeClientWrite)?;
        upstream
            .write_all(&req.body)
            .map_err(ForwardError::BeforeClientWrite)?;
    }
    upstream.flush().map_err(ForwardError::BeforeClientWrite)?;

    let mut resp_bytes = Vec::new();
    upstream
        .take((MAX_UPSTREAM_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut resp_bytes)
        .map_err(ForwardError::BeforeClientWrite)?;
    if resp_bytes.is_empty() {
        return Err(ForwardError::BeforeClientWrite(std::io::Error::new(
            ErrorKind::UnexpectedEof,
            "upstream closed connection without HTTP response",
        )));
    }
    if resp_bytes.len() > MAX_UPSTREAM_RESPONSE_BYTES {
        return Err(ForwardError::BeforeClientWrite(std::io::Error::new(
            ErrorKind::InvalidData,
            "upstream response exceeded MAX_UPSTREAM_RESPONSE_BYTES",
        )));
    }
    if let Some(pos) = resp_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
        let head = String::from_utf8_lossy(&resp_bytes[..pos]);
        let body = &resp_bytes[pos + 4..];
        let auth_hdr = if route.mtls_authenticated {
            format!("\r\nX-Ckodex-Auth-Identity: {}", route.spiffe_id)
        } else {
            String::new()
        };
        let gate_hdr = if let Some(gate) = route.gate_receipt.as_ref() {
            format!(
                "\r\nX-Ckodex-Gate-Receipt-Root: {}\r\nX-Ckodex-Gate-Leaf-Index: {}",
                gate.merkle_root_sha384, gate.merkle_leaf_index
            )
        } else {
            String::new()
        };
        let decorated_head = format!(
            "{head}\r\nX-Ckodex-Selected-Engine: {}\r\nX-Ckodex-Pool: {pool_str}\r\nX-Ckodex-Cache-Partition: {}{auth_hdr}{gate_hdr}\r\n\r\n",
            route.decision.engine_id, route.cache_partition
        );
        client
            .write_all(decorated_head.as_bytes())
            .map_err(ForwardError::ClientWrite)?;
        if !body.is_empty() {
            client.write_all(body).map_err(ForwardError::ClientWrite)?;
        }
    } else {
        client
            .write_all(&resp_bytes)
            .map_err(ForwardError::ClientWrite)?;
    }
    client.flush().map_err(ForwardError::ClientWrite)
}

struct AuthorizedRoute {
    spiffe_id: String,
    mtls_authenticated: bool,
    session_uuid: String,
    workspace: String,
    check_target: String,
    policy_epoch: String,
    cache_partition: String,
    decision: RouteDecision,
    target_addr: String,
    gate_receipt: Option<GateRouteResponse>,
    scope_deadline_ms: Option<u64>,
}

struct RouteDeny {
    http_status: &'static str,
    grpc_status: &'static str,
    message: String,
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn authorize_and_resolve(
    headers: &[(String, String)],
    auth_mode: IdentityAuthMode<'_>,
    router: &RwLock<RendezvousRouter>,
    audit: &dyn AuditSink,
    governance: &ProxyGovernanceConfig,
) -> Result<AuthorizedRoute, RouteDeny> {
    let mut seen_singletons: HashSet<String> = HashSet::new();
    for (k, v) in headers {
        if has_header_ctl(k, v) {
            return Err(RouteDeny {
                http_status: "400 Bad Request",
                grpc_status: "3",
                message: "CTL or invalid character rejected in header".to_string(),
            });
        }
        if is_singleton_security_header(k) && !seen_singletons.insert(k.to_ascii_lowercase()) {
            return Err(RouteDeny {
                http_status: "400 Bad Request",
                grpc_status: "3",
                message: "duplicate security or routing header rejected".to_string(),
            });
        }
    }

    let hdr_spiffe = find_header(headers, "x-ckodex-spiffe-id")
        .unwrap_or("")
        .trim();
    let session_uuid = find_header(headers, "x-docker-expose-session-uuid")
        .or_else(|| find_header(headers, "x-dagger-session-id"))
        .unwrap_or("anonymous-session")
        .to_string();
    let workspace = find_header(headers, "x-ckodex-workspace")
        .unwrap_or("default-workspace")
        .to_string();
    let check_target = find_header(headers, "x-ckodex-check-target")
        .unwrap_or("default-check")
        .to_string();
    let branch_tier = find_header(headers, "x-ckodex-branch-tier").unwrap_or("pr");
    let policy_epoch = find_header(headers, "x-ckodex-policy-epoch")
        .unwrap_or("epoch-default")
        .to_string();

    let (spiffe_id, mtls_authenticated) = match auth_mode {
        IdentityAuthMode::PlaintextHeaderOnly => (hdr_spiffe.to_string(), false),
        IdentityAuthMode::VerifiedMtlsSvid(None) => {
            audit.emit(AuditRecord {
                timestamp_unix_s: AuditRecord::now_unix_s(),
                spiffe_id: hdr_spiffe.to_string(),
                session_uuid,
                workspace_identity: workspace,
                check_target,
                target_pool: "NONE".to_string(),
                selected_engine_id: "NONE".to_string(),
                spilled_over: false,
                from_existing_pin: false,
                verdict: AuditVerdict::Deny,
                reason: "client X.509-SVID missing valid spiffe:// SAN URI".to_string(),
            });
            return Err(RouteDeny {
                http_status: "403 Forbidden",
                grpc_status: "7",
                message: "client X.509-SVID missing valid SPIFFE URI SAN".to_string(),
            });
        }
        IdentityAuthMode::VerifiedMtlsSvid(Some(cert_spiffe)) => {
            if !hdr_spiffe.is_empty() && hdr_spiffe != cert_spiffe {
                audit.emit(AuditRecord {
                    timestamp_unix_s: AuditRecord::now_unix_s(),
                    spiffe_id: cert_spiffe.to_string(),
                    session_uuid,
                    workspace_identity: workspace,
                    check_target,
                    target_pool: "NONE".to_string(),
                    selected_engine_id: "NONE".to_string(),
                    spilled_over: false,
                    from_existing_pin: false,
                    verdict: AuditVerdict::Deny,
                    reason: "x-ckodex-spiffe-id header spoofing mismatch against mTLS X.509-SVID"
                        .to_string(),
                });
                return Err(RouteDeny {
                    http_status: "403 Forbidden",
                    grpc_status: "7",
                    message: "SPIFFE header mismatch against mTLS X.509-SVID".to_string(),
                });
            }
            (cert_spiffe.to_string(), true)
        }
    };

    if !spiffe_id.starts_with("spiffe://ckodex.internal/") {
        audit.emit(AuditRecord {
            timestamp_unix_s: AuditRecord::now_unix_s(),
            spiffe_id,
            session_uuid,
            workspace_identity: workspace,
            check_target,
            target_pool: "NONE".to_string(),
            selected_engine_id: "NONE".to_string(),
            spilled_over: false,
            from_existing_pin: false,
            verdict: AuditVerdict::Deny,
            reason: "missing or untrusted SPIFFE ID".to_string(),
        });
        return Err(RouteDeny {
            http_status: "403 Forbidden",
            grpc_status: "7",
            message: "SPIFFE workload identity required".to_string(),
        });
    }

    let protected_branch = match branch_tier {
        "protected" => true,
        "pr" => false,
        _ => {
            audit.emit(AuditRecord {
                timestamp_unix_s: AuditRecord::now_unix_s(),
                spiffe_id,
                session_uuid,
                workspace_identity: workspace,
                check_target,
                target_pool: "NONE".to_string(),
                selected_engine_id: "NONE".to_string(),
                spilled_over: false,
                from_existing_pin: false,
                verdict: AuditVerdict::Deny,
                reason: "invalid x-ckodex-branch-tier".to_string(),
            });
            return Err(RouteDeny {
                http_status: "403 Forbidden",
                grpc_status: "7",
                message: "invalid branch tier".to_string(),
            });
        }
    };

    if protected_branch && !spiffe_id.starts_with("spiffe://ckodex.internal/ci/protected/") {
        audit.emit(AuditRecord {
            timestamp_unix_s: AuditRecord::now_unix_s(),
            spiffe_id,
            session_uuid,
            workspace_identity: workspace,
            check_target,
            target_pool: "PROTECTED_RW".to_string(),
            selected_engine_id: "NONE".to_string(),
            spilled_over: false,
            from_existing_pin: false,
            verdict: AuditVerdict::Deny,
            reason: "caller identity not allowlisted for protected read-write pool".to_string(),
        });
        return Err(RouteDeny {
            http_status: "403 Forbidden",
            grpc_status: "7",
            message: "caller identity forbidden from protected pool".to_string(),
        });
    }

    let target_pool = if protected_branch {
        EnginePool::ProtectedRw
    } else {
        EnginePool::IsolatedPrRo
    };
    let cache_partition =
        match crate::cache_partition_for(&spiffe_id, target_pool, &policy_epoch, &check_target) {
            Ok(k) => k,
            Err(e) => {
                audit.emit(AuditRecord {
                    timestamp_unix_s: AuditRecord::now_unix_s(),
                    spiffe_id,
                    session_uuid,
                    workspace_identity: workspace,
                    check_target,
                    target_pool: target_pool.as_str().to_string(),
                    selected_engine_id: "NONE".to_string(),
                    spilled_over: false,
                    from_existing_pin: false,
                    verdict: AuditVerdict::Deny,
                    reason: format!("invalid cache partition parameters: {e:?}"),
                });
                return Err(RouteDeny {
                    http_status: "400 Bad Request",
                    grpc_status: "3",
                    message: "invalid cache partition parameters".to_string(),
                });
            }
        };

    let artifact_ref = find_header(headers, "x-ckodex-artifact-ref")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let anti_violations: Vec<&str> = find_header(headers, "x-ckodex-anti-violations")
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let scope_lease_id = find_header(headers, "x-ckx-lease-id")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let scope_deadline_ms: Option<u64> =
        if let Some(raw_dl) = find_header(headers, "x-ckx-lease-deadline-ms") {
            match raw_dl.trim().parse::<u64>() {
                Ok(ms) if ms > 0 => Some(ms),
                _ => {
                    audit.emit(AuditRecord {
                        timestamp_unix_s: AuditRecord::now_unix_s(),
                        spiffe_id,
                        session_uuid,
                        workspace_identity: workspace,
                        check_target,
                        target_pool: target_pool.as_str().to_string(),
                        selected_engine_id: "NONE".to_string(),
                        spilled_over: false,
                        from_existing_pin: false,
                        verdict: AuditVerdict::Deny,
                        reason: "Leased Scope deadline expired or malformed".to_string(),
                    });
                    return Err(RouteDeny {
                        http_status: "408 Request Timeout",
                        grpc_status: "4",
                        message: "Leased Scope deadline expired or malformed".to_string(),
                    });
                }
            }
        } else {
            None
        };

    let gate_receipt = if let Some(gate_addr) = &governance.gate_addr {
        let gate_req = GateRouteRequest {
            spiffe_id: &spiffe_id,
            branch_tier,
            workspace: &workspace,
            check_target: &check_target,
            policy_epoch: &policy_epoch,
            artifact_ref,
            anti_violations,
            scope_lease_id,
        };
        match consult_ckodex_gate(gate_addr, &gate_req) {
            Ok(resp) => Some(resp),
            Err(GateError::Denied(reason)) => {
                audit.emit(AuditRecord {
                    timestamp_unix_s: AuditRecord::now_unix_s(),
                    spiffe_id,
                    session_uuid,
                    workspace_identity: workspace,
                    check_target,
                    target_pool: target_pool.as_str().to_string(),
                    selected_engine_id: "NONE".to_string(),
                    spilled_over: false,
                    from_existing_pin: false,
                    verdict: AuditVerdict::Deny,
                    reason: format!("ckodex-gate denied: {reason}"),
                });
                return Err(RouteDeny {
                    http_status: "403 Forbidden",
                    grpc_status: "7",
                    message: format!("ckodex-gate denied route: {reason}"),
                });
            }
            Err(GateError::Unavailable(reason)) => {
                audit.emit(AuditRecord {
                    timestamp_unix_s: AuditRecord::now_unix_s(),
                    spiffe_id,
                    session_uuid,
                    workspace_identity: workspace,
                    check_target,
                    target_pool: target_pool.as_str().to_string(),
                    selected_engine_id: "NONE".to_string(),
                    spilled_over: false,
                    from_existing_pin: false,
                    verdict: AuditVerdict::Deny,
                    reason,
                });
                return Err(RouteDeny {
                    http_status: "503 Service Unavailable",
                    grpc_status: "14",
                    message: "ckodex-gate admission sidecar unavailable".to_string(),
                });
            }
        }
    } else {
        None
    };

    let (decision, backend_addr) = {
        let mut r = match router.write() {
            Ok(guard) => guard,
            Err(_) => {
                audit.emit(AuditRecord {
                    timestamp_unix_s: AuditRecord::now_unix_s(),
                    spiffe_id,
                    session_uuid,
                    workspace_identity: workspace,
                    check_target,
                    target_pool: target_pool.as_str().to_string(),
                    selected_engine_id: "NONE".to_string(),
                    spilled_over: false,
                    from_existing_pin: false,
                    verdict: AuditVerdict::Deny,
                    reason: "router state lock poisoned (fail-closed)".to_string(),
                });
                return Err(RouteDeny {
                    http_status: "503 Service Unavailable",
                    grpc_status: "14",
                    message: "router state lock poisoned".to_string(),
                });
            }
        };
        let decision =
            match r.resolve_route(&session_uuid, &workspace, &check_target, protected_branch) {
                Ok(d) => d,
                Err(e) => {
                    audit.emit(AuditRecord {
                        timestamp_unix_s: AuditRecord::now_unix_s(),
                        spiffe_id,
                        session_uuid,
                        workspace_identity: workspace,
                        check_target,
                        target_pool: target_pool.as_str().to_string(),
                        selected_engine_id: "NONE".to_string(),
                        spilled_over: false,
                        from_existing_pin: false,
                        verdict: AuditVerdict::Deny,
                        reason: format!("{e:?}"),
                    });
                    return Err(RouteDeny {
                        http_status: "503 Service Unavailable",
                        grpc_status: "14",
                        message: "no eligible backend engine".to_string(),
                    });
                }
            };
        let addr = r.endpoint_of(&decision.engine_id).map(str::to_string);
        (decision, addr)
    };

    let Some(target_addr) = backend_addr else {
        return Err(RouteDeny {
            http_status: "502 Bad Gateway",
            grpc_status: "14",
            message: "selected engine missing endpoint".to_string(),
        });
    };

    Ok(AuthorizedRoute {
        spiffe_id,
        mtls_authenticated,
        session_uuid,
        workspace,
        check_target,
        policy_epoch,
        cache_partition,
        decision,
        target_addr,
        gate_receipt,
        scope_deadline_ms,
    })
}

fn read_protocol_prefix<R: Read>(stream: &mut R) -> Result<(Vec<u8>, bool), &'static str> {
    let mut prefix = Vec::with_capacity(HTTP2_PREFACE.len());
    let mut byte = [0u8; 1];
    while prefix.len() < HTTP2_PREFACE.len() {
        let n = stream.read(&mut byte).map_err(|_| "socket read error")?;
        if n == 0 {
            return Err("unexpected EOF before request");
        }
        prefix.push(byte[0]);
        if !HTTP2_PREFACE.starts_with(&prefix) {
            return Ok((prefix, false));
        }
    }
    Ok((prefix, true))
}

fn build_sanitized_h2_headers(
    orig_headers: &[(String, String)],
    route: &AuthorizedRoute,
) -> Vec<(String, String)> {
    let cache_mode = if route.decision.cache_read_only {
        "read-only"
    } else {
        "read-write"
    };
    let mut sanitized = Vec::with_capacity(orig_headers.len() + 6);
    // RFC 9113 §8.3: pseudo-headers must precede regular header fields.
    for (k, v) in orig_headers {
        if k.starts_with(':') {
            sanitized.push((k.clone(), v.clone()));
        }
    }
    for (k, v) in orig_headers {
        if !k.starts_with(':') && !is_reserved_ckodex_header(k) {
            sanitized.push((k.to_ascii_lowercase(), v.clone()));
        }
    }
    sanitized.push(("x-ckodex-cache-mode".to_string(), cache_mode.to_string()));
    sanitized.push((
        "x-ckodex-cache-partition".to_string(),
        route.cache_partition.clone(),
    ));
    sanitized.push((
        "x-ckodex-policy-epoch".to_string(),
        route.policy_epoch.clone(),
    ));
    if route.mtls_authenticated {
        sanitized.push((
            "x-ckodex-auth-identity".to_string(),
            route.spiffe_id.clone(),
        ));
    }
    if let Some(gate) = route.gate_receipt.as_ref() {
        sanitized.push((
            "x-ckodex-gate-receipt-root".to_string(),
            gate.merkle_root_sha384.clone(),
        ));
        sanitized.push((
            "x-ckodex-gate-leaf-index".to_string(),
            gate.merkle_leaf_index.to_string(),
        ));
    }
    sanitized
}

fn handle_h2_stream<S: DuplexIo>(
    client: &mut S,
    prefix: &[u8],
    auth_mode: IdentityAuthMode<'_>,
    router: &RwLock<RendezvousRouter>,
    audit: &dyn AuditSink,
    governance: &ProxyGovernanceConfig,
) -> std::io::Result<()> {
    let h2_req = match h2::read_initial_h2_request(client, prefix) {
        Ok(r) => r,
        Err(err) => {
            return h2::write_h2_error_response(client, err.stream_id, "400", "3", err.message);
        }
    };
    let req_path = h2_req.header(":path").unwrap_or("/").to_string();

    let route = match authorize_and_resolve(&h2_req.headers, auth_mode, router, audit, governance) {
        Ok(r) => r,
        Err(deny) => {
            let code = deny.http_status.split_whitespace().next().unwrap_or("403");
            return h2::write_h2_error_response(
                client,
                h2_req.stream_id,
                code,
                deny.grpc_status,
                &deny.message,
            );
        }
    };

    let sanitized_headers = build_sanitized_h2_headers(&h2_req.headers, &route);
    let encoded_headers = match h2::encode_h2_headers_frame(
        h2_req.stream_id,
        &sanitized_headers,
        h2_req.end_stream,
    ) {
        Ok(b) => b,
        Err(e) => {
            return h2::write_h2_error_response(
                client,
                h2_req.stream_id,
                "400",
                "3",
                &format!("invalid header encoding: {e}"),
            );
        }
    };
    let scope_max_dur = route
        .scope_deadline_ms
        .map(|ms| Duration::from_millis(ms.max(1)));
    let connect_timeout = governance
        .upstream_timeout
        .min(MAX_CONNECT_TIMEOUT)
        .min(scope_max_dur.unwrap_or(MAX_CONNECT_TIMEOUT));

    let pool_str = route.decision.pool.as_str().to_string();
    let allow_record = AuditRecord {
        timestamp_unix_s: AuditRecord::now_unix_s(),
        spiffe_id: route.spiffe_id.clone(),
        session_uuid: route.session_uuid.clone(),
        workspace_identity: route.workspace.clone(),
        check_target: route.check_target.clone(),
        target_pool: pool_str.clone(),
        selected_engine_id: route.decision.engine_id.clone(),
        spilled_over: route.decision.spilled_over,
        from_existing_pin: route.decision.from_existing_pin,
        verdict: AuditVerdict::Allow,
        reason: "routed-h2-grpc".to_string(),
    };
    let pump_res = match &governance.upstream {
        UpstreamTransport::Plaintext => {
            let mut upstream = match connect_tcp_with_timeout(&route.target_addr, connect_timeout) {
                Ok(s) => s,
                Err(e) => {
                    audit.emit(AuditRecord {
                        timestamp_unix_s: AuditRecord::now_unix_s(),
                        spiffe_id: route.spiffe_id,
                        session_uuid: route.session_uuid,
                        workspace_identity: route.workspace,
                        check_target: route.check_target,
                        target_pool: pool_str,
                        selected_engine_id: route.decision.engine_id,
                        spilled_over: route.decision.spilled_over,
                        from_existing_pin: route.decision.from_existing_pin,
                        verdict: AuditVerdict::Deny,
                        reason: format!("upstream H2 TCP connect failed: {e}"),
                    });
                    return h2::write_h2_error_response(
                        client,
                        h2_req.stream_id,
                        "502",
                        "14",
                        "upstream engine connect failed",
                    );
                }
            };
            let eff_timeout = scope_max_dur
                .map(|d| governance.upstream_timeout.min(d))
                .unwrap_or(governance.upstream_timeout);
            upstream.set_read_timeout(Some(eff_timeout))?;
            upstream.set_write_timeout(Some(eff_timeout))?;
            upstream.write_all(&h2_req.prefix_frames)?;
            upstream.write_all(&encoded_headers)?;
            upstream.flush()?;
            audit.emit(allow_record);
            h2::pump_bidirectional_with_deadline(
                client,
                &mut upstream,
                governance.h2_idle_timeout,
                scope_max_dur,
            )
        }
        UpstreamTransport::Cnsa2Mtls(spec) => {
            let server_name = spec.server_name_override.clone().unwrap_or_else(|| {
                route
                    .target_addr
                    .rsplit_once(':')
                    .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']').to_string())
                    .unwrap_or_else(|| route.target_addr.clone())
            });
            let tls_client = TlsSessionClient {
                config: TlsEngineConfig {
                    host_port: route.target_addr.clone(),
                    server_name,
                    path: req_path.clone(),
                    ca_path: Some(spec.ca_path.clone()),
                    cert_path: Some(spec.cert_path.clone()),
                    key_path: Some(spec.key_path.clone()),
                },
                profile: spec.profile,
                session_token: String::new().into(),
                timeout: connect_timeout,
            };
            let mut tls_upstream = match tls_client.connect_verified_duplex_with_alpn(&[b"h2"]) {
                Ok(stream) => stream,
                Err(e) => {
                    audit.emit(AuditRecord {
                        timestamp_unix_s: AuditRecord::now_unix_s(),
                        spiffe_id: route.spiffe_id,
                        session_uuid: route.session_uuid,
                        workspace_identity: route.workspace,
                        check_target: route.check_target,
                        target_pool: pool_str,
                        selected_engine_id: route.decision.engine_id,
                        spilled_over: route.decision.spilled_over,
                        from_existing_pin: route.decision.from_existing_pin,
                        verdict: AuditVerdict::Deny,
                        reason: format!("upstream H2 CNSA 2.0 mTLS handshake failed closed: {e}"),
                    });
                    return h2::write_h2_error_response(
                        client,
                        h2_req.stream_id,
                        "502",
                        "14",
                        "upstream CNSA 2.0 mTLS verification failed",
                    );
                }
            };
            tls_upstream.write_all(&h2_req.prefix_frames)?;
            tls_upstream.write_all(&encoded_headers)?;
            tls_upstream.flush()?;
            audit.emit(allow_record);
            let res = h2::pump_bidirectional_with_deadline(
                client,
                &mut tls_upstream,
                governance.h2_idle_timeout,
                scope_max_dur,
            );
            tls_upstream.close_gracefully();
            res
        }
    };
    pump_res?;

    if req_path == "/shutdown" || req_path.ends_with("/Shutdown") {
        match router.write() {
            Ok(mut r) => {
                r.release_pin(&route.session_uuid);
            }
            Err(_) => {
                eprintln!("dagger-lb-rs: router lock poisoned during H2 /shutdown pin release");
            }
        }
    }
    Ok(())
}

fn handle_stream<S: DuplexIo>(
    client: &mut S,
    auth_mode: IdentityAuthMode<'_>,
    router: &RwLock<RendezvousRouter>,
    audit: &dyn AuditSink,
    governance: &ProxyGovernanceConfig,
) -> std::io::Result<()> {
    let (prefix, is_h2) = match read_protocol_prefix(client) {
        Ok(res) => res,
        Err(msg) => {
            return write_simple_response(
                client,
                "400 Bad Request",
                &format!("{{\"error\":\"{msg}\"}}"),
                &[],
            );
        }
    };
    if is_h2 {
        return handle_h2_stream(client, &prefix, auth_mode, router, audit, governance);
    }

    let req = match read_http_request(client, &prefix) {
        Ok(r) => r,
        Err(msg) => {
            return write_simple_response(
                client,
                "400 Bad Request",
                &format!("{{\"error\":\"{msg}\"}}"),
                &[],
            );
        }
    };

    if req.method == "GET" && req.path == "/healthz" {
        let json = match router.read() {
            Ok(r) => r.health_json(),
            Err(_) => {
                return write_simple_response(
                    client,
                    "503 Service Unavailable",
                    r#"{"error":"router lock poisoned"}"#,
                    &[],
                );
            }
        };
        return write_simple_response(client, "200 OK", &json, &[]);
    }

    let route = match authorize_and_resolve(&req.headers, auth_mode, router, audit, governance) {
        Ok(r) => r,
        Err(deny) => {
            return write_simple_response(
                client,
                deny.http_status,
                &format!("{{\"error\":\"{}\"}}", deny.message),
                &[],
            );
        }
    };

    let pool_str = route.decision.pool.as_str();

    let fwd_res = match &governance.upstream {
        UpstreamTransport::Plaintext => {
            let eff_timeout = route
                .scope_deadline_ms
                .map(|ms| {
                    governance
                        .upstream_timeout
                        .min(Duration::from_millis(ms.max(1)))
                })
                .unwrap_or(governance.upstream_timeout);
            let connect_timeout = eff_timeout.min(MAX_CONNECT_TIMEOUT);
            let mut upstream = match connect_tcp_with_timeout(&route.target_addr, connect_timeout) {
                Ok(s) => s,
                Err(e) => {
                    audit.emit(AuditRecord {
                        timestamp_unix_s: AuditRecord::now_unix_s(),
                        spiffe_id: route.spiffe_id,
                        session_uuid: route.session_uuid,
                        workspace_identity: route.workspace,
                        check_target: route.check_target,
                        target_pool: pool_str.to_string(),
                        selected_engine_id: route.decision.engine_id,
                        spilled_over: route.decision.spilled_over,
                        from_existing_pin: route.decision.from_existing_pin,
                        verdict: AuditVerdict::Deny,
                        reason: format!("upstream TCP connect failed: {e}"),
                    });
                    return write_simple_response(
                        client,
                        "502 Bad Gateway",
                        "{\"error\":\"upstream engine connect failed\"}",
                        &[],
                    );
                }
            };
            upstream.set_read_timeout(Some(eff_timeout))?;
            upstream.set_write_timeout(Some(eff_timeout))?;
            forward_over_stream(&mut upstream, client, &req, &route)
        }
        UpstreamTransport::Cnsa2Mtls(spec) => {
            let eff_timeout = route
                .scope_deadline_ms
                .map(|ms| {
                    governance
                        .upstream_timeout
                        .min(Duration::from_millis(ms.max(1)))
                })
                .unwrap_or(governance.upstream_timeout);
            let server_name = spec.server_name_override.clone().unwrap_or_else(|| {
                route
                    .target_addr
                    .rsplit_once(':')
                    .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']').to_string())
                    .unwrap_or_else(|| route.target_addr.clone())
            });
            let tls_client = TlsSessionClient {
                config: TlsEngineConfig {
                    host_port: route.target_addr.clone(),
                    server_name,
                    path: req.path.clone(),
                    ca_path: Some(spec.ca_path.clone()),
                    cert_path: Some(spec.cert_path.clone()),
                    key_path: Some(spec.key_path.clone()),
                },
                profile: spec.profile,
                session_token: String::new().into(),
                timeout: eff_timeout,
            };
            let (mut tls_upstream, _) = match tls_client.connect_verified() {
                Ok(pair) => pair,
                Err(e) => {
                    audit.emit(AuditRecord {
                        timestamp_unix_s: AuditRecord::now_unix_s(),
                        spiffe_id: route.spiffe_id,
                        session_uuid: route.session_uuid,
                        workspace_identity: route.workspace,
                        check_target: route.check_target,
                        target_pool: pool_str.to_string(),
                        selected_engine_id: route.decision.engine_id,
                        spilled_over: route.decision.spilled_over,
                        from_existing_pin: route.decision.from_existing_pin,
                        verdict: AuditVerdict::Deny,
                        reason: format!("upstream CNSA 2.0 mTLS handshake failed closed: {e}"),
                    });
                    return write_simple_response(
                        client,
                        "502 Bad Gateway",
                        "{\"error\":\"upstream CNSA 2.0 mTLS verification failed\"}",
                        &[],
                    );
                }
            };
            forward_over_stream(&mut tls_upstream, client, &req, &route)
        }
    };
    match fwd_res {
        Ok(()) => {}
        Err(ForwardError::BeforeClientWrite(e)) => {
            audit.emit(AuditRecord {
                timestamp_unix_s: AuditRecord::now_unix_s(),
                spiffe_id: route.spiffe_id,
                session_uuid: route.session_uuid,
                workspace_identity: route.workspace,
                check_target: route.check_target,
                target_pool: pool_str.to_string(),
                selected_engine_id: route.decision.engine_id,
                spilled_over: route.decision.spilled_over,
                from_existing_pin: route.decision.from_existing_pin,
                verdict: AuditVerdict::Deny,
                reason: format!("upstream exchange failed: {e}"),
            });
            return write_simple_response(
                client,
                "502 Bad Gateway",
                "{\"error\":\"upstream engine exchange failed\"}",
                &[],
            );
        }
        Err(ForwardError::ClientWrite(e)) => return Err(e),
    }

    if req.path == "/shutdown" {
        match router.write() {
            Ok(mut r) => {
                r.release_pin(&route.session_uuid);
            }
            Err(_) => {
                eprintln!("dagger-lb-rs: router lock poisoned during /shutdown pin release");
            }
        }
    }

    audit.emit(AuditRecord {
        timestamp_unix_s: AuditRecord::now_unix_s(),
        spiffe_id: route.spiffe_id,
        session_uuid: route.session_uuid,
        workspace_identity: route.workspace,
        check_target: route.check_target,
        target_pool: route.decision.pool.as_str().to_string(),
        selected_engine_id: route.decision.engine_id,
        spilled_over: route.decision.spilled_over,
        from_existing_pin: route.decision.from_existing_pin,
        verdict: AuditVerdict::Allow,
        reason: "routed".to_string(),
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflight_guard_enforces_ceiling_and_recovers_on_drop() {
        let counter = Arc::new(AtomicUsize::new(0));
        let g1 = InflightGuard::try_acquire(&counter, 2);
        let g2 = InflightGuard::try_acquire(&counter, 2);
        assert!(g1.is_some());
        assert!(g2.is_some());
        assert!(InflightGuard::try_acquire(&counter, 2).is_none());
        assert_eq!(counter.load(Ordering::SeqCst), 2);

        drop(g1);
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        let g3 = InflightGuard::try_acquire(&counter, 2);
        assert!(g3.is_some());
        assert_eq!(counter.load(Ordering::SeqCst), 2);

        drop(g2);
        drop(g3);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn response_and_request_bounds_are_strictly_positive_and_ordered() {
        assert_eq!(MAX_HEADER_BYTES, 64 * 1024);
        assert_eq!(MAX_GATE_RESPONSE_BYTES, 1024 * 1024);
        assert_eq!(MAX_BODY_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_UPSTREAM_RESPONSE_BYTES, 64 * 1024 * 1024);
        const {
            assert!(MAX_HEADER_BYTES < MAX_GATE_RESPONSE_BYTES);
            assert!(MAX_GATE_RESPONSE_BYTES < MAX_BODY_BYTES);
            assert!(MAX_BODY_BYTES < MAX_UPSTREAM_RESPONSE_BYTES);
        }
    }

    #[test]
    fn read_http_request_rejects_conflicting_content_length_and_te_smuggling() {
        let mut dup_cl = std::io::Cursor::new(
            b"POST /query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
        );
        assert!(read_http_request(&mut dup_cl, &[]).is_err());

        let mut te_cl = std::io::Cursor::new(
            b"POST /query HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
        );
        assert!(read_http_request(&mut te_cl, &[]).is_err());

        let mut te_only = std::io::Cursor::new(
            b"POST /query HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        );
        assert!(read_http_request(&mut te_only, &[]).is_err());

        let mut same_dup_cl = std::io::Cursor::new(
            b"POST /query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
        );
        assert!(read_http_request(&mut same_dup_cl, &[]).is_err());

        let mut bad_hdr = std::io::Cursor::new(
            b"POST /query HTTP/1.1\r\nHost: localhost\r\nMalformedHeaderNoColon\r\n\r\n",
        );
        assert!(read_http_request(&mut bad_hdr, &[]).is_err());
    }

    #[test]
    fn forward_over_stream_preserves_non_utf8_binary_body_verbatim() {
        struct MockUpstream {
            data: Vec<u8>,
            pos: usize,
        }
        impl Read for MockUpstream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let rem = &self.data[self.pos..];
                let n = rem.len().min(buf.len());
                buf[..n].copy_from_slice(&rem[..n]);
                self.pos += n;
                Ok(n)
            }
        }
        impl Write for MockUpstream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let bin_body: &[u8] = &[0x1f, 0x8b, 0xff, 0x00, 0xfe, 0x80, 0xc3];
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            bin_body.len()
        )
        .into_bytes();
        resp.extend_from_slice(bin_body);
        let mut upstream = MockUpstream { data: resp, pos: 0 };
        let mut client_out = std::io::Cursor::new(Vec::<u8>::new());
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/blob".to_string(),
            headers: vec![],
            body: vec![],
        };
        let route = AuthorizedRoute {
            spiffe_id: "spiffe://ckodex.internal/ci/pr/runner".to_string(),
            mtls_authenticated: true,
            session_uuid: "s".to_string(),
            workspace: "w".to_string(),
            check_target: "c".to_string(),
            policy_epoch: "ep".to_string(),
            cache_partition: "part".to_string(),
            decision: RouteDecision {
                engine_id: "eng-1".to_string(),
                pool: EnginePool::IsolatedPrRo,
                cache_read_only: true,
                spilled_over: false,
                from_existing_pin: false,
            },
            target_addr: "127.0.0.1:1234".to_string(),
            gate_receipt: None,
            scope_deadline_ms: None,
        };
        if forward_over_stream(&mut upstream, &mut client_out, &req, &route).is_err() {
            panic!("forward_over_stream failed unexpectedly");
        }
        let client_bytes = client_out.into_inner();
        let sep = client_bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        assert_eq!(&client_bytes[sep + 4..], bin_body);
    }

    #[test]
    fn expired_or_malformed_scope_deadline_fails_closed_with_408() {
        let router = RwLock::new(RendezvousRouter::new(vec![], 8_500, 8_500));
        let audit = crate::audit::MemoryAuditSink::default();
        let gov = ProxyGovernanceConfig::default();

        let bad_headers = vec![
            (
                "x-ckodex-spiffe-id".to_string(),
                "spiffe://ckodex.internal/ci/pr/runner".to_string(),
            ),
            ("x-ckodex-branch-tier".to_string(), "pr".to_string()),
            ("x-ckx-lease-id".to_string(), "lease-expired".to_string()),
            ("x-ckx-lease-deadline-ms".to_string(), "0".to_string()),
        ];
        let res = authorize_and_resolve(
            &bad_headers,
            IdentityAuthMode::PlaintextHeaderOnly,
            &router,
            &audit,
            &gov,
        );
        let err = match res {
            Err(d) => d,
            Ok(_) => panic!("expected 408 deny for zero scope deadline"),
        };
        assert_eq!(err.http_status, "408 Request Timeout");
        assert_eq!(err.grpc_status, "4");

        let malformed_headers = vec![
            (
                "x-ckodex-spiffe-id".to_string(),
                "spiffe://ckodex.internal/ci/pr/runner".to_string(),
            ),
            ("x-ckodex-branch-tier".to_string(), "pr".to_string()),
            (
                "x-ckx-lease-deadline-ms".to_string(),
                "not-a-num".to_string(),
            ),
        ];
        let res2 = authorize_and_resolve(
            &malformed_headers,
            IdentityAuthMode::PlaintextHeaderOnly,
            &router,
            &audit,
            &gov,
        );
        let err2 = match res2 {
            Err(d) => d,
            Ok(_) => panic!("expected 408 deny for malformed scope deadline"),
        };
        assert_eq!(err2.http_status, "408 Request Timeout");
    }
}
