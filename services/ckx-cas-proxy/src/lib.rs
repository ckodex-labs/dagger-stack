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
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libdagger_adapters::{Cnsa2TlsAcceptor, RotatingSvidSource};
use libdagger_domain::sha384_hex;
use serde::{Deserialize, Serialize};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_GATE_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_METADATA_ENTRIES: usize = 16_384;
const MAX_CHUNK_HEADER_BYTES: usize = 4 * 1024;
const MAX_TRAILER_BYTES: usize = 16 * 1024;
const GATE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const ERROR_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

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
                    Ok((mut stream, _)) => {
                        let Some(_guard) = InflightGuard::try_acquire(&inflight, max_inflight)
                        else {
                            if stream.set_nonblocking(false).is_ok()
                                && stream.set_write_timeout(Some(ERROR_WRITE_TIMEOUT)).is_ok()
                            {
                                let body = serde_json::json!({
                                    "error": "cas proxy concurrency ceiling reached"
                                })
                                .to_string();
                                let _ =
                                    write_json(&mut stream, "503 Service Unavailable", &body, &[]);
                            }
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
                            if let Err(err) = stream.set_nonblocking(false) {
                                eprintln!("ckx-cas-proxy: failed to set blocking mode: {err}");
                                return;
                            }
                            if let Err(err) = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT)) {
                                eprintln!("ckx-cas-proxy: failed to set read timeout: {err}");
                                return;
                            }
                            if let Err(err) = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT)) {
                                eprintln!("ckx-cas-proxy: failed to set write timeout: {err}");
                                return;
                            }
                            match acc_opt {
                                None => {
                                    let _ = handle_connection(&mut stream, None, &st);
                                }
                                Some(acc) => match acc.accept(stream) {
                                    Ok(mut tls_stream) => {
                                        let peer_spiffe =
                                            tls_stream.peer_spiffe_id().map(str::to_string);
                                        let Some(spiffe) = peer_spiffe else {
                                            let body = serde_json::json!({
                                                "error": "missing SPIFFE URI SAN in peer certificate"
                                            })
                                            .to_string();
                                            let _ = write_json(
                                                &mut tls_stream,
                                                "403 Forbidden",
                                                &body,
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
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::Interrupted
                                | ErrorKind::ConnectionAborted
                                | ErrorKind::ConnectionReset
                                | ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => {
                        eprintln!("ckx-cas-proxy: fatal accept error: {e}");
                        break;
                    }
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

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take()
            && h.join().is_err()
        {
            eprintln!("ckx-cas-proxy: listener thread panicked during shutdown");
        }
    }

    pub fn shutdown(mut self) {
        self.stop_and_join();
    }
}

impl Drop for CkxCasProxyServer {
    fn drop(&mut self) {
        self.stop_and_join();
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

fn has_ctl_except_tab(s: &str) -> bool {
    s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn has_any_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_security_header(name_low: &str) -> bool {
    matches!(
        name_low,
        "x-spiffe-id"
            | "x-ckodex-policy-epoch"
            | "x-ckodex-trust-epoch"
            | "x-ckx-lease-token"
            | "traceparent"
            | "x-ckodex-capsule-sha384"
            | "x-ckodex-input-sha384"
            | "x-ckodex-runtime-sha384"
    )
}

fn is_valid_sha256_digest(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_percent_strict(input: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding");
            }
            let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                return Err("invalid percent-encoding");
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn is_valid_media_type(s: &str) -> bool {
    let Some((top, sub)) = s.split_once('/') else {
        return false;
    };
    if sub.contains('/') || top.is_empty() || sub.is_empty() || s.contains("..") {
        return false;
    }
    let ok_part = |p: &str| {
        p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
    };
    ok_part(top) && ok_part(sub)
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn normalize_object_path(target: &str) -> Result<String, &'static str> {
    let path = target.split('?').next().unwrap_or(target);
    if !path.starts_with('/') || path.contains("..") || path.contains('\\') || has_any_ctl(path) {
        return Err("invalid or unsafe request path");
    }
    let decoded_bytes = decode_percent_strict(path)?;
    let decoded =
        std::str::from_utf8(&decoded_bytes).map_err(|_| "invalid UTF-8 in request path")?;
    if decoded.contains('\\') || has_any_ctl(decoded) || decoded.contains("..") {
        return Err("encoded traversal or control character rejected in path");
    }
    // Reject any percent-encoded separator (/, \), dot-traversal, or double-encoding of those.
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                return Err("invalid percent-encoding");
            };
            let b = (hi << 4) | lo;
            if b < 0x20 || b == 0x7f || b == b'/' || b == b'\\' || b == b'.' {
                return Err("encoded separator, dot, or control byte rejected in path");
            }
            if b == b'%' {
                return Err("double percent-encoding rejected in path");
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    for seg in path.split('/') {
        if seg == "." || seg == ".." {
            return Err("dot path segment rejected");
        }
        if seg.starts_with("sha256:") && !is_valid_sha256_digest(seg) {
            return Err("invalid sha256 digest in path");
        }
    }
    Ok(path.to_string())
}

fn validate_query_params(target: &str) -> Result<(), &'static str> {
    let Some((_, query)) = target.split_once('?') else {
        return Ok(());
    };
    if query.contains('\\') || has_any_ctl(query) {
        return Err("unsafe character in query string");
    }
    let mut seen_digest = false;
    let mut seen_key = false;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let dec_k_bytes = decode_percent_strict(raw_k)?;
        let dec_k = std::str::from_utf8(&dec_k_bytes).map_err(|_| "invalid UTF-8 in query key")?;
        if has_any_ctl(dec_k) || dec_k.contains('\\') || dec_k.contains('/') || dec_k.contains("..")
        {
            return Err("unsafe query parameter name");
        }
        if raw_v.contains('%') && dec_k != "artifactType" {
            let v_bytes = raw_v.as_bytes();
            let mut i = 0;
            while i < v_bytes.len() {
                if v_bytes[i] == b'%' {
                    let (Some(hi), Some(lo)) = (hex_val(v_bytes[i + 1]), hex_val(v_bytes[i + 2]))
                    else {
                        return Err("invalid percent-encoding in query value");
                    };
                    let b = (hi << 4) | lo;
                    if b < 0x20 || b == 0x7f || b == b'/' || b == b'\\' || b == b'%' {
                        return Err("encoded separator or control byte rejected in query value");
                    }
                    i += 3;
                } else {
                    i += 1;
                }
            }
        }
        let dec_v_bytes = decode_percent_strict(raw_v)?;
        let dec_v =
            std::str::from_utf8(&dec_v_bytes).map_err(|_| "invalid UTF-8 in query value")?;
        if has_any_ctl(dec_v) || dec_v.contains('\\') || dec_v.contains("..") {
            return Err("encoded traversal or control character rejected in query value");
        }
        if dec_k == "digest" {
            if seen_digest {
                return Err("duplicate digest query parameter");
            }
            seen_digest = true;
            if raw_v.contains('%') || !is_valid_sha256_digest(raw_v) {
                return Err("digest query parameter must be sha256:<64 lowercase hex>");
            }
        } else if dec_k == "key" {
            if seen_key {
                return Err("duplicate key query parameter");
            }
            seen_key = true;
            if raw_v.contains('%') {
                return Err("percent-encoding rejected in key query parameter");
            }
            let _ = normalize_object_path(raw_v)?;
        } else if dec_k == "artifactType" && !is_valid_media_type(dec_v) {
            return Err("invalid artifactType media type");
        }
    }
    Ok(())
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

enum ChunkParse {
    Complete(Vec<u8>),
    Incomplete,
    Malformed(&'static str),
}

fn parse_chunked_incremental(raw: &[u8], max_bytes: usize) -> ChunkParse {
    let mut out = Vec::new();
    let mut pos = 0usize;

    loop {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            if raw[pos..].len() > MAX_CHUNK_HEADER_BYTES {
                return ChunkParse::Malformed("chunk size line exceeds bound");
            }
            if raw[pos..]
                .iter()
                .any(|&b| b == b'\n' || b == b'\r' || b == 0)
            {
                return ChunkParse::Malformed("invalid CR/LF/NUL in chunk size line");
            }
            return ChunkParse::Incomplete;
        };
        if rel_crlf > MAX_CHUNK_HEADER_BYTES {
            return ChunkParse::Malformed("chunk size line exceeds bound");
        }
        let Ok(size_line) = std::str::from_utf8(&raw[pos..pos + rel_crlf]) else {
            return ChunkParse::Malformed("invalid UTF-8 in chunk size line");
        };
        let hex_len = size_line.split(';').next().unwrap_or("");
        if hex_len.is_empty() || !hex_len.bytes().all(|b| b.is_ascii_hexdigit()) {
            return ChunkParse::Malformed("non-hex chunk size");
        }
        let Ok(chunk_len) = usize::from_str_radix(hex_len, 16) else {
            return ChunkParse::Malformed("chunk size overflow");
        };
        pos += rel_crlf + 2;

        if chunk_len == 0 {
            let tail = &raw[pos..];
            if tail.len() < 2 {
                return ChunkParse::Incomplete;
            }
            if tail.starts_with(b"\r\n") {
                if tail.len() > 2 {
                    return ChunkParse::Malformed("unexpected trailing bytes after chunked body");
                }
                return ChunkParse::Complete(out);
            }
            if tail.len() > MAX_TRAILER_BYTES {
                return ChunkParse::Malformed("chunked trailers exceed bound");
            }
            let Some(end_idx) = tail.windows(4).position(|w| w == b"\r\n\r\n") else {
                if tail.windows(2).any(|w| w == b"\n\n") {
                    return ChunkParse::Malformed("bare LF in chunked trailers");
                }
                return ChunkParse::Incomplete;
            };
            if end_idx + 4 != tail.len() {
                return ChunkParse::Malformed("unexpected trailing bytes after chunked trailers");
            }
            let Ok(trailer_str) = std::str::from_utf8(&tail[..end_idx]) else {
                return ChunkParse::Malformed("invalid UTF-8 in chunked trailers");
            };
            for line in trailer_str.split("\r\n") {
                let Some((k, v)) = line.split_once(':') else {
                    return ChunkParse::Malformed("malformed chunked trailer line");
                };
                if !is_valid_http_token(k.trim()) || has_ctl_except_tab(v) {
                    return ChunkParse::Malformed("invalid chunked trailer header");
                }
            }
            return ChunkParse::Complete(out);
        }

        if out.len().saturating_add(chunk_len) > max_bytes {
            return ChunkParse::Malformed("decoded chunked body exceeds limit");
        }
        let Some(chunk_end) = pos.checked_add(chunk_len).and_then(|v| v.checked_add(2)) else {
            return ChunkParse::Malformed("chunk length overflow");
        };
        if chunk_end > raw.len() {
            return ChunkParse::Incomplete;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if &raw[pos..pos + 2] != b"\r\n" {
            return ChunkParse::Malformed("missing CRLF after chunk payload");
        }
        pos += 2;
    }
}

fn parse_http_status_line(status_line: &str) -> Result<(u16, String), &'static str> {
    if has_any_ctl(status_line) {
        return Err("control character in HTTP status line");
    }
    let mut parts = status_line.splitn(3, ' ');
    let proto = parts.next().ok_or("missing HTTP protocol")?;
    if proto != "HTTP/1.1" && proto != "HTTP/1.0" {
        return Err("unsupported HTTP protocol version");
    }
    let code_str = parts.next().ok_or("missing HTTP status code")?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid HTTP status code token");
    }
    let code = code_str
        .parse::<u16>()
        .map_err(|_| "invalid HTTP status code")?;
    if !(100..=599).contains(&code) {
        return Err("HTTP status code out of range");
    }
    let reason = parts.next().unwrap_or("");
    let formatted = if reason.is_empty() {
        code.to_string()
    } else {
        format!("{code} {reason}")
    };
    Ok((code, formatted))
}

fn connect_with_timeout(addr: &str, timeout: Duration) -> Result<TcpStream, String> {
    let mut last_err = None;
    let addrs = addr
        .to_socket_addrs()
        .map_err(|e| format!("resolve {addr}: {e}"))?;
    for sock_addr in addrs {
        match TcpStream::connect_timeout(&sock_addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "connect {addr}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no resolved addresses".to_string())
    ))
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
    if has_any_ctl(req_line) {
        return Err(("400 Bad Request", "control character in request line"));
    }
    let mut parts = req_line.split(' ');
    let method = parts
        .next()
        .ok_or(("400 Bad Request", "missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or(("400 Bad Request", "missing request target"))?
        .to_string();
    let version = parts
        .next()
        .ok_or(("400 Bad Request", "missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(("400 Bad Request", "extra tokens in request line"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(("400 Bad Request", "unsupported HTTP version"));
    }
    if !is_valid_http_token(&method) || target.is_empty() || has_crlf_or_nul(&target) {
        return Err(("400 Bad Request", "invalid request line"));
    }

    let mut headers = Vec::new();
    let mut seen_sec_headers = std::collections::BTreeSet::new();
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
        if !is_valid_http_token(key) || has_ctl_except_tab(val) {
            return Err(("400 Bad Request", "invalid HTTP header"));
        }
        let low = key.to_ascii_lowercase();
        if is_security_header(&low) && !seen_sec_headers.insert(low.clone()) {
            return Err(("400 Bad Request", "duplicate security header rejected"));
        }
        if low == "transfer-encoding" {
            if has_te {
                return Err(("400 Bad Request", "duplicate Transfer-Encoding header"));
            }
            if !val.eq_ignore_ascii_case("chunked") {
                return Err((
                    "400 Bad Request",
                    "unsupported Transfer-Encoding; only exact chunked is accepted",
                ));
            }
            has_te = true;
        }
        if low == "content-length" {
            if content_len.is_some() {
                return Err(("400 Bad Request", "duplicate content-length"));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(("400 Bad Request", "invalid content-length"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| ("400 Bad Request", "invalid content-length"))?;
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
        body = loop {
            match parse_chunked_incremental(&body, MAX_BODY_BYTES) {
                ChunkParse::Complete(decoded) => break decoded,
                ChunkParse::Malformed("decoded chunked body exceeds limit") => {
                    return Err(("413 Payload Too Large", "decoded body exceeds 64 MiB"));
                }
                ChunkParse::Malformed(msg) => {
                    return Err(("400 Bad Request", msg));
                }
                ChunkParse::Incomplete => {
                    let n = stream
                        .read(&mut chunk)
                        .map_err(|_| ("400 Bad Request", "chunked body read error"))?;
                    if n == 0 {
                        return Err(("400 Bad Request", "incomplete chunked request body"));
                    }
                    if body.len().saturating_add(n) > MAX_BODY_BYTES + 1024 * 1024 {
                        return Err(("413 Payload Too Large", "chunked body exceeds limit"));
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
            }
        };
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
                return Err(("400 Bad Request", "request body exceeded Content-Length"));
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

fn read_http_response_framed<R: Read>(
    stream: &mut R,
    is_head: bool,
    max_body_bytes: usize,
) -> Result<HttpResponse, String> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("response read head: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF before response headers".to_string());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err("response headers exceeded 64 KiB".to_string());
        }
    }

    let head_str =
        std::str::from_utf8(&raw[..header_end - 4]).map_err(|e| format!("bad head utf8: {e}"))?;
    let mut lines = head_str.split("\r\n");
    let first = lines.next().ok_or("missing response status line")?;
    let (status_code, status_line) = parse_http_status_line(first)?;

    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed response header line".to_string());
        };
        let key = k.trim();
        let val = v.trim();
        if !is_valid_http_token(key) || has_ctl_except_tab(val) {
            return Err("invalid response header".to_string());
        }
        if key.eq_ignore_ascii_case("content-length") {
            if content_len.is_some() {
                return Err("duplicate response content-length".to_string());
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid response content-length".to_string());
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| "invalid response content-length".to_string())?;
            content_len = Some(parsed);
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            if is_chunked {
                return Err("duplicate response transfer-encoding".to_string());
            }
            if !val.eq_ignore_ascii_case("chunked") {
                return Err("unsupported response transfer-encoding".to_string());
            }
            is_chunked = true;
        }
        headers.push((key.to_string(), val.to_string()));
    }

    if is_chunked && content_len.is_some() {
        return Err("ambiguous response Transfer-Encoding with Content-Length".to_string());
    }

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
        body = loop {
            match parse_chunked_incremental(&body, max_body_bytes) {
                ChunkParse::Complete(decoded) => break decoded,
                ChunkParse::Malformed(msg) => {
                    return Err(format!("chunked response decode error: {msg}"));
                }
                ChunkParse::Incomplete => {
                    let n = stream
                        .read(&mut chunk)
                        .map_err(|e| format!("response read chunk: {e}"))?;
                    if n == 0 {
                        return Err("incomplete chunked response body".to_string());
                    }
                    if body.len().saturating_add(n) > max_body_bytes + 1024 * 1024 {
                        return Err("chunked response exceeded maximum bound".to_string());
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
            }
        };
    } else if let Some(want) = content_len {
        if want > max_body_bytes {
            return Err("response content-length exceeded maximum bound".to_string());
        }
        while body.len() < want {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("response read body: {e}"))?;
            if n == 0 {
                return Err(format!(
                    "premature EOF: received {} of {want} bytes",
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
                .map_err(|e| format!("response read eof body: {e}"))?;
            if n == 0 {
                break;
            }
            if body.len().saturating_add(n) > max_body_bytes {
                return Err("response body exceeded maximum bound".to_string());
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

fn consult_gate(gate_addr: &str, req: &GateCasRequest) -> Result<GateCasResponse, String> {
    if has_any_ctl(gate_addr) || gate_addr.trim().is_empty() {
        return Err("invalid gate address".to_string());
    }
    let body = serde_json::to_vec(req).map_err(|e| format!("serialize gate req: {e}"))?;
    let mut stream = connect_with_timeout(gate_addr, GATE_TIMEOUT)?;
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

    let resp = read_http_response_framed(&mut stream, false, MAX_GATE_RESPONSE_BYTES)?;
    if resp.status_code != 200 && resp.status_code != 403 {
        return Err(format!("unexpected gate status '{}'", resp.status_line));
    }
    serde_json::from_slice(&resp.body).map_err(|e| format!("gate json parse: {e}"))
}

fn forward_to_upstream(
    upstream_addr: &str,
    req: &HttpRequest,
    timeout: Duration,
) -> Result<HttpResponse, String> {
    if has_any_ctl(upstream_addr) || upstream_addr.trim().is_empty() {
        return Err("invalid upstream address".to_string());
    }
    if !is_valid_http_token(&req.method) || has_any_ctl(&req.target) {
        return Err("invalid request line for upstream forward".to_string());
    }
    let mut stream = connect_with_timeout(upstream_addr, CONNECT_TIMEOUT.min(timeout))?;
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
            && is_valid_http_token(k)
            && !has_ctl_except_tab(v)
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

    read_http_response_framed(&mut stream, req.method == "HEAD", MAX_BODY_BYTES)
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
            let body = serde_json::json!({ "error": msg }).to_string();
            return write_json(stream, status, &body, &[]);
        }
    };

    let path = match normalize_object_path(&req.target) {
        Ok(p) => p,
        Err(msg) => {
            let body = serde_json::json!({ "error": msg }).to_string();
            return write_json(stream, "400 Bad Request", &body, &[]);
        }
    };
    if let Err(msg) = validate_query_params(&req.target) {
        let body = serde_json::json!({ "error": msg }).to_string();
        return write_json(stream, "400 Bad Request", &body, &[]);
    }

    if req.method == "GET" && path == "/healthz" {
        let tracked = state
            .store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        let body = serde_json::json!({
            "status": "ok",
            "service": "ckx-cas-proxy",
            "active_policy_epoch": state.config.active_policy_epoch,
            "allowed_reads": state.counters.allowed_reads.load(Ordering::Relaxed),
            "allowed_writes": state.counters.allowed_writes.load(Ordering::Relaxed),
            "denied_requests": state.counters.denied_requests.load(Ordering::Relaxed),
            "quarantined_poisoning_attempts": state
                .counters
                .quarantined_poisoning_attempts
                .load(Ordering::Relaxed),
            "tracked_entries": tracked,
        })
        .to_string();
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
            let body = serde_json::json!({
                "error": "X-Spiffe-Id header does not match verified mTLS X.509-SVID"
            })
            .to_string();
            return write_json(
                stream,
                "403 Forbidden",
                &body,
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
            let body = serde_json::json!({ "error": "missing caller SPIFFE identity" }).to_string();
            return write_json(stream, "403 Forbidden", &body, &[]);
        }
    };
    let caller_tier = derive_tier_from_spiffe(&caller_spiffe);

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
            let body = serde_json::json!({
                "error": "only protected-rw may invalidate CAS entries"
            })
            .to_string();
            return write_json(
                stream,
                "403 Forbidden",
                &body,
                &[("X-Ckodex-Cas-Mode", "QUARANTINED")],
            );
        }
        let Some(raw_key) = extract_query_param(&req.target, "key") else {
            let body = serde_json::json!({ "error": "missing key query parameter" }).to_string();
            return write_json(stream, "400 Bad Request", &body, &[]);
        };
        let key = match normalize_object_path(&raw_key) {
            Ok(k) if k.starts_with("/v2/") => k,
            _ => {
                let body = serde_json::json!({ "error": "invalid invalidation key" }).to_string();
                return write_json(stream, "400 Bad Request", &body, &[]);
            }
        };
        let gate_req = GateCasRequest {
            caller_spiffe_id: caller_spiffe,
            caller_tier: caller_tier.to_string(),
            mode: "read-write".to_string(),
            object_key: key.clone(),
            target_capsule_sha384: capsule_sha,
            input_commitments_sha384: input_sha,
            runtime_sha384: runtime_sha,
            current_policy_epoch: policy_epoch,
            current_trust_epoch: trust_epoch,
            now_unix_s: now,
            entry: None,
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
                "error": "CAS invalidation denied by ckodex-gate",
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
        let found = state
            .store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate(&key, "operator invalidation");
        let resp_body = serde_json::json!({
            "invalidated": found,
            "key": key,
            "merkle_root_sha384": gate_resp.merkle_root_sha384,
        })
        .to_string();
        return write_json(
            stream,
            "200 OK",
            &resp_body,
            &[("X-Ckodex-Gate-Receipt-Root", &gate_resp.merkle_root_sha384)],
        );
    }

    if !path.starts_with("/v2/") && path != "/v2" {
        let body =
            serde_json::json!({ "error": "only OCI 1.1 /v2/ CAS routes are served" }).to_string();
        return write_json(stream, "404 Not Found", &body, &[]);
    }

    let cas_mode = match req.method.as_str() {
        "GET" | "HEAD" => "read-only",
        "PUT" | "POST" | "PATCH" | "DELETE" => "read-write",
        _ => {
            let body = serde_json::json!({ "error": "unsupported HTTP method" }).to_string();
            return write_json(stream, "405 Method Not Allowed", &body, &[]);
        }
    };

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
            if req.method == "DELETE" {
                if store_key.contains("/blobs/sha256:") || store_key.contains("/manifests/") {
                    let mut store = state
                        .store
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !store.invalidate(&store_key, "deleted") {
                        store.insert(GateCasEntry {
                            key: store_key,
                            capsule_sha384: capsule_sha,
                            input_commitments_sha384: input_sha,
                            runtime_sha384: runtime_sha,
                            policy_epoch,
                            trust_epoch,
                            trust_tier: "protected-rw".to_string(),
                            state_coherent: false,
                            created_at_unix_s: now,
                            expires_at_unix_s: now,
                            invalidated: true,
                            invalidation_reason: Some("deleted".to_string()),
                        });
                    }
                }
            } else if store_key.contains("/blobs/sha256:") || store_key.contains("/manifests/") {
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

    #[test]
    fn rejects_duplicate_security_headers_and_bad_framing() {
        let dup_spiffe = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Spiffe-Id: spiffe://a\r\nX-Spiffe-Id: spiffe://b\r\n\r\n";
        assert!(read_http_request(&mut std::io::Cursor::new(&dup_spiffe[..])).is_err());

        for hdr in [
            "X-Ckodex-Policy-Epoch",
            "X-Ckodex-Trust-Epoch",
            "x-ckx-lease-token",
            "traceparent",
        ] {
            let raw =
                format!("GET /healthz HTTP/1.1\r\nHost: localhost\r\n{hdr}: a\r\n{hdr}: b\r\n\r\n");
            assert!(
                read_http_request(&mut std::io::Cursor::new(raw.as_bytes())).is_err(),
                "expected duplicate {hdr} rejection"
            );
        }

        let dup_cl = b"POST /v2/ HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        assert!(read_http_request(&mut std::io::Cursor::new(&dup_cl[..])).is_err());

        let signed_cl = b"POST /v2/ HTTP/1.1\r\nHost: localhost\r\nContent-Length: +2\r\n\r\n{}";
        assert!(read_http_request(&mut std::io::Cursor::new(&signed_cl[..])).is_err());

        let multi_te = b"POST /v2/ HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n";
        assert!(read_http_request(&mut std::io::Cursor::new(&multi_te[..])).is_err());

        let incomplete =
            b"POST /v2/ HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nab";
        assert!(read_http_request(&mut std::io::Cursor::new(&incomplete[..])).is_err());

        assert!(matches!(
            parse_chunked_incremental(b"4\r\nab", 1024),
            ChunkParse::Incomplete
        ));
        assert!(matches!(
            parse_chunked_incremental(b"zz\r\n", 1024),
            ChunkParse::Malformed(_)
        ));
        assert!(matches!(
            parse_chunked_incremental(b"0\r\n\r\nextra", 1024),
            ChunkParse::Malformed(_)
        ));
    }

    #[test]
    fn rejects_encoded_traversal_and_invalid_digests() {
        assert!(normalize_object_path("/v2/a/%2e%2e/b").is_err());
        assert!(normalize_object_path("/v2/a%2fb/blobs/x").is_err());
        assert!(normalize_object_path("/v2/a%5cb/blobs/x").is_err());
        assert!(normalize_object_path("/v2/a%00b/blobs/x").is_err());
        assert!(normalize_object_path("/v2/a/blobs/sha256:nothex").is_err());
        assert!(normalize_object_path("/v2/a/blobs/sha256:AAAA").is_err());

        let valid_dig = format!("sha256:{}", "a".repeat(64));
        assert!(normalize_object_path(&format!("/v2/repo/blobs/{valid_dig}")).is_ok());

        assert!(
            validate_query_params(&format!("/v2/repo/blobs/uploads/1?digest={valid_dig}")).is_ok()
        );
        assert!(validate_query_params("/v2/repo/blobs/uploads/1?digest=sha256:abc").is_err());
        assert!(
            validate_query_params(&format!(
                "/v2/repo/blobs/uploads/1?digest={valid_dig}&digest={valid_dig}"
            ))
            .is_err()
        );
        assert!(validate_query_params("/admin/invalidate?key=/v2/a%2fb").is_err());
        assert!(validate_query_params("/admin/invalidate?key=/v2/a/%2e%2e/b").is_err());
        assert!(validate_query_params("/v2/repo?x=%00").is_err());
        assert!(validate_query_params("/v2/repo?x=%5c").is_err());
        assert!(
            validate_query_params(
                "/v2/repo/referrers/x?artifactType=application%2Fvnd.cyclonedx%2Bjson"
            )
            .is_ok()
        );
        assert!(validate_query_params("/v2/repo/referrers/x?artifactType=..%2Fevil").is_err());
    }

    #[test]
    fn parse_http_status_line_rejects_spoofed_tokens() {
        assert!(parse_http_status_line("HTTP/1.1 200 OK").is_ok());
        assert!(parse_http_status_line("HTTP/1.1 403 Forbidden").is_ok());
        assert_eq!(
            parse_http_status_line("HTTP/1.1 500 error 200").unwrap().0,
            500
        );
        assert!(parse_http_status_line("HTTP/1.1 2000 OK").is_err());
        assert!(parse_http_status_line("HTTP/2.0 200 OK").is_err());
        assert!(parse_http_status_line("HTTP/1.1 200\r\n").is_err());
    }
}
