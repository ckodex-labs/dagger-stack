#![forbid(unsafe_code)]
//! Native Rust Local Browser Cockpit Bridge & OTLP/HTTP JSON Trace Collector.
//!
//! Replaces `sdks/wasm-browser/web/bridge.py` with a zero-Python, cross-platform
//! HTTP/1.1 loopback bridge that keeps `DAGGER_SESSION_TOKEN` strictly server-side.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use libdagger_adapters::encode_base64;
use serde_json::{Map, Value, json};

use crate::{CliOutcome, flag_val, has_flag};

pub const MAX_GRAPHQL_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_GRAPHQL_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_TRACE_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_STORED_TRACES: usize = 128;
pub const MAX_CONCURRENT_REQUESTS: usize = 64;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);

const CSP_HEADER: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; object-src 'none'";

#[derive(Debug, Clone)]
pub struct StudioBridgeConfig {
    pub host: String,
    pub port: u16,
    pub allow_non_loopback: bool,
    pub web_dir: PathBuf,
    pub wasm_path: PathBuf,
    pub session_port_override: Option<u16>,
}

impl StudioBridgeConfig {
    #[must_use]
    pub fn default_from_web_dir(web_dir: PathBuf) -> Self {
        let wasm_path = web_dir
            .parent()
            .map(|p| {
                p.join(
                    "kernel/target-wasm/wasm32-unknown-unknown/release/dagger_browser_kernel.wasm",
                )
            })
            .unwrap_or_else(|| PathBuf::from("dagger_browser_kernel.wasm"));
        Self {
            host: "127.0.0.1".to_string(),
            port: 8787,
            allow_non_loopback: false,
            web_dir,
            wasm_path,
            session_port_override: None,
        }
    }
}

/// Strictly permits only `http://127.0.0.1[:port]` and `http://localhost[:port]`.
#[must_use]
pub fn is_allowed_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("http://") else {
        return false;
    };
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return false;
    }
    let host = rest.split(':').next().unwrap_or("");
    let port_ok = match rest.split_once(':') {
        None => true,
        Some((_, p)) => parse_session_port(p).is_some(),
    };
    port_ok && matches!(host, "127.0.0.1" | "localhost")
}

/// Refuses non-loopback bind addresses unless explicitly overridden.
#[must_use]
pub fn validate_bind_host(host: &str, allow_non_loopback: bool) -> bool {
    if allow_non_loopback {
        return true;
    }
    let low = host.trim().to_ascii_lowercase();
    matches!(low.as_str(), "127.0.0.1" | "localhost" | "::1")
}

/// Validates `DAGGER_SESSION_PORT` as a TCP port in `1..=65535`.
#[must_use]
pub fn parse_session_port(raw: &str) -> Option<u16> {
    let s = raw.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = s.parse::<u16>().ok()?;
    if port >= 1 { Some(port) } else { None }
}

fn otlp_attr_map(attrs: &[Value]) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for item in attrs {
        let (Some(key), Some(val)) = (
            item.get("key").and_then(Value::as_str),
            item.get("value").and_then(Value::as_object),
        ) else {
            continue;
        };
        for vkey in ["stringValue", "boolValue", "intValue"] {
            if let Some(v) = val.get(vkey) {
                out.insert(key.to_string(), v.clone());
                break;
            }
        }
    }
    out
}

fn parse_ns_to_ms(val: Option<&Value>) -> u64 {
    let ns: u64 = match val {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.parse::<u64>().unwrap_or(0),
        _ => 0,
    };
    ns / 1_000_000
}

/// Normalizes native `TraceRunSnapshot` or OTLP/HTTP JSON `resourceSpans` into canonical JSON.
pub fn normalize_trace_payload(payload: &Value) -> Result<Value, String> {
    let obj = payload
        .as_object()
        .ok_or_else(|| "top-level JSON must be an object".to_string())?;

    if let (Some(spans), Some(run_id_raw)) = (
        obj.get("spans").and_then(Value::as_array),
        obj.get("run_id").and_then(Value::as_str),
    ) {
        let run_id = run_id_raw.trim();
        if run_id.is_empty() {
            return Err("run_id must be non-empty".to_string());
        }
        let mut out = Map::new();
        out.insert("run_id".to_string(), Value::String(run_id.to_string()));
        out.insert(
            "trace_id".to_string(),
            Value::String(
                obj.get("trace_id")
                    .and_then(Value::as_str)
                    .unwrap_or(run_id)
                    .to_string(),
            ),
        );
        out.insert(
            "workspace".to_string(),
            Value::String(
                obj.get("workspace")
                    .and_then(Value::as_str)
                    .unwrap_or("dagger-stack")
                    .to_string(),
            ),
        );
        out.insert(
            "policy_epoch".to_string(),
            Value::String(
                obj.get("policy_epoch")
                    .and_then(Value::as_str)
                    .unwrap_or("epoch-2026-04")
                    .to_string(),
            ),
        );
        out.insert(
            "trust_epoch".to_string(),
            Value::String(
                obj.get("trust_epoch")
                    .and_then(Value::as_str)
                    .unwrap_or("trust-2026-04")
                    .to_string(),
            ),
        );
        out.insert(
            "evidence_merkle_root_sha384".to_string(),
            obj.get("evidence_merkle_root_sha384")
                .cloned()
                .unwrap_or(Value::Null),
        );
        out.insert("spans".to_string(), Value::Array(spans.clone()));
        return Ok(Value::Object(out));
    }

    let resource_spans = obj
        .get("resourceSpans")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "expected native TraceRunSnapshot or OTLP resourceSpans payload".to_string()
        })?;

    let mut spans_out = Vec::new();
    let mut trace_id = "otlp-trace".to_string();
    let mut policy_epoch = "epoch-2026-04".to_string();
    let mut trust_epoch = "trust-2026-04".to_string();
    let mut evidence_merkle_root = obj
        .get("evidence_merkle_root_sha384")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let zeros_96 = "0".repeat(96);

    for rs in resource_spans {
        let res_attrs = rs
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .and_then(Value::as_array)
            .map(|a| otlp_attr_map(a))
            .unwrap_or_default();
        if let Some(pe) = res_attrs.get("ckodex.policy_epoch").and_then(Value::as_str) {
            policy_epoch = pe.to_string();
        }
        if let Some(te) = res_attrs.get("ckodex.trust_epoch").and_then(Value::as_str) {
            trust_epoch = te.to_string();
        }
        if evidence_merkle_root.is_none()
            && let Some(mr) = res_attrs
                .get("ckodex.evidence_merkle_root_sha384")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            evidence_merkle_root = Some(mr.to_string());
        }
        let Some(scope_spans) = rs.get("scopeSpans").and_then(Value::as_array) else {
            continue;
        };
        for ss in scope_spans {
            let Some(sp_list) = ss.get("spans").and_then(Value::as_array) else {
                continue;
            };
            for sp in sp_list {
                let attrs = sp
                    .get("attributes")
                    .and_then(Value::as_array)
                    .map(|a| otlp_attr_map(a))
                    .unwrap_or_default();
                if let Some(tid) = sp.get("traceId").and_then(Value::as_str)
                    && !tid.is_empty()
                {
                    trace_id = tid.to_string();
                }
                let start_ms = parse_ns_to_ms(sp.get("startTimeUnixNano"));
                let end_ms = parse_ns_to_ms(sp.get("endTimeUnixNano")).max(start_ms);
                let status_code = sp
                    .get("status")
                    .and_then(|s| s.get("code"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let status_ok = status_code != 2;
                let status_msg = sp
                    .get("status")
                    .and_then(|s| s.get("message"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if let Some(pe) = attrs.get("ckodex.policy_epoch").and_then(Value::as_str) {
                    policy_epoch = pe.to_string();
                }
                if let Some(te) = attrs.get("ckodex.trust_epoch").and_then(Value::as_str) {
                    trust_epoch = te.to_string();
                }
                if evidence_merkle_root.is_none()
                    && let Some(mr) = attrs
                        .get("ckodex.evidence_merkle_root_sha384")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                {
                    evidence_merkle_root = Some(mr.to_string());
                }
                let cached = attrs
                    .get("dagger.cached")
                    .or_else(|| attrs.get("cached"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let parent = sp
                    .get("parentSpanId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(|s| Value::String(s.to_string()))
                    .unwrap_or(Value::Null);
                let span_id = sp
                    .get("spanId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("span-{}", spans_out.len()));

                let merkle_leaf_index = attrs
                    .get("ckx.scope.merkle_leaf_index")
                    .or_else(|| attrs.get("ckodex.merkle_leaf_index"))
                    .and_then(|v| match v {
                        Value::Number(n) => n.as_u64(),
                        Value::String(s) => s.parse::<u64>().ok(),
                        _ => None,
                    });

                let mut leased_scope_map = Map::new();
                for (attr_key, out_key) in [
                    ("ckx.scope.lease_id", "lease_id"),
                    ("ckx.scope.urn", "scope_urn"),
                    ("ckx.scope.parent_urn", "parent_urn"),
                    ("ckx.scope.kind", "kind"),
                    ("ckx.scope.phase", "phase"),
                    ("ckx.scope.truth_channel", "truth_channel"),
                    ("ckx.scope.invariant", "invariant"),
                    ("ckx.scope.deadline_remaining_ms", "deadline_remaining_ms"),
                    ("ckx.scope.budget_steps_remaining", "budget_steps_remaining"),
                    ("ckx.scope.first_cause", "first_cause"),
                    ("ckx.scope.effective_cause", "effective_cause"),
                    ("ckx.scope.cancel_level", "cancel_level"),
                    ("ckx.scope.receipt_kind", "receipt_kind"),
                    ("ckx.scope.receipt_sha384", "receipt_sha384"),
                ] {
                    if let Some(v) = attrs.get(attr_key) {
                        leased_scope_map.insert(out_key.to_string(), v.clone());
                    }
                }

                let mut span_obj = json!({
                    "span_id": span_id,
                    "parent_span_id": parent,
                    "operation": sp.get("name").and_then(Value::as_str).unwrap_or("unknown"),
                    "vertex_digest_sha384": attrs.get("ckodex.vertex_sha384").and_then(Value::as_str).unwrap_or(&zeros_96),
                    "input_digest_sha384": attrs.get("ckodex.input_sha384").and_then(Value::as_str).unwrap_or(&zeros_96),
                    "policy_epoch": policy_epoch,
                    "trust_epoch": trust_epoch,
                    "trust_tier": attrs.get("ckodex.trust_tier").and_then(Value::as_str).unwrap_or("protected-rw"),
                    "cached": cached,
                    "start_ms": start_ms,
                    "end_ms": end_ms,
                    "status_ok": status_ok,
                });
                if let Some(map_mut) = span_obj.as_object_mut() {
                    if let Some(msg) = status_msg {
                        map_mut.insert("error_summary".to_string(), Value::String(msg));
                    }
                    if let Some(idx) = merkle_leaf_index {
                        map_mut.insert("merkle_leaf_index".to_string(), json!(idx));
                    }
                    if !leased_scope_map.is_empty() {
                        map_mut.insert("leased_scope".to_string(), Value::Object(leased_scope_map));
                    }
                }
                spans_out.push(span_obj);
            }
        }
    }

    if spans_out.is_empty() {
        return Err("OTLP payload contained no spans".to_string());
    }
    let prefix: String = trace_id.chars().take(16).collect();
    let run_id = obj
        .get("run_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("otlp-{prefix}"));

    Ok(json!({
        "run_id": run_id,
        "trace_id": trace_id,
        "workspace": obj.get("workspace").and_then(Value::as_str).unwrap_or("dagger-stack"),
        "policy_epoch": policy_epoch,
        "trust_epoch": trust_epoch,
        "evidence_merkle_root_sha384": evidence_merkle_root.map(Value::String).unwrap_or(Value::Null),
        "spans": spans_out,
    }))
}

#[derive(Default)]
struct TraceStore {
    entries: BTreeMap<String, Value>,
    order: VecDeque<String>,
}

impl TraceStore {
    fn insert(&mut self, run: Value) {
        let Some(run_id) = run
            .get("run_id")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return;
        };
        if !self.entries.contains_key(&run_id) {
            if self.order.len() >= MAX_STORED_TRACES
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
            self.order.push_back(run_id.clone());
        }
        self.entries.insert(run_id, run);
    }

    fn list_summaries(&self) -> Vec<Value> {
        self.order
            .iter()
            .filter_map(|k| self.entries.get(k))
            .map(|r| {
                let spans = r.get("spans").and_then(Value::as_array);
                let span_count = spans.map_or(0, Vec::len);
                let cancelled_span_count = spans.map_or(0, |list| {
                    list.iter()
                        .filter(|sp| sp.get("status_ok").and_then(Value::as_bool) == Some(false))
                        .count()
                });
                let quarantined = spans.is_some_and(|list| {
                    list.iter().any(|sp| {
                        sp.pointer("/leased_scope/effective_cause")
                            .and_then(Value::as_str)
                            .is_some_and(|c| c.starts_with("quarantine"))
                            || sp
                                .get("error_summary")
                                .and_then(Value::as_str)
                                .is_some_and(|s| s.to_ascii_lowercase().contains("quarantine"))
                    })
                });
                json!({
                    "run_id": r.get("run_id").cloned().unwrap_or(Value::Null),
                    "trace_id": r.get("trace_id").cloned().unwrap_or(Value::Null),
                    "workspace": r.get("workspace").cloned().unwrap_or(Value::Null),
                    "policy_epoch": r.get("policy_epoch").cloned().unwrap_or(Value::Null),
                    "evidence_merkle_root_sha384": r.get("evidence_merkle_root_sha384").cloned().unwrap_or(Value::Null),
                    "span_count": span_count,
                    "cancelled_span_count": cancelled_span_count,
                    "quarantined": quarantined,
                })
            })
            .collect()
    }

    fn get(&self, run_id: &str) -> Option<Value> {
        self.entries.get(run_id).cloned()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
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

struct BridgeState {
    web_dir: PathBuf,
    wasm_path: PathBuf,
    session_port_override: Option<u16>,
    traces: Mutex<TraceStore>,
}

pub struct StudioBridgeServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl StudioBridgeServer {
    pub fn start(cfg: StudioBridgeConfig) -> Result<Self, String> {
        if !validate_bind_host(&cfg.host, cfg.allow_non_loopback) {
            return Err(format!(
                "refusing non-loopback bind host '{}' without --allow-non-loopback",
                cfg.host
            ));
        }
        let bind_host = if cfg.host.eq_ignore_ascii_case("localhost") {
            "127.0.0.1".to_string()
        } else if cfg.host.contains(':') && !cfg.host.starts_with('[') {
            format!("[{}]", cfg.host)
        } else {
            cfg.host.clone()
        };
        let listener = TcpListener::bind(format!("{bind_host}:{}", cfg.port))
            .map_err(|e| format!("failed to bind studio bridge: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to configure nonblocking listener: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("failed to read listener addr: {e}"))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let inflight = Arc::new(AtomicUsize::new(0));
        let state = Arc::new(BridgeState {
            web_dir: cfg.web_dir,
            wasm_path: cfg.wasm_path,
            session_port_override: cfg.session_port_override,
            traces: Mutex::new(TraceStore::default()),
        });

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let Some(guard) =
                            InflightGuard::try_acquire(&inflight, MAX_CONCURRENT_REQUESTS)
                        else {
                            let body = r#"{"error":"bridge concurrency ceiling reached"}"#;
                            let _ = write_response(
                                &mut stream,
                                503,
                                "Service Unavailable",
                                "application/json",
                                body.as_bytes(),
                                "",
                            );
                            continue;
                        };
                        let st = Arc::clone(&state);
                        thread::spawn(move || {
                            let _g = guard;
                            handle_connection(&mut stream, &st);
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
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

impl Drop for StudioBridgeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn write_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    origin: &str,
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: {CSP_HEADER}\r\n"
    );
    if is_allowed_origin(origin) {
        head.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\n\
             Access-Control-Allow-Headers: Content-Type, X-Ckodex-Studio\r\n\
             Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        ));
    }
    if code != 204 {
        head.push_str(&format!(
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    head.push_str("Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() && code != 204 {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn send_json(stream: &mut TcpStream, code: u16, reason: &str, val: &Value, origin: &str) {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    let _ = write_response(stream, code, reason, "application/json", &body, origin);
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((h << 4) | l) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct ParsedRequestHead {
    method: String,
    raw_path: String,
    headers: BTreeMap<String, String>,
    content_length: usize,
    pre_body: Vec<u8>,
}

fn read_headers(stream: &mut TcpStream) -> Result<ParsedRequestHead, &'static str> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut buf).map_err(|_| "read error")?;
        if n == 0 {
            return Err("unexpected EOF");
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err("headers too large");
        }
    };
    let head_str = std::str::from_utf8(&raw[..head_end - 4]).map_err(|_| "invalid utf-8")?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or("missing request line")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_string();
    let raw_path = parts.next().ok_or("missing path")?.to_string();
    if method.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
        || raw_path.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
    {
        return Err("invalid request line");
    }
    let mut headers = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut has_te = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed header line");
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty()
            || key.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
            || val.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
        {
            return Err("invalid header");
        }
        if key.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        }
        if key.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid content-length");
            }
            let parsed = val.parse::<usize>().map_err(|_| "invalid content-length")?;
            if content_length.is_some() {
                return Err("duplicate content-length");
            }
            content_length = Some(parsed);
        }
        headers.insert(key.to_ascii_lowercase(), val.to_string());
    }
    if has_te {
        return Err("transfer-encoding not supported");
    }
    Ok(ParsedRequestHead {
        method,
        raw_path,
        headers,
        content_length: content_length.unwrap_or(0),
        pre_body: raw[head_end..].to_vec(),
    })
}

fn read_exact_body(
    stream: &mut TcpStream,
    pre: Vec<u8>,
    cl: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut body = pre;
    let mut buf = [0u8; 8192];
    while body.len() < cl {
        let n = stream.read(&mut buf).map_err(|_| "body read error")?;
        if n == 0 {
            return Err("unexpected EOF in request body");
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(cl);
    Ok(body)
}

fn forward_graphql(
    port: u16,
    body: &[u8],
) -> Result<(u16, Vec<u8>), (u16, &'static str, &'static str)> {
    let token = std::env::var("DAGGER_SESSION_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string();
    if token.is_empty() {
        return Err((
            401,
            "Unauthorized",
            "DAGGER_SESSION_TOKEN is required and must be non-empty",
        ));
    }
    let auth_b64 = encode_base64(format!("{token}:").as_bytes());
    let addr = format!("127.0.0.1:{port}");
    let mut upstream = TcpStream::connect(&addr)
        .map_err(|_| (502, "Bad Gateway", "upstream dagger session unreachable"))?;
    let _ = upstream.set_read_timeout(Some(UPSTREAM_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(UPSTREAM_TIMEOUT));

    let req = format!(
        "POST /query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAuthorization: Basic {auth_b64}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    upstream
        .write_all(req.as_bytes())
        .and_then(|()| upstream.write_all(body))
        .and_then(|()| upstream.flush())
        .map_err(|_| (502, "Bad Gateway", "upstream dagger session write failed"))?;

    let mut raw = Vec::new();
    match upstream
        .take((MAX_GRAPHQL_RESPONSE_BYTES + 1024 * 1024) as u64)
        .read_to_end(&mut raw)
    {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
            return Err((504, "Gateway Timeout", "upstream dagger session timed out"));
        }
        Err(_) => return Err((502, "Bad Gateway", "upstream dagger session read failed")),
    }
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err((502, "Bad Gateway", "malformed upstream response"));
    };
    let head = String::from_utf8_lossy(&raw[..pos]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);
    let resp_body = raw[pos + 4..].to_vec();
    if resp_body.len() > MAX_GRAPHQL_RESPONSE_BYTES {
        return Err((
            502,
            "Bad Gateway",
            "upstream response exceeds MAX_GRAPHQL_RESPONSE_BYTES",
        ));
    }
    Ok((status, resp_body))
}

fn is_loopback_host_value(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h == "127.0.0.1" || h == "localhost" {
        return true;
    }
    let Some((name, port)) = h.rsplit_once(':') else {
        return false;
    };
    (name == "127.0.0.1" || name == "localhost") && port.parse::<u16>().is_ok()
}

fn is_loopback_origin(origin: &str) -> bool {
    if origin.is_empty() {
        return true;
    }
    let o = origin.trim().to_ascii_lowercase();
    o.strip_prefix("http://")
        .is_some_and(is_loopback_host_value)
}

fn validate_studio_request(
    method: &str,
    headers: &std::collections::BTreeMap<String, String>,
) -> Result<(), &'static str> {
    let Some(host) = headers.get("host") else {
        return Err("missing Host header");
    };
    if !is_loopback_host_value(host) {
        return Err("non-loopback Host header rejected (DNS rebinding guard)");
    }
    if let Some(sfs) = headers.get("sec-fetch-site") {
        let v = sfs.trim().to_ascii_lowercase();
        if v != "same-origin" && v != "none" {
            return Err("cross-site Sec-Fetch-Site rejected");
        }
    }
    if let Some(origin) = headers.get("origin")
        && !is_loopback_origin(origin)
    {
        return Err("cross-origin Origin header rejected");
    }
    if method == "POST" {
        let has_hdr = headers
            .get("x-ckodex-studio")
            .is_some_and(|v| v.trim() == "1");
        if !has_hdr {
            return Err("missing X-Ckodex-Studio: 1 CSRF guard header");
        }
        let ct_ok = headers.get("content-type").is_some_and(|v| {
            v.trim()
                .to_ascii_lowercase()
                .starts_with("application/json")
        });
        if !ct_ok {
            return Err("POST requires Content-Type: application/json");
        }
    }
    Ok(())
}

fn handle_connection(stream: &mut TcpStream, state: &BridgeState) {
    let Ok(ParsedRequestHead {
        method,
        raw_path,
        headers,
        content_length,
        pre_body,
    }) = read_headers(stream)
    else {
        send_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "bad request"}),
            "",
        );
        return;
    };
    if let Err(reason) = validate_studio_request(&method, &headers) {
        send_json(stream, 403, "Forbidden", &json!({"error": reason}), "");
        return;
    }
    let origin = headers
        .get("origin")
        .map(String::as_str)
        .filter(|o| is_loopback_origin(o))
        .unwrap_or("");
    let path = raw_path.split('?').next().unwrap_or(&raw_path);

    if method == "OPTIONS" {
        let _ = write_response(stream, 204, "No Content", "text/plain", &[], origin);
        return;
    }

    if method == "GET" {
        if path == "/healthz" {
            let stored = state
                .traces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len();
            let session_ok = std::env::var("DAGGER_SESSION_PORT")
                .ok()
                .and_then(|v| parse_session_port(&v))
                .is_some();
            send_json(
                stream,
                200,
                "OK",
                &json!({
                    "status": "ok",
                    "session_configured": session_ok,
                    "wasm_exists": state.wasm_path.is_file(),
                    "stored_traces": stored,
                }),
                origin,
            );
            return;
        }
        if path == "/v1/traces" {
            let items = state
                .traces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .list_summaries();
            send_json(
                stream,
                200,
                "OK",
                &json!({ "count": items.len(), "traces": items }),
                origin,
            );
            return;
        }
        if let Some(raw_id) = path.strip_prefix("/v1/traces/") {
            let run_id = percent_decode(raw_id);
            let found = state
                .traces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&run_id);
            match found {
                Some(v) => send_json(stream, 200, "OK", &v, origin),
                None => send_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": "trace run_id not found"}),
                    origin,
                ),
            }
            return;
        }
        let (target, ctype): (PathBuf, &str) = match path {
            "/" => (state.web_dir.join("index.html"), "text/html; charset=utf-8"),
            "/dagger-wasm.mjs" => (
                state.web_dir.join("dagger-wasm.mjs"),
                "application/javascript; charset=utf-8",
            ),
            "/cockpit.mjs" => (
                state.web_dir.join("cockpit.mjs"),
                "application/javascript; charset=utf-8",
            ),
            "/dagger_browser_kernel.wasm" => (state.wasm_path.clone(), "application/wasm"),
            _ => {
                send_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": "not found"}),
                    origin,
                );
                return;
            }
        };
        match fs::read(&target) {
            Ok(data) => {
                let _ = write_response(stream, 200, "OK", ctype, &data, origin);
            }
            Err(_) => {
                send_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": "missing asset"}),
                    origin,
                );
            }
        }
        return;
    }

    if method == "POST" {
        let cl = content_length;

        if path == "/v1/traces" {
            if cl > MAX_TRACE_BODY_BYTES {
                send_json(
                    stream,
                    413,
                    "Payload Too Large",
                    &json!({"error": "trace payload exceeds MAX_TRACE_BODY_BYTES"}),
                    origin,
                );
                return;
            }
            let Ok(raw_body) = read_exact_body(stream, pre_body, cl) else {
                send_json(
                    stream,
                    400,
                    "Bad Request",
                    &json!({"error": "failed reading trace body"}),
                    origin,
                );
                return;
            };
            let parsed: Value = match serde_json::from_slice(&raw_body) {
                Ok(v) => v,
                Err(e) => {
                    send_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"error": format!("invalid trace payload: {e}")}),
                        origin,
                    );
                    return;
                }
            };
            let normalized = match normalize_trace_payload(&parsed) {
                Ok(v) => v,
                Err(e) => {
                    send_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"error": format!("invalid trace payload: {e}")}),
                        origin,
                    );
                    return;
                }
            };
            let run_id = normalized.get("run_id").cloned().unwrap_or(Value::Null);
            let trace_id = normalized.get("trace_id").cloned().unwrap_or(Value::Null);
            let span_count = normalized
                .get("spans")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            state
                .traces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(normalized);
            send_json(
                stream,
                201,
                "Created",
                &json!({
                    "status": "ingested",
                    "run_id": run_id,
                    "trace_id": trace_id,
                    "span_count": span_count,
                }),
                origin,
            );
            return;
        }

        if path == "/graphql" {
            if cl > MAX_GRAPHQL_BODY_BYTES {
                send_json(
                    stream,
                    413,
                    "Payload Too Large",
                    &json!({"error": "request body exceeds MAX_GRAPHQL_BODY_BYTES"}),
                    origin,
                );
                return;
            }
            let Some(port) = state.session_port_override.or_else(|| {
                std::env::var("DAGGER_SESSION_PORT")
                    .ok()
                    .and_then(|v| parse_session_port(&v))
            }) else {
                send_json(
                    stream,
                    503,
                    "Service Unavailable",
                    &json!({"error": "DAGGER_SESSION_PORT not set or invalid; launch via dagger api with-session"}),
                    origin,
                );
                return;
            };
            let Ok(body) = read_exact_body(stream, pre_body, cl) else {
                send_json(
                    stream,
                    400,
                    "Bad Request",
                    &json!({"error": "failed reading GraphQL body"}),
                    origin,
                );
                return;
            };
            match forward_graphql(port, &body) {
                Ok((code, resp)) => {
                    let reason = if (200..300).contains(&code) {
                        "OK"
                    } else {
                        "Upstream"
                    };
                    let _ = write_response(stream, code, reason, "application/json", &resp, origin);
                }
                Err((code, reason, msg)) => {
                    send_json(stream, code, reason, &json!({"error": msg}), origin);
                }
            }
            return;
        }
    }

    send_json(
        stream,
        404,
        "Not Found",
        &json!({"error": "not found"}),
        origin,
    );
}

fn default_web_dir() -> PathBuf {
    let rel = Path::new("sdks/wasm-browser/web");
    if rel.is_dir() {
        return rel.to_path_buf();
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sdks/wasm-browser/web")
}

pub fn cmd_studio(args: &[String]) -> CliOutcome {
    if has_flag(args, "--help") || has_flag(args, "-h") {
        return CliOutcome::ok(
            "Usage: ckx-dagger studio [OPTIONS]\n\n\
             Options:\n\
               --host <ADDR>           Bind address (default: 127.0.0.1)\n\
               --port <PORT>           Listen port (default: 8787; 0 for ephemeral)\n\
               --allow-non-loopback    Allow binding to non-loopback interfaces\n\
               --print-port            Print BRIDGE_PORT=<port> on startup\n\
               --web-dir <DIR>         Path to WASM cockpit static web directory\n\
               --wasm-path <FILE>      Path to dagger_browser_kernel.wasm\n\
               -h, --help              Print help\n"
                .to_string(),
        );
    }
    if let Err(err) = crate::validate_allowed_flags(
        args,
        &["--host", "--port", "--web-dir", "--wasm-path"],
        &["--print-port", "--allow-non-loopback"],
    ) {
        return CliOutcome::usage_err(format!("ckx-dagger studio: {err}\n"));
    }
    let host = flag_val(args, "--host").unwrap_or_else(|| "127.0.0.1".to_string());
    let port: u16 = match flag_val(args, "--port") {
        Some(p) => match p.parse::<u16>() {
            Ok(v) => v,
            Err(e) => return CliOutcome::usage_err(format!("invalid --port '{p}': {e}\n")),
        },
        None => 8787,
    };
    let allow_non_loopback = has_flag(args, "--allow-non-loopback");
    let print_port = has_flag(args, "--print-port");
    let web_dir = flag_val(args, "--web-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_web_dir);
    let mut cfg = StudioBridgeConfig::default_from_web_dir(web_dir);
    cfg.host = host.clone();
    cfg.port = port;
    cfg.allow_non_loopback = allow_non_loopback;
    if let Some(wp) = flag_val(args, "--wasm-path") {
        cfg.wasm_path = PathBuf::from(wp);
    }

    let srv = match StudioBridgeServer::start(cfg) {
        Ok(s) => s,
        Err(e) => return CliOutcome::usage_err(format!("{e}\n")),
    };
    let actual_port = srv.local_addr().port();
    if print_port {
        println!("BRIDGE_PORT={actual_port}");
    } else {
        println!("CKODEX Dagger WASM Cockpit listening on http://{host}:{actual_port}/");
    }
    let _ = std::io::stdout().flush();

    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod studio_security_tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn validate_studio_request_blocks_dns_rebinding_cross_origin_and_csrf() {
        let mut bad_host = BTreeMap::new();
        bad_host.insert("host".to_string(), "attacker.example:8787".to_string());
        bad_host.insert("x-ckodex-studio".to_string(), "1".to_string());
        bad_host.insert("content-type".to_string(), "application/json".to_string());
        assert!(validate_studio_request("POST", &bad_host).is_err());

        let mut bad_origin = BTreeMap::new();
        bad_origin.insert("host".to_string(), "127.0.0.1:8787".to_string());
        bad_origin.insert("origin".to_string(), "https://evil.example".to_string());
        bad_origin.insert("x-ckodex-studio".to_string(), "1".to_string());
        bad_origin.insert("content-type".to_string(), "application/json".to_string());
        assert!(validate_studio_request("POST", &bad_origin).is_err());

        let mut missing_csrf = BTreeMap::new();
        missing_csrf.insert("host".to_string(), "127.0.0.1:8787".to_string());
        missing_csrf.insert("content-type".to_string(), "application/json".to_string());
        assert!(validate_studio_request("POST", &missing_csrf).is_err());

        let mut valid = BTreeMap::new();
        valid.insert("host".to_string(), "127.0.0.1:8787".to_string());
        valid.insert("origin".to_string(), "http://127.0.0.1:8787".to_string());
        valid.insert("x-ckodex-studio".to_string(), "1".to_string());
        valid.insert("content-type".to_string(), "application/json".to_string());
        assert!(validate_studio_request("POST", &valid).is_ok());
    }
}
