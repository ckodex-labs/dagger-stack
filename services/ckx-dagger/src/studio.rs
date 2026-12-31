#![forbid(unsafe_code)]
//! Native Rust Local Browser Cockpit Bridge & OTLP/HTTP JSON Trace Collector.
//!
//! Replaces `sdks/wasm-browser/web/bridge.py` with a zero-Python, cross-platform
//! HTTP/1.1 loopback bridge that keeps `DAGGER_SESSION_TOKEN` strictly server-side.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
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
const MAX_STATIC_ASSET_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHUNK_HEADER_BYTES: usize = 4 * 1024;
const MAX_TRAILER_BYTES: usize = 16 * 1024;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);
const ERROR_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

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

fn format_url_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]")
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn has_any_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn has_ctl_except_tab(s: &str) -> bool {
    s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

pub(crate) fn is_valid_http_token(s: &str) -> bool {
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

fn split_host_and_port(host: &str) -> Option<(String, Option<u16>)> {
    let h = host.trim();
    if h.is_empty()
        || h.contains('/')
        || h.contains('?')
        || h.contains('#')
        || h.contains('@')
        || h.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    if let Some(rest) = h.strip_prefix('[') {
        let (addr_part, after) = rest.split_once(']')?;
        if addr_part.is_empty() || addr_part.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let port = if after.is_empty() {
            None
        } else {
            let p_str = after.strip_prefix(':')?;
            Some(parse_session_port(p_str)?)
        };
        return Some((format!("[{}]", addr_part.to_ascii_lowercase()), port));
    }
    if let Some((name, p_str)) = h.split_once(':') {
        if name.is_empty() || p_str.contains(':') {
            return None;
        }
        let port = parse_session_port(p_str)?;
        return Some((name.to_ascii_lowercase(), Some(port)));
    }
    Some((h.to_ascii_lowercase(), None))
}

fn is_loopback_host_value(host: &str) -> bool {
    let Some((name, _port)) = split_host_and_port(host) else {
        return false;
    };
    matches!(name.as_str(), "127.0.0.1" | "localhost" | "[::1]")
}

/// Strictly permits only `http://127.0.0.1[:port]`, `http://localhost[:port]`, and `http://[::1][:port]`.
#[must_use]
pub fn is_allowed_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("http://") {
        return false;
    }
    let rest = &trimmed[7..];
    is_loopback_host_value(rest)
}

/// Refuses non-loopback bind addresses unless explicitly overridden.
#[must_use]
pub fn validate_bind_host(host: &str, allow_non_loopback: bool) -> bool {
    if allow_non_loopback {
        return !host.trim().is_empty() && !has_any_ctl(host);
    }
    let low = host.trim().to_ascii_lowercase();
    matches!(low.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]")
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
        for (idx, sp) in spans.iter().enumerate() {
            let Some(sp_obj) = sp.as_object() else {
                return Err(format!("native span[{idx}] must be a JSON object"));
            };
            let span_id_ok = sp_obj
                .get("span_id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if !span_id_ok {
                return Err(format!("native span[{idx}] missing non-empty span_id"));
            }
            let op_ok = sp_obj
                .get("operation")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if !op_ok {
                return Err(format!("native span[{idx}] missing non-empty operation"));
            }
            let start_ms = match sp_obj.get("start_ms") {
                Some(v) => Some(
                    v.as_u64()
                        .ok_or_else(|| format!("native span[{idx}].start_ms must be u64"))?,
                ),
                None => None,
            };
            let end_ms = match sp_obj.get("end_ms") {
                Some(v) => Some(
                    v.as_u64()
                        .ok_or_else(|| format!("native span[{idx}].end_ms must be u64"))?,
                ),
                None => None,
            };
            if let (Some(s), Some(e)) = (start_ms, end_ms)
                && e < s
            {
                return Err(format!("native span[{idx}] has end_ms < start_ms"));
            }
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
    let default_policy_epoch = obj
        .get("policy_epoch")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    let default_trust_epoch = obj
        .get("trust_epoch")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    let mut first_rs_policy_epoch: Option<String> = None;
    let mut first_rs_trust_epoch: Option<String> = None;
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
        let rs_policy_epoch = res_attrs
            .get("ckodex.policy_epoch")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| default_policy_epoch.clone())
            .unwrap_or_else(|| "epoch-2026-04".to_string());
        let rs_trust_epoch = res_attrs
            .get("ckodex.trust_epoch")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| default_trust_epoch.clone())
            .unwrap_or_else(|| "trust-2026-04".to_string());
        if first_rs_policy_epoch.is_none() {
            first_rs_policy_epoch = Some(rs_policy_epoch.clone());
        }
        if first_rs_trust_epoch.is_none() {
            first_rs_trust_epoch = Some(rs_trust_epoch.clone());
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
                let sp_policy_epoch = attrs
                    .get("ckodex.policy_epoch")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| rs_policy_epoch.clone());
                let sp_trust_epoch = attrs
                    .get("ckodex.trust_epoch")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| rs_trust_epoch.clone());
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
                    "policy_epoch": sp_policy_epoch,
                    "trust_epoch": sp_trust_epoch,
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
    let policy_epoch = default_policy_epoch
        .or(first_rs_policy_epoch)
        .unwrap_or_else(|| "epoch-2026-04".to_string());
    let trust_epoch = default_trust_epoch
        .or(first_rs_trust_epoch)
        .unwrap_or_else(|| "trust-2026-04".to_string());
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
    bound_origin: String,
    configured_host: String,
    bound_ip: IpAddr,
    allow_non_loopback: bool,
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
        let configured_host = cfg.host.trim().to_ascii_lowercase();
        let bind_host = if configured_host == "localhost" {
            "127.0.0.1".to_string()
        } else {
            format_url_host(&cfg.host)
        };
        let listener = TcpListener::bind(format!("{bind_host}:{}", cfg.port))
            .map_err(|e| format!("failed to bind studio bridge: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to configure nonblocking listener: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("failed to read listener addr: {e}"))?;
        let bound_origin = if configured_host == "localhost" {
            format!("http://localhost:{}", addr.port())
        } else {
            format!(
                "http://{}:{}",
                format_url_host(&addr.ip().to_string()),
                addr.port()
            )
        };

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let inflight = Arc::new(AtomicUsize::new(0));
        let state = Arc::new(BridgeState {
            web_dir: cfg.web_dir,
            wasm_path: cfg.wasm_path,
            session_port_override: cfg.session_port_override,
            bound_origin,
            configured_host,
            bound_ip: addr.ip(),
            allow_non_loopback: cfg.allow_non_loopback,
            traces: Mutex::new(TraceStore::default()),
        });

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let Some(guard) =
                            InflightGuard::try_acquire(&inflight, MAX_CONCURRENT_REQUESTS)
                        else {
                            if stream.set_nonblocking(false).is_ok()
                                && stream.set_write_timeout(Some(ERROR_WRITE_TIMEOUT)).is_ok()
                            {
                                let body = json!({
                                    "error": "bridge concurrency ceiling reached"
                                })
                                .to_string();
                                let _ = write_response(
                                    &mut stream,
                                    503,
                                    "Service Unavailable",
                                    "application/json",
                                    body.as_bytes(),
                                    None,
                                );
                            }
                            continue;
                        };
                        let st = Arc::clone(&state);
                        thread::spawn(move || {
                            let _g = guard;
                            if let Err(err) = stream.set_nonblocking(false) {
                                eprintln!("ckx-dagger studio: failed to set blocking mode: {err}");
                                return;
                            }
                            if let Err(err) = stream.set_read_timeout(Some(Duration::from_secs(10)))
                            {
                                eprintln!("ckx-dagger studio: failed to set read timeout: {err}");
                                return;
                            }
                            if let Err(err) =
                                stream.set_write_timeout(Some(Duration::from_secs(10)))
                            {
                                eprintln!("ckx-dagger studio: failed to set write timeout: {err}");
                                return;
                            }
                            handle_connection(&mut stream, &st);
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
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
                        eprintln!("ckx-dagger studio: fatal accept error: {e}");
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
            eprintln!("ckx-dagger studio: listener thread panicked during shutdown");
        }
    }

    pub fn shutdown(mut self) {
        self.stop_and_join();
    }
}

impl Drop for StudioBridgeServer {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn write_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    allow_origin: Option<&str>,
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: {CSP_HEADER}\r\n"
    );
    if let Some(origin) = allow_origin {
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

fn send_json(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    val: &Value,
    allow_origin: Option<&str>,
) {
    let body = serde_json::to_vec(val)
        .unwrap_or_else(|_| b"{\"error\":\"serialization failure\"}".to_vec());
    let _ = write_response(
        stream,
        code,
        reason,
        "application/json",
        &body,
        allow_origin,
    );
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_strict(input: &str) -> Result<String, &'static str> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding");
            }
            let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                return Err("invalid percent-encoding");
            };
            let b = (h << 4) | l;
            if b < 0x20 || b == 0x7f || b == b'/' || b == b'\\' || b == b'%' {
                return Err("unsafe percent-encoded byte in trace id");
            }
            out.push(b);
            i += 3;
            continue;
        }
        if bytes[i] < 0x20 || bytes[i] == 0x7f || bytes[i] == b'\\' {
            return Err("unsafe byte in trace id");
        }
        out.push(bytes[i]);
        i += 1;
    }
    let decoded = String::from_utf8(out).map_err(|_| "invalid UTF-8 in trace id")?;
    if decoded.contains("..") {
        return Err("traversal rejected in trace id");
    }
    Ok(decoded)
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
    if has_any_ctl(req_line) {
        return Err("control character in request line");
    }
    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or("missing method")?.to_string();
    let raw_path = parts.next().ok_or("missing path")?.to_string();
    let version = parts.next().ok_or("missing HTTP version")?;
    if parts.next().is_some() {
        return Err("extra tokens in request line");
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err("unsupported HTTP version");
    }
    if !is_valid_http_token(&method) || raw_path.is_empty() {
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
        if !is_valid_http_token(key) || has_ctl_except_tab(val) {
            return Err("invalid header");
        }
        let low = key.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "host" | "origin" | "sec-fetch-site" | "x-ckodex-studio" | "content-type"
        ) && headers.contains_key(&low)
        {
            return Err("duplicate security header rejected");
        }
        if low == "transfer-encoding" {
            has_te = true;
        }
        if low == "content-length" {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid content-length");
            }
            let parsed = val.parse::<usize>().map_err(|_| "invalid content-length")?;
            if content_length.is_some() {
                return Err("duplicate content-length");
            }
            content_length = Some(parsed);
        }
        headers.insert(low, val.to_string());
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

pub(crate) enum ChunkParse {
    Complete(Vec<u8>),
    Incomplete,
    Malformed,
}

pub(crate) fn parse_chunked_incremental(raw: &[u8], max_bytes: usize) -> ChunkParse {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            if raw[pos..].len() > MAX_CHUNK_HEADER_BYTES
                || raw[pos..]
                    .iter()
                    .any(|&b| b == b'\n' || b == b'\r' || b == 0)
            {
                return ChunkParse::Malformed;
            }
            return ChunkParse::Incomplete;
        };
        if rel_crlf > MAX_CHUNK_HEADER_BYTES {
            return ChunkParse::Malformed;
        }
        let Ok(size_line) = std::str::from_utf8(&raw[pos..pos + rel_crlf]) else {
            return ChunkParse::Malformed;
        };
        let hex_len = size_line.split(';').next().unwrap_or("");
        if hex_len.is_empty() || !hex_len.bytes().all(|b| b.is_ascii_hexdigit()) {
            return ChunkParse::Malformed;
        }
        let Ok(chunk_len) = usize::from_str_radix(hex_len, 16) else {
            return ChunkParse::Malformed;
        };
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            let tail = &raw[pos..];
            if tail.len() < 2 {
                return ChunkParse::Incomplete;
            }
            if tail.starts_with(b"\r\n") {
                return if tail.len() == 2 {
                    ChunkParse::Complete(out)
                } else {
                    ChunkParse::Malformed
                };
            }
            if tail.len() > MAX_TRAILER_BYTES {
                return ChunkParse::Malformed;
            }
            let Some(end_idx) = tail.windows(4).position(|w| w == b"\r\n\r\n") else {
                return ChunkParse::Incomplete;
            };
            if end_idx + 4 != tail.len() {
                return ChunkParse::Malformed;
            }
            return ChunkParse::Complete(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return ChunkParse::Malformed;
        }
        let Some(chunk_end) = pos.checked_add(chunk_len).and_then(|v| v.checked_add(2)) else {
            return ChunkParse::Malformed;
        };
        if chunk_end > raw.len() {
            return ChunkParse::Incomplete;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if &raw[pos..pos + 2] != b"\r\n" {
            return ChunkParse::Malformed;
        }
        pos += 2;
    }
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
    let sock_addr = addr
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
        .ok_or((502, "Bad Gateway", "invalid upstream dagger address"))?;
    let mut upstream =
        TcpStream::connect_timeout(&sock_addr, UPSTREAM_CONNECT_TIMEOUT).map_err(|e| {
            if e.kind() == ErrorKind::TimedOut {
                (504, "Gateway Timeout", "upstream dagger session timed out")
            } else {
                (502, "Bad Gateway", "upstream dagger session unreachable")
            }
        })?;
    upstream
        .set_read_timeout(Some(UPSTREAM_TIMEOUT))
        .and_then(|()| upstream.set_write_timeout(Some(UPSTREAM_TIMEOUT)))
        .map_err(|_| (502, "Bad Gateway", "upstream socket timeout setup failed"))?;

    let req = format!(
        "POST /query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAuthorization: Basic {auth_b64}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    upstream
        .write_all(req.as_bytes())
        .and_then(|()| upstream.write_all(body))
        .and_then(|()| upstream.flush())
        .map_err(|e| {
            if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock {
                (504, "Gateway Timeout", "upstream dagger session timed out")
            } else {
                (502, "Bad Gateway", "upstream dagger session write failed")
            }
        })?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        match upstream.read(&mut chunk) {
            Ok(0) => return Err((502, "Bad Gateway", "unexpected EOF from upstream")),
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > MAX_HEADER_BYTES {
                    return Err((502, "Bad Gateway", "upstream headers too large"));
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err((504, "Gateway Timeout", "upstream dagger session timed out"));
            }
            Err(_) => return Err((502, "Bad Gateway", "upstream dagger session read failed")),
        }
    };

    let head = std::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| (502, "Bad Gateway", "invalid upstream UTF-8 headers"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or((502, "Bad Gateway", "missing upstream status line"))?;
    let mut sp = status_line.splitn(3, ' ');
    let proto = sp.next().unwrap_or("");
    let code_str = sp.next().unwrap_or("");
    if (proto != "HTTP/1.1" && proto != "HTTP/1.0")
        || code_str.len() != 3
        || !code_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err((502, "Bad Gateway", "malformed upstream status line"));
    }
    let status = code_str
        .parse::<u16>()
        .map_err(|_| (502, "Bad Gateway", "invalid upstream status code"))?;

    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err((502, "Bad Gateway", "malformed upstream header"));
        };
        let key = k.trim();
        let val = v.trim();
        if !is_valid_http_token(key) || has_ctl_except_tab(val) {
            return Err((502, "Bad Gateway", "invalid upstream header"));
        }
        if key.eq_ignore_ascii_case("content-length") {
            if content_len.is_some() || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err((
                    502,
                    "Bad Gateway",
                    "invalid or duplicate upstream content-length",
                ));
            }
            content_len = Some(
                val.parse::<usize>()
                    .map_err(|_| (502, "Bad Gateway", "invalid upstream content-length"))?,
            );
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            if is_chunked || !val.eq_ignore_ascii_case("chunked") {
                return Err((502, "Bad Gateway", "unsupported upstream transfer-encoding"));
            }
            is_chunked = true;
        }
    }
    if is_chunked && content_len.is_some() {
        return Err((502, "Bad Gateway", "ambiguous upstream framing"));
    }

    if matches!(status, 204 | 304) || (100..200).contains(&status) {
        return Ok((status, Vec::new()));
    }

    let mut resp_body = raw[header_end..].to_vec();
    if is_chunked {
        resp_body = loop {
            match parse_chunked_incremental(&resp_body, MAX_GRAPHQL_RESPONSE_BYTES) {
                ChunkParse::Complete(decoded) => break decoded,
                ChunkParse::Malformed => {
                    return Err((502, "Bad Gateway", "malformed upstream chunked body"));
                }
                ChunkParse::Incomplete => match upstream.read(&mut chunk) {
                    Ok(0) => {
                        return Err((502, "Bad Gateway", "incomplete upstream chunked body"));
                    }
                    Ok(n) => {
                        if resp_body.len().saturating_add(n)
                            > MAX_GRAPHQL_RESPONSE_BYTES + 1024 * 1024
                        {
                            return Err((
                                502,
                                "Bad Gateway",
                                "upstream response exceeds MAX_GRAPHQL_RESPONSE_BYTES",
                            ));
                        }
                        resp_body.extend_from_slice(&chunk[..n]);
                    }
                    Err(e)
                        if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
                    {
                        return Err((504, "Gateway Timeout", "upstream dagger session timed out"));
                    }
                    Err(_) => {
                        return Err((502, "Bad Gateway", "upstream dagger session read failed"));
                    }
                },
            }
        };
    } else if let Some(want) = content_len {
        if want > MAX_GRAPHQL_RESPONSE_BYTES {
            return Err((
                502,
                "Bad Gateway",
                "upstream response exceeds MAX_GRAPHQL_RESPONSE_BYTES",
            ));
        }
        while resp_body.len() < want {
            match upstream.read(&mut chunk) {
                Ok(0) => {
                    return Err((502, "Bad Gateway", "truncated upstream response body"));
                }
                Ok(n) => resp_body.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                    return Err((504, "Gateway Timeout", "upstream dagger session timed out"));
                }
                Err(_) => return Err((502, "Bad Gateway", "upstream dagger session read failed")),
            }
        }
        resp_body.truncate(want);
    } else {
        loop {
            match upstream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if resp_body.len().saturating_add(n) > MAX_GRAPHQL_RESPONSE_BYTES {
                        return Err((
                            502,
                            "Bad Gateway",
                            "upstream response exceeds MAX_GRAPHQL_RESPONSE_BYTES",
                        ));
                    }
                    resp_body.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                    return Err((504, "Gateway Timeout", "upstream dagger session timed out"));
                }
                Err(_) => return Err((502, "Bad Gateway", "upstream dagger session read failed")),
            }
        }
    }
    Ok((status, resp_body))
}

fn is_allowed_host_for_state(
    host: &str,
    allow_non_loopback: bool,
    configured_host: &str,
    bound_ip: IpAddr,
) -> bool {
    let Some((name, _port)) = split_host_and_port(host) else {
        return false;
    };
    if matches!(name.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return true;
    }
    if !allow_non_loopback {
        return false;
    }
    if bound_ip.is_unspecified() {
        return true;
    }
    let cfg_norm = format_url_host(&configured_host.to_ascii_lowercase());
    let bound_norm = format_url_host(&bound_ip.to_string().to_ascii_lowercase());
    name == cfg_norm || name == bound_norm
}

fn read_asset_no_symlink(base_dir: Option<&Path>, target: &Path) -> Result<Vec<u8>, &'static str> {
    let meta = fs::symlink_metadata(target).map_err(|_| "missing asset")?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("refusing symlink or non-file asset");
    }
    if let Some(dir) = base_dir {
        let dir_meta = fs::symlink_metadata(dir).map_err(|_| "missing web_dir")?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err("refusing symlink web_dir");
        }
        let dir_canon = fs::canonicalize(dir).map_err(|_| "failed to resolve web_dir")?;
        let target_canon = fs::canonicalize(target).map_err(|_| "failed to resolve asset")?;
        if !target_canon.starts_with(&dir_canon) {
            return Err("asset escapes web_dir");
        }
    }
    let file = fs::File::open(target).map_err(|_| "missing asset")?;
    let mut data = Vec::new();
    file.take((MAX_STATIC_ASSET_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| "failed reading asset")?;
    if data.len() > MAX_STATIC_ASSET_BYTES {
        return Err("asset exceeds size limit");
    }
    Ok(data)
}

fn validate_studio_request_with_policy(
    method: &str,
    headers: &std::collections::BTreeMap<String, String>,
    allow_non_loopback: bool,
    configured_host: &str,
    bound_ip: IpAddr,
) -> Result<(), &'static str> {
    let Some(host) = headers.get("host") else {
        return Err("missing Host header");
    };
    if !is_allowed_host_for_state(host, allow_non_loopback, configured_host, bound_ip) {
        return Err("non-loopback Host header rejected (DNS rebinding guard)");
    }
    if let Some(sfs) = headers.get("sec-fetch-site") {
        let v = sfs.trim().to_ascii_lowercase();
        if v != "same-origin" && v != "none" {
            return Err("cross-site Sec-Fetch-Site rejected");
        }
    }
    if let Some(origin) = headers.get("origin")
        && !is_allowed_origin(origin)
    {
        return Err("cross-origin or empty Origin header rejected");
    }
    if method == "POST" {
        let has_hdr = headers
            .get("x-ckodex-studio")
            .is_some_and(|v| v.trim() == "1");
        if !has_hdr {
            return Err("missing X-Ckodex-Studio: 1 CSRF guard header");
        }
        let ct_ok = headers.get("content-type").is_some_and(|v| {
            let media = v.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/json")
        });
        if !ct_ok {
            return Err("POST requires Content-Type: application/json");
        }
    }
    Ok(())
}

#[cfg(test)]
fn validate_studio_request(
    method: &str,
    headers: &std::collections::BTreeMap<String, String>,
) -> Result<(), &'static str> {
    validate_studio_request_with_policy(
        method,
        headers,
        false,
        "127.0.0.1",
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    )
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
            None,
        );
        return;
    };
    if let Err(reason) = validate_studio_request_with_policy(
        &method,
        &headers,
        state.allow_non_loopback,
        &state.configured_host,
        state.bound_ip,
    ) {
        send_json(stream, 403, "Forbidden", &json!({"error": reason}), None);
        return;
    }
    let allow_origin = headers
        .get("origin")
        .map(|o| o.trim())
        .filter(|o| o.eq_ignore_ascii_case(&state.bound_origin))
        .map(|_| state.bound_origin.as_str());
    let path = raw_path.split('?').next().unwrap_or(&raw_path);

    if method == "OPTIONS" {
        let _ = write_response(stream, 204, "No Content", "text/plain", &[], allow_origin);
        return;
    }

    if method == "GET" {
        if path == "/healthz" {
            let stored = state
                .traces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len();
            let session_ok = state.session_port_override.is_some()
                || std::env::var("DAGGER_SESSION_PORT")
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
                    "session_port_override": state.session_port_override.is_some(),
                    "wasm_exists": fs::symlink_metadata(&state.wasm_path)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file()),
                    "stored_traces": stored,
                }),
                allow_origin,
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
                allow_origin,
            );
            return;
        }
        if let Some(raw_id) = path.strip_prefix("/v1/traces/") {
            let run_id = match percent_decode_strict(raw_id) {
                Ok(id) => id,
                Err(msg) => {
                    send_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"error": msg}),
                        allow_origin,
                    );
                    return;
                }
            };
            let found = state
                .traces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&run_id);
            match found {
                Some(v) => send_json(stream, 200, "OK", &v, allow_origin),
                None => send_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": "trace run_id not found"}),
                    allow_origin,
                ),
            }
            return;
        }
        let (base_dir, target, ctype): (Option<&Path>, PathBuf, &str) = match path {
            "/" => (
                Some(&state.web_dir),
                state.web_dir.join("index.html"),
                "text/html; charset=utf-8",
            ),
            "/dagger-wasm.mjs" => (
                Some(&state.web_dir),
                state.web_dir.join("dagger-wasm.mjs"),
                "application/javascript; charset=utf-8",
            ),
            "/cockpit.mjs" => (
                Some(&state.web_dir),
                state.web_dir.join("cockpit.mjs"),
                "application/javascript; charset=utf-8",
            ),
            "/dagger_browser_kernel.wasm" => (None, state.wasm_path.clone(), "application/wasm"),
            _ => {
                send_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": "not found"}),
                    allow_origin,
                );
                return;
            }
        };
        match read_asset_no_symlink(base_dir, &target) {
            Ok(data) => {
                let _ = write_response(stream, 200, "OK", ctype, &data, allow_origin);
            }
            Err(msg) => {
                send_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": msg}),
                    allow_origin,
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
                    allow_origin,
                );
                return;
            }
            let Ok(raw_body) = read_exact_body(stream, pre_body, cl) else {
                send_json(
                    stream,
                    400,
                    "Bad Request",
                    &json!({"error": "failed reading trace body"}),
                    allow_origin,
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
                        allow_origin,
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
                        allow_origin,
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
                allow_origin,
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
                    allow_origin,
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
                    allow_origin,
                );
                return;
            };
            let Ok(body) = read_exact_body(stream, pre_body, cl) else {
                send_json(
                    stream,
                    400,
                    "Bad Request",
                    &json!({"error": "failed reading GraphQL body"}),
                    allow_origin,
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
                    let _ = write_response(
                        stream,
                        code,
                        reason,
                        "application/json",
                        &resp,
                        allow_origin,
                    );
                }
                Err((code, reason, msg)) => {
                    send_json(stream, code, reason, &json!({"error": msg}), allow_origin);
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
        allow_origin,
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
        Err(e) => return CliOutcome::err(format!("{e}\n")),
    };
    let actual_port = srv.local_addr().port();
    if print_port {
        println!("BRIDGE_PORT={actual_port}");
    } else {
        println!(
            "CKODEX Dagger WASM Cockpit listening on http://{}:{actual_port}/",
            format_url_host(&host)
        );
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
        valid.insert(
            "content-type".to_string(),
            "Application/JSON; charset=utf-8".to_string(),
        );
        assert!(validate_studio_request("POST", &valid).is_ok());

        let mut spoofed_ct = valid.clone();
        spoofed_ct.insert(
            "content-type".to_string(),
            "application/json-evil".to_string(),
        );
        assert!(validate_studio_request("POST", &spoofed_ct).is_err());

        let mut empty_origin = valid.clone();
        empty_origin.insert("origin".to_string(), "".to_string());
        assert!(validate_studio_request("POST", &empty_origin).is_err());

        let mut ipv6 = valid.clone();
        ipv6.insert("host".to_string(), "[::1]:8787".to_string());
        ipv6.insert("origin".to_string(), "http://[::1]:8787".to_string());
        assert!(validate_studio_request("POST", &ipv6).is_ok());

        assert!(is_allowed_host_for_state(
            "192.168.1.5:8787",
            true,
            "192.168.1.5",
            "192.168.1.5".parse().unwrap(),
        ));
        assert!(!is_allowed_host_for_state(
            "attacker.example:8787",
            true,
            "192.168.1.5",
            "192.168.1.5".parse().unwrap(),
        ));
    }

    #[test]
    fn normalize_trace_validates_native_spans_and_scopes_otlp_epochs() {
        let bad_native = json!({
            "run_id": "r1",
            "spans": [{ "span_id": "s1" }]
        });
        assert!(normalize_trace_payload(&bad_native).is_err());

        let bad_time = json!({
            "run_id": "r1",
            "spans": [{ "span_id": "s1", "operation": "op", "start_ms": 100, "end_ms": 50 }]
        });
        assert!(normalize_trace_payload(&bad_time).is_err());

        let otlp = json!({
            "resourceSpans": [
                {
                    "resource": { "attributes": [{ "key": "ckodex.policy_epoch", "value": { "stringValue": "ep-1" } }] },
                    "scopeSpans": [{ "spans": [{ "traceId": "t1", "spanId": "s1", "name": "a" }] }]
                },
                {
                    "resource": { "attributes": [{ "key": "ckodex.policy_epoch", "value": { "stringValue": "ep-2" } }] },
                    "scopeSpans": [{ "spans": [{ "traceId": "t1", "spanId": "s2", "name": "b" }] }]
                }
            ]
        });
        let norm = normalize_trace_payload(&otlp).unwrap();
        assert_eq!(norm["spans"][0]["policy_epoch"], "ep-1");
        assert_eq!(norm["spans"][1]["policy_epoch"], "ep-2");
        assert_eq!(norm["policy_epoch"], "ep-1");
    }
}
