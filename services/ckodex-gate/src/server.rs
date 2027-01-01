#![forbid(unsafe_code)]
//! Bounded HTTP/1.1 sidecar admission server for `ckodex-gate`.
//!
//! Designed to run as a localhost sidecar inside Pod `dagger-lb`, evaluating:
//! - `GET /healthz`: FIPS POST posture + RFC 9162 SHA-384 Merkle ledger root.
//! - `GET /v1/ledger/root`: current flight-recorder entry count & root digest.
//! - `POST /v1/authorize-route`: pre-routing SPIFFE/pool/digest/anti-invariant
//!   admission check returning an `ML-DSA-87` signed receipt + Merkle proof leaf.
//! - `POST /v1/cache-reuse`: `CacheHit != ReuseAuthorized` signed permit check.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use libdagger_adapters::MlDsa87Signer;
use libdagger_domain::{
    AgentBudget, AgentSandboxPolicy, CachePartition, CacheTrustTier, CachedStateEntry,
    CapabilityLease, CasAccessMode, CasAccessRequest, Coherence as DomCoherence, DomainError,
    EvidenceStatus as DomEvidence, LifecycleState as DomLifecycle, ModuleCapabilityManifest,
    Presence as DomPresence, StateReuseRequest, StateVector as DomStateVector,
    Valence as DomValence, sha384_hex, validate_immutable_digest_ref,
};
use serde::{Deserialize, Serialize};

use crate::rego_engine::EmbeddedPolicyEngine;
use crate::scope_registry::is_valid_lease_id;
use crate::uds_bridge::{GateBridgeRequest, GateBridgeResponse, UnixGateBridgeClient};
use crate::{
    AdmissionDecision, Coherence, EvidenceStatus, GATE_SCOPE_EVENT_CONTEXT, GateFlightRecorder,
    LifecycleState, OperationalMode, Presence, SandboxStepAuthzRequest, ScopeHeartbeatRequest,
    ScopeRegisterRequest, ScopeRegistry, ScopeResetRequest, ScopeRevokeRequest,
    SignedCapabilityLease, StateVector, Valence, admit_oci_image, admit_signed_module,
    build_and_sign_receipt, evaluate_cache_reuse, evaluate_cas_authorization,
    evaluate_sandbox_step_authorization, mint_or_attenuate_lease,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_CONSECUTIVE_ACCEPT_ERRORS: u32 = 50;

#[derive(Debug)]
enum HttpEvalError {
    Client(String),
    Internal(String),
    Unavailable(String),
}

impl HttpEvalError {
    fn into_status_and_msg(self) -> (&'static str, String) {
        match self {
            Self::Client(msg) => ("400 Bad Request", msg),
            Self::Internal(msg) => ("500 Internal Server Error", msg),
            Self::Unavailable(msg) => ("503 Service Unavailable", msg),
        }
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteAuthzRequest {
    pub spiffe_id: String,
    pub branch_tier: String,
    pub workspace: String,
    pub check_target: String,
    pub policy_epoch: String,
    #[serde(default)]
    pub artifact_ref: Option<String>,
    #[serde(default)]
    pub anti_violations: Vec<String>,
    #[serde(default)]
    pub scope_lease_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteAuthzResponse {
    pub allowed: bool,
    pub decision: String,
    pub mode: String,
    pub coherence: String,
    pub cache_partition: String,
    pub state_vector: String,
    pub merkle_leaf_index: usize,
    pub merkle_root_sha384: String,
    pub receipt_signature_hex: String,
    pub verifying_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheReuseHttpRequest {
    pub entry_key: String,
    pub entry_capsule_sha384: String,
    pub entry_input_commitments_sha384: String,
    pub entry_runtime_sha384: String,
    pub entry_policy_epoch: String,
    pub entry_trust_epoch: String,
    pub entry_trust_tier: String,
    pub entry_state_coherent: bool,
    pub created_at_unix_s: u64,
    pub expires_at_unix_s: u64,
    pub invalidated: bool,
    #[serde(default)]
    pub invalidation_reason: Option<String>,
    pub target_capsule_sha384: String,
    pub input_commitments_sha384: String,
    pub runtime_sha384: String,
    pub current_policy_epoch: String,
    pub current_trust_epoch: String,
    pub target_tier: String,
    pub now_unix_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheReuseHttpResponse {
    pub allow_reuse: bool,
    pub denial_reasons: Vec<String>,
    pub state_summary: String,
    pub merkle_leaf_index: usize,
    pub merkle_root_sha384: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvalHttpRequest {
    pub policy: String,
    pub input: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvalHttpResponse {
    pub allowed: bool,
    pub policy: String,
    pub denies: Vec<String>,
    pub merkle_leaf_index: usize,
    pub merkle_root_sha384: String,
    pub receipt_signature_hex: String,
    pub verifying_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseSpecDto {
    pub lease_id: String,
    pub issuer_spiffe_id: String,
    pub subject_spiffe_id: String,
    pub allowed_pool: String,
    pub allowed_secret_schemes: Vec<String>,
    pub allow_network: bool,
    pub allowed_mounts: Vec<String>,
    pub issued_at_unix_s: u64,
    pub expires_at_unix_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttenuateLeaseHttpRequest {
    #[serde(default)]
    pub parent_lease: Option<SignedCapabilityLease>,
    pub requested: LeaseSpecDto,
    pub now_unix_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttenuateLeaseHttpResponse {
    pub allowed: bool,
    pub lease: Option<SignedCapabilityLease>,
    pub error: Option<String>,
    pub merkle_leaf_index: usize,
    pub merkle_root_sha384: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleManifestDto {
    pub module_ref: String,
    pub module_name: String,
    pub version: String,
    pub required_pool: String,
    pub required_secret_schemes: Vec<String>,
    pub requires_network: bool,
    pub required_mounts: Vec<String>,
    pub sbom_formats: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmitModuleHttpRequest {
    pub manifest: ModuleManifestDto,
    pub lease: SignedCapabilityLease,
    pub bundle_json: String,
    pub now_unix_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmitOciImageHttpRequest {
    pub image_ref: String,
    pub allowed_digests: Vec<String>,
    pub bundle_json: String,
    #[serde(default)]
    pub trusted_root_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmitOciImageHttpResponse {
    pub allowed: bool,
    pub image_ref: String,
    pub error: Option<String>,
    pub receipt_payload: String,
    pub receipt_signature_hex: String,
    pub verifying_key_hex: String,
    pub merkle_leaf_index: usize,
    pub merkle_root_sha384: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmitModuleHttpResponse {
    pub allowed: bool,
    pub module_ref: String,
    pub error: Option<String>,
    pub receipt_signature_hex: String,
    pub verifying_key_hex: String,
    pub merkle_leaf_index: usize,
    pub merkle_root_sha384: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasAccessEntryDto {
    pub key: String,
    pub capsule_sha384: String,
    pub input_commitments_sha384: String,
    pub runtime_sha384: String,
    pub policy_epoch: String,
    pub trust_epoch: String,
    pub trust_tier: String,
    pub state_coherent: bool,
    pub created_at_unix_s: u64,
    pub expires_at_unix_s: u64,
    pub invalidated: bool,
    #[serde(default)]
    pub invalidation_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasAccessHttpRequest {
    pub caller_spiffe_id: String,
    pub caller_tier: String,
    pub mode: String,
    pub object_key: String,
    pub target_capsule_sha384: String,
    pub input_commitments_sha384: String,
    pub runtime_sha384: String,
    pub current_policy_epoch: String,
    pub current_trust_epoch: String,
    pub now_unix_s: u64,
    #[serde(default)]
    pub entry: Option<CasAccessEntryDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasAccessHttpResponse {
    pub allowed: bool,
    pub poisoning_attempt: bool,
    pub mode: String,
    pub denial_reasons: Vec<String>,
    pub state_summary: String,
    pub merkle_leaf_index: usize,
    pub merkle_root_sha384: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxBudgetDto {
    pub max_steps: u32,
    pub max_wall_secs: u64,
    pub max_checkpoints: usize,
    pub max_branches: usize,
    pub max_output_bytes: usize,
    pub max_cpu_millicores: u32,
    pub max_memory_mib: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicyDto {
    pub allowed_base_images: Vec<String>,
    pub allow_network: bool,
    pub forbid_dagger_in_dagger: bool,
    pub forbid_insecure_root_capabilities: bool,
    pub allowed_command_prefixes: Vec<String>,
    pub denied_command_patterns: Vec<String>,
    pub writable_workspace_prefix: String,
    pub budget: SandboxBudgetDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxStepHttpRequest {
    pub session_id: String,
    pub agent_spiffe_id: String,
    pub branch_name: String,
    pub lease: SignedCapabilityLease,
    pub policy: SandboxPolicyDto,
    pub argv: Vec<String>,
    pub working_dir: String,
    pub total_steps: u32,
    pub checkpoint_count: usize,
    pub started_at_unix_s: u64,
    pub now_unix_s: u64,
    #[serde(default)]
    pub scope_lease_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxStepHttpResponse {
    pub allowed: bool,
    pub quarantined: bool,
    pub mode: String,
    pub step_index: u32,
    pub denial_reasons: Vec<String>,
    pub merkle_leaf_index: usize,
    pub merkle_root_sha384: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerRootResponse {
    pub status: String,
    pub fips_module: String,
    pub cmvp_certificate: String,
    pub receipt_count: usize,
    pub merkle_root_sha384: String,
    pub verifying_key_hex: String,
}

struct GateState {
    signer: Arc<MlDsa87Signer>,
    recorder: Mutex<GateFlightRecorder>,
    scopes: Mutex<ScopeRegistry>,
    epoch: AtomicU64,
    gate_bridge_socket: Option<PathBuf>,
    pinned_trusted_root: Option<Vec<u8>>,
    fips_module: String,
    cmvp_certificate: String,
}

impl GateState {
    fn lock_recorder(&self) -> Result<MutexGuard<'_, GateFlightRecorder>, &'static str> {
        self.recorder
            .lock()
            .map_err(|_| "gate flight recorder mutex poisoned")
    }

    fn lock_scopes(&self) -> Result<MutexGuard<'_, ScopeRegistry>, &'static str> {
        self.scopes
            .lock()
            .map_err(|_| "gate scope registry mutex poisoned")
    }
}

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
            eprintln!("ckodex-gate: worker tracking mutex poisoned");
            return;
        }
    };
    for h in finished {
        if h.join().is_err() {
            eprintln!("ckodex-gate: client handler worker panicked");
        }
    }
}

fn join_all_workers(workers: &Mutex<Vec<JoinHandle<()>>>) {
    let remaining: Vec<JoinHandle<()>> = match workers.lock() {
        Ok(mut guard) => guard.drain(..).collect(),
        Err(_) => {
            eprintln!("ckodex-gate: worker tracking mutex poisoned during shutdown");
            return;
        }
    };
    for h in remaining {
        if h.join().is_err() {
            eprintln!("ckodex-gate: client handler worker panicked during shutdown");
        }
    }
}

/// Running loopback HTTP/1.1 sidecar admission server with bounded concurrency.
pub struct CkodexGateServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl CkodexGateServer {
    /// Starts the `ckodex-gate` sidecar server bound to `bind_addr`.
    pub fn start(
        bind_addr: &str,
        signer: Arc<MlDsa87Signer>,
        max_inflight: usize,
    ) -> std::io::Result<Self> {
        Self::start_with_gate_bridge(bind_addr, signer, max_inflight, None)
    }

    /// Starts the `ckodex-gate` sidecar server with an optional `SO_PEERCRED`
    /// `GateScopeBridge` UDS socket for push revocation into `ckx-krun` MicroVMs.
    pub fn start_with_gate_bridge(
        bind_addr: &str,
        signer: Arc<MlDsa87Signer>,
        max_inflight: usize,
        gate_bridge_socket: Option<PathBuf>,
    ) -> std::io::Result<Self> {
        Self::start_with_config(bind_addr, signer, max_inflight, gate_bridge_socket, None)
    }

    /// Starts the `ckodex-gate` sidecar server with optional `GateScopeBridge` socket
    /// and a pinned local `trusted_root.json` (used for module admission and reset authorities).
    pub fn start_with_config(
        bind_addr: &str,
        signer: Arc<MlDsa87Signer>,
        max_inflight: usize,
        gate_bridge_socket: Option<PathBuf>,
        pinned_trusted_root: Option<Vec<u8>>,
    ) -> std::io::Result<Self> {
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
        let mut scopes = ScopeRegistry::new();
        if let Some(root_bytes) = pinned_trusted_root.as_deref()
            && let Ok(root_str) = std::str::from_utf8(root_bytes)
            && let Ok(ra_map) = libdagger_adapters::parse_reset_authorities(root_str)
        {
            scopes = scopes.with_authorized_reset_keys(ra_map);
        }
        let adapter = libdagger_adapters::DeterministicAirgapAdapter {
            spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
            simulate_post_failure: false,
        };
        let (fips_module, cmvp_certificate) =
            match libdagger_domain::CryptoFipsPort::verify_fips_post(&adapter) {
                Ok(att) => (att.module_name, att.cmvp_certificate),
                Err(_) => (
                    "AWS-LC (FIPS POST failed)".to_string(),
                    "UNVALIDATED".to_string(),
                ),
            };
        let state = Arc::new(GateState {
            signer,
            recorder: Mutex::new(GateFlightRecorder::new()),
            scopes: Mutex::new(scopes),
            epoch: AtomicU64::new(0),
            gate_bridge_socket,
            pinned_trusted_root,
            fips_module,
            cmvp_certificate,
        });

        let handle = thread::spawn(move || {
            let mut consecutive_errs = 0u32;
            while !stop_bg.load(Ordering::SeqCst) {
                drain_finished_workers(&workers_bg);
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        consecutive_errs = 0;
                        let Some(_guard) = InflightGuard::try_acquire(&inflight, max_inflight)
                        else {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
                            let _ = write_json_response(
                                &mut stream,
                                "503 Service Unavailable",
                                r#"{"error":"gate concurrency ceiling reached"}"#,
                            );
                            continue;
                        };
                        let st = Arc::clone(&state);
                        let worker = thread::spawn(move || {
                            let _g = _guard;
                            if let Err(e) = stream.set_nonblocking(false) {
                                eprintln!("ckodex-gate: failed to clear nonblocking mode: {e}");
                                return;
                            }
                            if let Err(e) = stream.set_read_timeout(Some(Duration::from_secs(5))) {
                                eprintln!("ckodex-gate: failed to set read timeout: {e}");
                                return;
                            }
                            if let Err(e) = stream.set_write_timeout(Some(Duration::from_secs(5))) {
                                eprintln!("ckodex-gate: failed to set write timeout: {e}");
                                return;
                            }
                            let res =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    handle_client(&mut stream, &st)
                                }));
                            match res {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    eprintln!("ckodex-gate: client connection error: {e}");
                                }
                                Err(_) => {
                                    eprintln!("ckodex-gate: client handler panicked");
                                }
                            }
                        });
                        match workers_bg.lock() {
                            Ok(mut guard) => guard.push(worker),
                            Err(_) => {
                                eprintln!("ckodex-gate: worker tracking mutex poisoned");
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
                        eprintln!("ckodex-gate: transient accept error: {e}");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => {
                        consecutive_errs = consecutive_errs.saturating_add(1);
                        eprintln!(
                            "ckodex-gate: accept error ({consecutive_errs}/{MAX_CONSECUTIVE_ACCEPT_ERRORS}): {e}"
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

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take()
            && h.join().is_err()
        {
            eprintln!("ckodex-gate: accept loop panicked during shutdown");
        }
        join_all_workers(&self.workers);
    }
}

impl Drop for CkodexGateServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take()
            && h.join().is_err()
        {
            eprintln!("ckodex-gate: accept loop panicked during drop");
        }
        join_all_workers(&self.workers);
    }
}

fn read_http_request<R: Read>(
    stream: &mut R,
) -> Result<(String, String, Vec<u8>), (&'static str, &'static str)> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|_| ("400 Bad Request", "socket read error"))?;
        if n == 0 {
            return Err(("400 Bad Request", "unexpected EOF before HTTP headers"));
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err((
                "431 Request Header Fields Too Large",
                "HTTP headers exceed 64 KiB bound",
            ));
        }
    }

    let header_str = std::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| ("400 Bad Request", "invalid UTF-8"))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(("400 Bad Request", "missing HTTP request line"))?;
    if !req_line.is_ascii()
        || req_line.bytes().any(|b| b < 0x20 || b == 0x7f)
        || req_line.split(' ').count() != 3
    {
        return Err(("400 Bad Request", "malformed HTTP request line"));
    }
    let mut parts = req_line.split(' ');
    let (Some(method_raw), Some(path_raw), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(("400 Bad Request", "malformed HTTP request line"));
    };
    if method_raw.is_empty() || path_raw.is_empty() || !path_raw.starts_with('/') {
        return Err(("400 Bad Request", "invalid HTTP method or target"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(("400 Bad Request", "unsupported HTTP version"));
    }
    let method = method_raw.to_string();
    let path = path_raw.to_string();

    let mut content_len: Option<usize> = None;
    let mut has_te = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(("400 Bad Request", "malformed HTTP header line"));
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty()
            || key.bytes().any(|b| b <= 0x20 || b == 0x7f || b >= 0x7f)
            || val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(("400 Bad Request", "invalid HTTP header"));
        }
        if key.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        }
        if key.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(("400 Bad Request", "bad content-length"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| ("400 Bad Request", "bad content-length"))?;
            if parsed > MAX_BODY_BYTES {
                return Err(("413 Payload Too Large", "request body exceeds 1 MiB bound"));
            }
            if content_len.is_some() {
                return Err(("400 Bad Request", "duplicate content-length"));
            }
            content_len = Some(parsed);
        }
    }
    if has_te {
        return Err((
            "400 Bad Request",
            "Transfer-Encoding not supported on sidecar gate",
        ));
    }
    let content_len = content_len.unwrap_or(0);

    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream
            .read(&mut chunk)
            .map_err(|_| ("400 Bad Request", "body read error"))?;
        if n == 0 {
            return Err(("400 Bad Request", "unexpected EOF in HTTP body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);

    Ok((method, path, body))
}

fn write_json_response<W: Write>(stream: &mut W, status: &str, body: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn write_error_json<W: Write>(
    stream: &mut W,
    status: &str,
    msg: impl Into<String>,
) -> std::io::Result<()> {
    let body = serde_json::json!({ "error": msg.into() }).to_string();
    write_json_response(stream, status, &body)
}

fn write_serialized_json<W: Write, T: Serialize>(
    stream: &mut W,
    status: &str,
    value: &T,
) -> std::io::Result<()> {
    match serde_json::to_string(value) {
        Ok(json) => write_json_response(stream, status, &json),
        Err(_) => write_json_response(
            stream,
            "500 Internal Server Error",
            r#"{"error":"response serialization failed"}"#,
        ),
    }
}

fn parse_trust_tier(raw: &str) -> Option<CacheTrustTier> {
    match raw {
        "protected-rw" | "protected" => Some(CacheTrustTier::ProtectedRw),
        "isolated-pr-ro" | "pr" => Some(CacheTrustTier::IsolatedPrRo),
        "untrusted-sandbox" => Some(CacheTrustTier::UntrustedSandbox),
        _ => None,
    }
}

fn ledger_snapshot(state: &GateState) -> Result<LedgerRootResponse, &'static str> {
    let rec = state.lock_recorder()?;
    Ok(LedgerRootResponse {
        status: "ok".to_string(),
        fips_module: state.fips_module.clone(),
        cmvp_certificate: state.cmvp_certificate.clone(),
        receipt_count: rec.len(),
        merkle_root_sha384: rec.root_hex(),
        verifying_key_hex: state.signer.verifying_key_hex(),
    })
}

fn record_and_write_bridge_failure<W: Write>(
    stream: &mut W,
    state: &GateState,
    op: &str,
    http_status: &'static str,
    err_msg: String,
) -> std::io::Result<()> {
    let mut rec = match state.lock_recorder() {
        Ok(guard) => guard,
        Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
    };
    let leaf = serde_json::json!({
        "error": err_msg,
        "event": "scope.bridge.error",
        "op": op,
        "status": http_status,
    })
    .to_string();
    let (leaf_idx, root_hex) = rec.record_raw_leaf(leaf.as_bytes());
    drop(rec);
    let body = serde_json::json!({
        "error": err_msg,
        "local_state_committed": true,
        "merkle_leaf_index": leaf_idx,
        "merkle_root_sha384": root_hex,
    });
    write_serialized_json(stream, http_status, &body)
}

fn handle_client<S: Read + Write>(stream: &mut S, state: &GateState) -> std::io::Result<()> {
    let (method, path, body) = match read_http_request(stream) {
        Ok(r) => r,
        Err((status, msg)) => {
            return write_error_json(stream, status, msg);
        }
    };

    match (method.as_str(), path.as_str()) {
        ("GET", "/healthz") | ("GET", "/v1/ledger/root") => match ledger_snapshot(state) {
            Ok(snap) => write_serialized_json(stream, "200 OK", &snap),
            Err(msg) => write_error_json(stream, "503 Service Unavailable", msg),
        },
        ("POST", "/v1/authorize-route") => {
            let req: RouteAuthzRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            match evaluate_route_request(&req, state) {
                Ok((status, resp)) => write_serialized_json(stream, status, &resp),
                Err(err) => {
                    let (status, msg) = err.into_status_and_msg();
                    write_error_json(stream, status, msg)
                }
            }
        }
        ("POST", "/v1/cache-reuse") => {
            let req: CacheReuseHttpRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            match evaluate_cache_reuse_http(&req, state) {
                Ok((status, resp)) => write_serialized_json(stream, status, &resp),
                Err(err) => {
                    let (status, msg) = err.into_status_and_msg();
                    write_error_json(stream, status, msg)
                }
            }
        }
        ("POST", "/v1/evaluate-policy") => {
            let req: PolicyEvalHttpRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            match evaluate_rego_policy_http(&req, state) {
                Ok((status, resp)) => write_serialized_json(stream, status, &resp),
                Err(err) => {
                    let (status, msg) = err.into_status_and_msg();
                    write_error_json(stream, status, msg)
                }
            }
        }
        ("POST", "/v1/lease/attenuate") => {
            let req: AttenuateLeaseHttpRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            match evaluate_lease_attenuate_http(&req, state) {
                Ok((status, resp)) => write_serialized_json(stream, status, &resp),
                Err(err) => {
                    let (status, msg) = err.into_status_and_msg();
                    write_error_json(stream, status, msg)
                }
            }
        }
        ("POST", "/v1/admission/oci-image") => {
            let req: AdmitOciImageHttpRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            match evaluate_oci_image_admit_http(&req, state) {
                Ok((status, resp)) => write_serialized_json(stream, status, &resp),
                Err(err) => {
                    let (status, msg) = err.into_status_and_msg();
                    write_error_json(stream, status, msg)
                }
            }
        }
        ("POST", "/v1/admission/k8s-validate") => {
            let req: serde_json::Value = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid AdmissionReview JSON: {e}"),
                    );
                }
            };
            match evaluate_k8s_admission_review_http(&req, state) {
                Ok((status, resp)) => write_serialized_json(stream, status, &resp),
                Err(err) => {
                    let (status, msg) = err.into_status_and_msg();
                    write_error_json(stream, status, msg)
                }
            }
        }
        ("POST", "/v1/module/admit") => {
            let req: AdmitModuleHttpRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            match evaluate_module_admit_http(&req, state) {
                Ok((status, resp)) => write_serialized_json(stream, status, &resp),
                Err(err) => {
                    let (status, msg) = err.into_status_and_msg();
                    write_error_json(stream, status, msg)
                }
            }
        }
        ("POST", "/v1/cas/authorize") => {
            let req: CasAccessHttpRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            match evaluate_cas_access_http(&req, state) {
                Ok((status, resp)) => write_serialized_json(stream, status, &resp),
                Err(err) => {
                    let (status, msg) = err.into_status_and_msg();
                    write_error_json(stream, status, msg)
                }
            }
        }
        ("POST", "/v1/sandbox/authorize-step") => {
            let req: SandboxStepHttpRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            match evaluate_sandbox_step_http(&req, state) {
                Ok((status, resp)) => write_serialized_json(stream, status, &resp),
                Err(err) => {
                    let (status, msg) = err.into_status_and_msg();
                    write_error_json(stream, status, msg)
                }
            }
        }
        ("POST", "/v1/scope/register") => {
            let req: ScopeRegisterRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            let mut scopes = match state.lock_scopes() {
                Ok(g) => g,
                Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
            };
            let mut rec = match state.lock_recorder() {
                Ok(g) => g,
                Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
            };
            let (status, resp) = match scopes.register(&req, &state.signer, &mut rec) {
                Ok(r) => r,
                Err(msg) => return write_error_json(stream, "500 Internal Server Error", msg),
            };
            drop(rec);
            drop(scopes);
            if resp.admitted
                && let Some(ref sock) = state.gate_bridge_socket
            {
                let bridge_req = GateBridgeRequest::RegisterScope(Box::new(req));
                match UnixGateBridgeClient::connect(sock).and_then(|c| c.call(&bridge_req)) {
                    Ok(GateBridgeResponse::Registered { .. }) => {}
                    Ok(GateBridgeResponse::Error { reason }) => {
                        return record_and_write_bridge_failure(
                            stream,
                            state,
                            "register_scope",
                            "502 Bad Gateway",
                            format!("GateScopeBridge register error: {reason}"),
                        );
                    }
                    Ok(_) => {
                        return record_and_write_bridge_failure(
                            stream,
                            state,
                            "register_scope",
                            "502 Bad Gateway",
                            "GateScopeBridge returned unexpected register reply".to_string(),
                        );
                    }
                    Err(err) => {
                        return record_and_write_bridge_failure(
                            stream,
                            state,
                            "register_scope",
                            "503 Service Unavailable",
                            format!("GateScopeBridge register forward error: {err}"),
                        );
                    }
                }
            }
            write_serialized_json(stream, status, &resp)
        }
        ("POST", "/v1/scope/heartbeat") => {
            let req: ScopeHeartbeatRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            let mut scopes = match state.lock_scopes() {
                Ok(g) => g,
                Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
            };
            let rec = match state.lock_recorder() {
                Ok(g) => g,
                Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
            };
            let (status, resp) = match scopes.heartbeat(&req, &state.signer, &rec) {
                Ok(r) => r,
                Err(msg) => return write_error_json(stream, "500 Internal Server Error", msg),
            };
            drop(rec);
            drop(scopes);
            write_serialized_json(stream, status, &resp)
        }
        ("POST", "/v1/scope/revoke") => {
            let req: ScopeRevokeRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            let mut scopes = match state.lock_scopes() {
                Ok(g) => g,
                Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
            };
            let mut rec = match state.lock_recorder() {
                Ok(g) => g,
                Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
            };
            let (status, mut resp) = match scopes.revoke(&req, &state.signer, &mut rec) {
                Ok(r) => r,
                Err(msg) => return write_error_json(stream, "500 Internal Server Error", msg),
            };
            drop(rec);
            drop(scopes);
            if resp.revoked
                && let Some(ref sock) = state.gate_bridge_socket
            {
                let bridge_req = GateBridgeRequest::RevokeScope(req);
                match UnixGateBridgeClient::connect(sock).and_then(|c| c.call(&bridge_req)) {
                    Ok(GateBridgeResponse::Revoked {
                        notified_cell_ids, ..
                    }) => {
                        resp.bridge_notified_cell_ids = notified_cell_ids;
                    }
                    Ok(GateBridgeResponse::Error { reason }) => {
                        return record_and_write_bridge_failure(
                            stream,
                            state,
                            "revoke_scope",
                            "502 Bad Gateway",
                            format!("GateScopeBridge revoke error: {reason}"),
                        );
                    }
                    Ok(_) => {
                        return record_and_write_bridge_failure(
                            stream,
                            state,
                            "revoke_scope",
                            "502 Bad Gateway",
                            "GateScopeBridge returned unexpected revoke reply".to_string(),
                        );
                    }
                    Err(err) => {
                        return record_and_write_bridge_failure(
                            stream,
                            state,
                            "revoke_scope",
                            "503 Service Unavailable",
                            format!("GateScopeBridge revoke forward error: {err}"),
                        );
                    }
                }
            }
            write_serialized_json(stream, status, &resp)
        }
        ("POST", "/v1/scope/reset") => {
            let req: ScopeResetRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error_json(
                        stream,
                        "400 Bad Request",
                        format!("invalid JSON: {e}"),
                    );
                }
            };
            let mut scopes = match state.lock_scopes() {
                Ok(g) => g,
                Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
            };
            let mut rec = match state.lock_recorder() {
                Ok(g) => g,
                Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
            };
            let (status, resp) = match scopes.reset(&req, &mut rec) {
                Ok(r) => r,
                Err(msg) => return write_error_json(stream, "500 Internal Server Error", msg),
            };
            drop(rec);
            drop(scopes);
            if resp.cleared
                && let Some(ref sock) = state.gate_bridge_socket
            {
                let bridge_req = GateBridgeRequest::ResetScope(req);
                match UnixGateBridgeClient::connect(sock).and_then(|c| c.call(&bridge_req)) {
                    Ok(GateBridgeResponse::Reset { .. }) => {}
                    Ok(GateBridgeResponse::Error { reason }) => {
                        return record_and_write_bridge_failure(
                            stream,
                            state,
                            "reset_scope",
                            "502 Bad Gateway",
                            format!("GateScopeBridge reset error: {reason}"),
                        );
                    }
                    Ok(_) => {
                        return record_and_write_bridge_failure(
                            stream,
                            state,
                            "reset_scope",
                            "502 Bad Gateway",
                            "GateScopeBridge returned unexpected reset reply".to_string(),
                        );
                    }
                    Err(err) => {
                        return record_and_write_bridge_failure(
                            stream,
                            state,
                            "reset_scope",
                            "503 Service Unavailable",
                            format!("GateScopeBridge reset forward error: {err}"),
                        );
                    }
                }
            }
            write_serialized_json(stream, status, &resp)
        }
        ("GET", "/v1/scope/status") => {
            let root_hex = match state.lock_recorder() {
                Ok(g) => g.root_hex(),
                Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
            };
            let list = match state.lock_scopes() {
                Ok(g) => g.list_status(root_hex),
                Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
            };
            write_serialized_json(stream, "200 OK", &list)
        }
        ("GET", p) if p.starts_with("/v1/scope/status/") => {
            let Some(lease_id) = p.strip_prefix("/v1/scope/status/") else {
                return write_error_json(stream, "400 Bad Request", "invalid scope lease_id");
            };
            if !is_valid_lease_id(lease_id) {
                return write_error_json(stream, "400 Bad Request", "invalid scope lease_id");
            }
            let found = match state.lock_scopes() {
                Ok(g) => g.get_status(lease_id),
                Err(msg) => return write_error_json(stream, "503 Service Unavailable", msg),
            };
            match found {
                Some(summary) => write_serialized_json(stream, "200 OK", &summary),
                None => {
                    write_json_response(stream, "404 Not Found", r#"{"error":"scope not found"}"#)
                }
            }
        }
        _ => write_json_response(stream, "404 Not Found", r#"{"error":"unknown gate route"}"#),
    }
}

fn evaluate_route_request(
    req: &RouteAuthzRequest,
    state: &GateState,
) -> Result<(&'static str, RouteAuthzResponse), HttpEvalError> {
    let epoch = state.epoch.fetch_add(1, Ordering::SeqCst) + 1;

    let mut invalid_scope_id = false;
    let scope_denial: Option<(bool, String)> = if let Some(ref sid) = req.scope_lease_id {
        if !is_valid_lease_id(sid) {
            invalid_scope_id = true;
            None
        } else {
            state
                .lock_scopes()
                .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
                .check_scope_active(sid)
                .err()
        }
    } else {
        None
    };

    let scope_quarantined = scope_denial.as_ref().is_some_and(|(q, _)| *q);
    let denial_reason: Option<&'static str> = if !req.anti_violations.is_empty() {
        Some("mandatory anti-invariant violation")
    } else if !req.spiffe_id.starts_with("spiffe://ckodex.internal/") {
        Some("untrusted SPIFFE workload identity")
    } else if req.branch_tier != "protected" && req.branch_tier != "pr" {
        Some("invalid branch tier")
    } else if req.branch_tier == "protected"
        && !req
            .spiffe_id
            .starts_with("spiffe://ckodex.internal/ci/protected/")
    {
        Some("caller identity not allowlisted for protected-rw pool")
    } else if let Some(ref artifact) = req.artifact_ref
        && validate_immutable_digest_ref(artifact).is_err()
    {
        Some("mutable or malformed artifact digest rejected")
    } else if invalid_scope_id {
        Some("invalid scope_lease_id")
    } else if scope_quarantined {
        Some("leased scope quarantined")
    } else if scope_denial.is_some() {
        Some("leased scope inactive or revoked")
    } else {
        None
    };

    let derived_partition = parse_trust_tier(req.branch_tier.as_str())
        .and_then(|tier| CachePartition::new(&req.workspace, tier, &req.policy_epoch).ok())
        .and_then(|part| part.scoped_volume_key(&req.check_target).ok());

    let (allowed, decision, mode, vec_state, cache_partition) =
        match (denial_reason, derived_partition) {
            (None, Some(part)) => (
                true,
                AdmissionDecision::Admit,
                OperationalMode::Normal,
                StateVector {
                    presence: Presence::Present,
                    valence: Valence::Positive,
                    coherence: Coherence::Coherent,
                    evidence: EvidenceStatus::Verified,
                    lifecycle: LifecycleState::Admitted,
                    epoch,
                },
                part,
            ),
            (Some(reason), maybe_part) => (
                false,
                AdmissionDecision::Deny(reason),
                OperationalMode::SafeHold,
                StateVector {
                    presence: Presence::Present,
                    valence: Valence::Negative,
                    coherence: Coherence::Decoherent,
                    evidence: if req.anti_violations.is_empty() && !scope_quarantined {
                        EvidenceStatus::Unverified
                    } else {
                        EvidenceStatus::Tampered
                    },
                    lifecycle: LifecycleState::Denied,
                    epoch,
                },
                maybe_part.unwrap_or_else(|| "NONE".to_string()),
            ),
            (None, None) => (
                false,
                AdmissionDecision::Deny("invalid cache partition parameters"),
                OperationalMode::SafeHold,
                StateVector {
                    presence: Presence::Present,
                    valence: Valence::Negative,
                    coherence: Coherence::Decoherent,
                    evidence: EvidenceStatus::Unverified,
                    lifecycle: LifecycleState::Denied,
                    epoch,
                },
                "NONE".to_string(),
            ),
        };

    let artifact_label = req.artifact_ref.as_deref().unwrap_or("route://session");
    let ev_input = format!(
        "{}|{}|{}|{}|{}|{}",
        req.spiffe_id,
        req.branch_tier,
        req.workspace,
        req.check_target,
        req.policy_epoch,
        artifact_label
    );
    let receipt = match build_and_sign_receipt(
        artifact_label,
        &req.branch_tier,
        &req.spiffe_id,
        sha384_hex(ev_input.as_bytes()),
        &decision,
        vec_state,
        &state.signer,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ckodex-gate: ML-DSA-87 signing failed: {e}");
            return Err(HttpEvalError::Internal(format!(
                "ML-DSA-87 signing failed: {e}"
            )));
        }
    };

    let (leaf_idx, root_hex) = state
        .lock_recorder()
        .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
        .record_admission(&receipt);

    let status = if allowed { "200 OK" } else { "403 Forbidden" };
    let resp = RouteAuthzResponse {
        allowed,
        decision: receipt.decision,
        mode: mode.as_str().to_string(),
        coherence: match vec_state.coherence {
            Coherence::Coherent => "COHERENT",
            Coherence::Partial => "PARTIAL",
            Coherence::Decoherent => "DECOHERENT",
        }
        .to_string(),
        cache_partition,
        state_vector: vec_state.canonical_str(),
        merkle_leaf_index: leaf_idx,
        merkle_root_sha384: root_hex,
        receipt_signature_hex: receipt.signature_hex,
        verifying_key_hex: receipt.verifying_key_hex,
    };
    Ok((status, resp))
}

fn evaluate_cache_reuse_http(
    req: &CacheReuseHttpRequest,
    state: &GateState,
) -> Result<(&'static str, CacheReuseHttpResponse), HttpEvalError> {
    let entry_tier = parse_trust_tier(&req.entry_trust_tier)
        .ok_or_else(|| HttpEvalError::Client("invalid entry_trust_tier".to_string()))?;
    let target_tier = parse_trust_tier(&req.target_tier)
        .ok_or_else(|| HttpEvalError::Client("invalid target_tier".to_string()))?;
    let epoch = state.epoch.fetch_add(1, Ordering::SeqCst) + 1;

    let entry = CachedStateEntry {
        key: req.entry_key.clone(),
        capsule_sha384: req.entry_capsule_sha384.clone(),
        input_commitments_sha384: req.entry_input_commitments_sha384.clone(),
        runtime_sha384: req.entry_runtime_sha384.clone(),
        policy_epoch: req.entry_policy_epoch.clone(),
        trust_epoch: req.entry_trust_epoch.clone(),
        trust_tier: entry_tier,
        state_vector: DomStateVector {
            presence: DomPresence::Present,
            valence: if req.entry_state_coherent {
                DomValence::Positive
            } else {
                DomValence::Negative
            },
            coherence: if req.entry_state_coherent {
                DomCoherence::Coherent
            } else {
                DomCoherence::Decoherent
            },
            evidence_status: DomEvidence::Verified,
            lifecycle: if req.entry_state_coherent {
                DomLifecycle::VerifiedHermetic
            } else {
                DomLifecycle::Quarantined
            },
            epoch,
            anti_relations: Vec::new(),
        },
        created_at_unix_s: req.created_at_unix_s,
        expires_at_unix_s: req.expires_at_unix_s,
        invalidated: req.invalidated,
        invalidation_reason: req.invalidation_reason.clone(),
    };
    let reuse_req = StateReuseRequest {
        target_capsule_sha384: req.target_capsule_sha384.clone(),
        input_commitments_sha384: req.input_commitments_sha384.clone(),
        runtime_sha384: req.runtime_sha384.clone(),
        current_policy_epoch: req.current_policy_epoch.clone(),
        current_trust_epoch: req.current_trust_epoch.clone(),
        target_tier,
        now_unix_s: req.now_unix_s,
    };

    let permit = evaluate_cache_reuse(&entry, &reuse_req, &state.signer)
        .map_err(|e| HttpEvalError::Internal(format!("failed to sign cache reuse permit: {e}")))?;
    let (leaf_idx, root_hex) = state
        .lock_recorder()
        .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
        .record_cache_reuse(&permit);

    let status = if permit.allow_reuse {
        "200 OK"
    } else {
        "403 Forbidden"
    };
    Ok((
        status,
        CacheReuseHttpResponse {
            allow_reuse: permit.allow_reuse,
            denial_reasons: permit.denial_reasons,
            state_summary: permit.state_summary,
            merkle_leaf_index: leaf_idx,
            merkle_root_sha384: root_hex,
            algorithm: permit.algorithm,
            verifying_key_hex: permit.verifying_key_hex,
            signature_hex: permit.signature_hex,
        },
    ))
}

fn evaluate_rego_policy_http(
    req: &PolicyEvalHttpRequest,
    state: &GateState,
) -> Result<(&'static str, PolicyEvalHttpResponse), HttpEvalError> {
    let eng = EmbeddedPolicyEngine::new();
    let input_str = serde_json::to_string(&req.input)
        .map_err(|e| HttpEvalError::Client(format!("invalid policy input JSON: {e}")))?;
    let eval_res = match req.policy.as_str() {
        "fips_crypto" => eng.evaluate_fips_crypto(&input_str),
        "zone_boundaries" => eng.evaluate_zone_boundaries(&input_str),
        "supply_chain" => eng.evaluate_supply_chain(&input_str),
        "leased_scope" => eng.evaluate_leased_scope(&input_str),
        other => {
            return Err(HttpEvalError::Client(format!("unknown policy '{other}'")));
        }
    };
    let denies = eval_res.map_err(|e| match e {
        DomainError::InvalidArgument(msg) => HttpEvalError::Client(msg),
        other => HttpEvalError::Internal(other.to_string()),
    })?;

    let allowed = denies.is_empty();
    let epoch = state.epoch.fetch_add(1, Ordering::SeqCst) + 1;
    let decision = if allowed {
        AdmissionDecision::Admit
    } else {
        AdmissionDecision::Deny("embedded regorus policy denied")
    };
    let vec_state = StateVector {
        presence: Presence::Present,
        valence: if allowed {
            Valence::Positive
        } else {
            Valence::Negative
        },
        coherence: if allowed {
            Coherence::Coherent
        } else {
            Coherence::Decoherent
        },
        evidence: EvidenceStatus::Verified,
        lifecycle: if allowed {
            LifecycleState::Admitted
        } else {
            LifecycleState::Denied
        },
        epoch,
    };
    let artifact_label = format!("rego://{}", req.policy);
    let receipt = build_and_sign_receipt(
        &artifact_label,
        "policy-gate",
        "spiffe://ckodex.internal/services/ckodex-gate",
        sha384_hex(input_str.as_bytes()),
        &decision,
        vec_state,
        &state.signer,
    )
    .map_err(|e| HttpEvalError::Internal(e.to_string()))?;
    let (leaf_idx, root_hex) = state
        .lock_recorder()
        .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
        .record_admission(&receipt);

    let status = if allowed { "200 OK" } else { "403 Forbidden" };
    Ok((
        status,
        PolicyEvalHttpResponse {
            allowed,
            policy: req.policy.clone(),
            denies,
            merkle_leaf_index: leaf_idx,
            merkle_root_sha384: root_hex,
            receipt_signature_hex: receipt.signature_hex,
            verifying_key_hex: receipt.verifying_key_hex,
        },
    ))
}

fn build_cas_entry(dto: &CasAccessEntryDto, epoch: u64) -> Result<CachedStateEntry, HttpEvalError> {
    let entry_tier = parse_trust_tier(&dto.trust_tier)
        .ok_or_else(|| HttpEvalError::Client("invalid entry trust_tier".to_string()))?;
    let state_vector = DomStateVector {
        presence: DomPresence::Present,
        valence: if dto.state_coherent {
            DomValence::Positive
        } else {
            DomValence::Negative
        },
        coherence: if dto.state_coherent {
            DomCoherence::Coherent
        } else {
            DomCoherence::Decoherent
        },
        evidence_status: DomEvidence::Verified,
        lifecycle: if dto.state_coherent {
            DomLifecycle::VerifiedHermetic
        } else {
            DomLifecycle::Quarantined
        },
        epoch,
        anti_relations: Vec::new(),
    };
    Ok(CachedStateEntry {
        key: dto.key.clone(),
        capsule_sha384: dto.capsule_sha384.clone(),
        input_commitments_sha384: dto.input_commitments_sha384.clone(),
        runtime_sha384: dto.runtime_sha384.clone(),
        policy_epoch: dto.policy_epoch.clone(),
        trust_epoch: dto.trust_epoch.clone(),
        trust_tier: entry_tier,
        state_vector,
        created_at_unix_s: dto.created_at_unix_s,
        expires_at_unix_s: dto.expires_at_unix_s,
        invalidated: dto.invalidated,
        invalidation_reason: dto.invalidation_reason.clone(),
    })
}

fn evaluate_cas_access_http(
    req: &CasAccessHttpRequest,
    state: &GateState,
) -> Result<(&'static str, CasAccessHttpResponse), HttpEvalError> {
    let caller_tier = parse_trust_tier(&req.caller_tier)
        .ok_or_else(|| HttpEvalError::Client("invalid caller_tier".to_string()))?;
    let mode = match req.mode.as_str() {
        "read-only" => CasAccessMode::ReadOnly,
        "read-write" => CasAccessMode::ReadWrite,
        _ => {
            return Err(HttpEvalError::Client(
                "invalid CAS access mode (expected read-only or read-write)".to_string(),
            ));
        }
    };
    let entry_opt = match &req.entry {
        Some(dto) => Some(build_cas_entry(
            dto,
            state.epoch.fetch_add(1, Ordering::SeqCst) + 1,
        )?),
        None => None,
    };

    let cas_req = CasAccessRequest {
        caller_spiffe_id: req.caller_spiffe_id.clone(),
        caller_tier,
        mode,
        object_key: req.object_key.clone(),
        target_capsule_sha384: req.target_capsule_sha384.clone(),
        input_commitments_sha384: req.input_commitments_sha384.clone(),
        runtime_sha384: req.runtime_sha384.clone(),
        current_policy_epoch: req.current_policy_epoch.clone(),
        current_trust_epoch: req.current_trust_epoch.clone(),
        now_unix_s: req.now_unix_s,
    };
    let permit = evaluate_cas_authorization(entry_opt.as_ref(), &cas_req, &state.signer)
        .map_err(|e| HttpEvalError::Internal(format!("failed to sign CAS access permit: {e}")))?;
    let (leaf_idx, root_hex) = state
        .lock_recorder()
        .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
        .record_raw_leaf(&permit.merkle_leaf_bytes());
    let status = if permit.allowed {
        "200 OK"
    } else {
        "403 Forbidden"
    };
    Ok((
        status,
        CasAccessHttpResponse {
            allowed: permit.allowed,
            poisoning_attempt: permit.poisoning_attempt,
            mode: permit.operational_mode,
            denial_reasons: permit.denial_reasons,
            state_summary: permit.state_summary,
            merkle_leaf_index: leaf_idx,
            merkle_root_sha384: root_hex,
            algorithm: permit.algorithm,
            verifying_key_hex: permit.verifying_key_hex,
            signature_hex: permit.signature_hex,
        },
    ))
}

fn evaluate_sandbox_step_http(
    req: &SandboxStepHttpRequest,
    state: &GateState,
) -> Result<(&'static str, SandboxStepHttpResponse), HttpEvalError> {
    if let Some(ref sid) = req.scope_lease_id {
        let check = if !is_valid_lease_id(sid) {
            Err((false, "invalid scope_lease_id".to_string()))
        } else {
            state
                .lock_scopes()
                .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
                .check_scope_active(sid)
        };
        if let Err((is_q, reason)) = check {
            let payload = serde_json::json!({
                "event": "sandbox-scope-deny",
                "quarantined": is_q,
                "reason": reason,
                "scope_lease_id": sid,
                "session_id": req.session_id,
            })
            .to_string();
            let sig = state
                .signer
                .sign_with_context(payload.as_bytes(), GATE_SCOPE_EVENT_CONTEXT)
                .map(hex::encode)
                .map_err(|e| {
                    HttpEvalError::Internal(format!("ML-DSA-87 scope deny signing failed: {e}"))
                })?;
            let (leaf_idx, root_hex) = state
                .lock_recorder()
                .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
                .record_raw_leaf(payload.as_bytes());
            let mode = if is_q { "QUARANTINED" } else { "DENIED" };
            return Ok((
                "403 Forbidden",
                SandboxStepHttpResponse {
                    allowed: false,
                    quarantined: is_q,
                    mode: mode.to_string(),
                    step_index: req.total_steps,
                    denial_reasons: vec![format!("bound scope '{sid}' is {mode}: {reason}")],
                    merkle_leaf_index: leaf_idx,
                    merkle_root_sha384: root_hex,
                    algorithm: "ML-DSA-87".to_string(),
                    verifying_key_hex: state.signer.verifying_key_hex(),
                    signature_hex: sig,
                },
            ));
        }
    }
    let policy = AgentSandboxPolicy {
        allowed_base_images: req.policy.allowed_base_images.clone(),
        allow_network: req.policy.allow_network,
        forbid_dagger_in_dagger: req.policy.forbid_dagger_in_dagger,
        forbid_insecure_root_capabilities: req.policy.forbid_insecure_root_capabilities,
        allowed_command_prefixes: req.policy.allowed_command_prefixes.clone(),
        denied_command_patterns: req.policy.denied_command_patterns.clone(),
        writable_workspace_prefix: req.policy.writable_workspace_prefix.clone(),
        budget: AgentBudget {
            max_steps: req.policy.budget.max_steps,
            max_wall_secs: req.policy.budget.max_wall_secs,
            max_checkpoints: req.policy.budget.max_checkpoints,
            max_branches: req.policy.budget.max_branches,
            max_output_bytes: req.policy.budget.max_output_bytes,
            max_cpu_millicores: req.policy.budget.max_cpu_millicores,
            max_memory_mib: req.policy.budget.max_memory_mib,
        },
    };
    let authz_req = SandboxStepAuthzRequest {
        session_id: &req.session_id,
        agent_spiffe_id: &req.agent_spiffe_id,
        branch_name: &req.branch_name,
        lease: &req.lease,
        policy: &policy,
        argv: &req.argv,
        working_dir: &req.working_dir,
        total_steps: req.total_steps,
        checkpoint_count: req.checkpoint_count,
        started_at_unix_s: req.started_at_unix_s,
        now_unix_s: req.now_unix_s,
    };
    let permit = evaluate_sandbox_step_authorization(&authz_req, &state.signer)
        .map_err(|e| HttpEvalError::Internal(format!("failed to sign sandbox step permit: {e}")))?;
    let (leaf_idx, root_hex) = state
        .lock_recorder()
        .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
        .record_raw_leaf(&permit.merkle_leaf_bytes());
    let status = if permit.allowed {
        "200 OK"
    } else {
        "403 Forbidden"
    };
    Ok((
        status,
        SandboxStepHttpResponse {
            allowed: permit.allowed,
            quarantined: permit.quarantined,
            mode: permit.operational_mode,
            step_index: permit.step_index,
            denial_reasons: permit.denial_reasons,
            merkle_leaf_index: leaf_idx,
            merkle_root_sha384: root_hex,
            algorithm: permit.algorithm,
            verifying_key_hex: permit.verifying_key_hex,
            signature_hex: permit.signature_hex,
        },
    ))
}

fn evaluate_lease_attenuate_http(
    req: &AttenuateLeaseHttpRequest,
    state: &GateState,
) -> Result<(&'static str, AttenuateLeaseHttpResponse), HttpEvalError> {
    let Some(pool) = parse_trust_tier(&req.requested.allowed_pool) else {
        let leaf = format!("lease-deny|{}|invalid_pool", req.requested.lease_id);
        let (idx, root) = state
            .lock_recorder()
            .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
            .record_raw_leaf(leaf.as_bytes());
        return Ok((
            "403 Forbidden",
            AttenuateLeaseHttpResponse {
                allowed: false,
                lease: None,
                error: Some("invalid allowed_pool".to_string()),
                merkle_leaf_index: idx,
                merkle_root_sha384: root,
            },
        ));
    };
    let requested_dom = CapabilityLease {
        lease_id: req.requested.lease_id.clone(),
        issuer_spiffe_id: req.requested.issuer_spiffe_id.clone(),
        subject_spiffe_id: req.requested.subject_spiffe_id.clone(),
        allowed_pool: pool,
        allowed_secret_schemes: req.requested.allowed_secret_schemes.clone(),
        allow_network: req.requested.allow_network,
        allowed_mounts: req.requested.allowed_mounts.clone(),
        issued_at_unix_s: req.requested.issued_at_unix_s,
        expires_at_unix_s: req.requested.expires_at_unix_s,
        parent_lease_sha384: None,
    };
    match mint_or_attenuate_lease(
        req.parent_lease.as_ref(),
        &requested_dom,
        req.now_unix_s,
        &state.signer,
    ) {
        Ok(signed) => {
            let (idx, root) = state
                .lock_recorder()
                .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
                .record_raw_leaf(&signed.merkle_leaf_bytes());
            Ok((
                "200 OK",
                AttenuateLeaseHttpResponse {
                    allowed: true,
                    lease: Some(signed),
                    error: None,
                    merkle_leaf_index: idx,
                    merkle_root_sha384: root,
                },
            ))
        }
        Err(e) => {
            let leaf = format!("lease-deny|{}|{}", req.requested.lease_id, e);
            let (idx, root) = state
                .lock_recorder()
                .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
                .record_raw_leaf(leaf.as_bytes());
            Ok((
                "403 Forbidden",
                AttenuateLeaseHttpResponse {
                    allowed: false,
                    lease: None,
                    error: Some(e.to_string()),
                    merkle_leaf_index: idx,
                    merkle_root_sha384: root,
                },
            ))
        }
    }
}

fn evaluate_oci_image_admit_http(
    req: &AdmitOciImageHttpRequest,
    state: &GateState,
) -> Result<(&'static str, AdmitOciImageHttpResponse), HttpEvalError> {
    let trusted_root_bytes = if let Some(ref pinned) = state.pinned_trusted_root {
        pinned.as_slice()
    } else if let Some(ref supplied) = req.trusted_root_json {
        supplied.as_bytes()
    } else {
        b""
    };
    match admit_oci_image(
        &req.image_ref,
        &req.allowed_digests,
        req.bundle_json.as_bytes(),
        trusted_root_bytes,
        &state.signer,
    ) {
        Ok((receipt_payload, receipt_signature_hex)) => {
            let leaf = format!(
                "oci-image-admit|{}|{}",
                req.image_ref,
                sha384_hex(receipt_payload.as_bytes())
            );
            let (idx, root) = state
                .lock_recorder()
                .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
                .record_raw_leaf(leaf.as_bytes());
            Ok((
                "200 OK",
                AdmitOciImageHttpResponse {
                    allowed: true,
                    image_ref: req.image_ref.clone(),
                    error: None,
                    receipt_payload,
                    receipt_signature_hex,
                    verifying_key_hex: state.signer.verifying_key_hex(),
                    merkle_leaf_index: idx,
                    merkle_root_sha384: root,
                },
            ))
        }
        Err(err) => {
            let msg = err.to_string();
            let leaf = format!("oci-image-deny|{}|{msg}", req.image_ref);
            let (idx, root) = state
                .lock_recorder()
                .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
                .record_raw_leaf(leaf.as_bytes());
            Ok((
                "403 Forbidden",
                AdmitOciImageHttpResponse {
                    allowed: false,
                    image_ref: req.image_ref.clone(),
                    error: Some(msg),
                    receipt_payload: String::new(),
                    receipt_signature_hex: String::new(),
                    verifying_key_hex: state.signer.verifying_key_hex(),
                    merkle_leaf_index: idx,
                    merkle_root_sha384: root,
                },
            ))
        }
    }
}

fn collect_pod_images(obj: &serde_json::Value) -> Vec<String> {
    let spec = obj
        .pointer("/spec/template/spec")
        .or_else(|| obj.get("spec"))
        .unwrap_or(&serde_json::Value::Null);
    let mut images = Vec::new();
    for field in ["initContainers", "containers", "ephemeralContainers"] {
        if let Some(arr) = spec.get(field).and_then(serde_json::Value::as_array) {
            for c in arr {
                if let Some(img) = c.get("image").and_then(serde_json::Value::as_str) {
                    images.push(img.trim().to_string());
                }
            }
        }
    }
    images
}

fn evaluate_k8s_admission_review_http(
    review: &serde_json::Value,
    state: &GateState,
) -> Result<(&'static str, serde_json::Value), HttpEvalError> {
    let req = review
        .get("request")
        .ok_or_else(|| HttpEvalError::Client("AdmissionReview missing 'request'".to_string()))?;
    let uid = req["uid"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            HttpEvalError::Client("AdmissionReview request missing 'uid'".to_string())
        })?;
    let obj = &req["object"];
    let images = collect_pod_images(obj);
    let deny = |reason: String,
                state: &GateState|
     -> Result<(&'static str, serde_json::Value), HttpEvalError> {
        let leaf = format!("k8s-admit-deny|{uid}|{reason}");
        let (idx, root) = state
            .lock_recorder()
            .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
            .record_raw_leaf(leaf.as_bytes());
        Ok((
            "200 OK",
            serde_json::json!({
                "apiVersion": "admission.k8s.io/v1",
                "kind": "AdmissionReview",
                "response": {
                    "uid": uid,
                    "allowed": false,
                    "status": {
                        "code": 403,
                        "message": reason
                    },
                    "auditAnnotations": {
                        "ckodex.io/merkle-leaf-index": idx.to_string(),
                        "ckodex.io/merkle-root-sha384": root
                    }
                }
            }),
        ))
    };

    if images.is_empty() {
        return deny(
            "no container images found in AdmissionReview object".to_string(),
            state,
        );
    }

    let annotations = obj
        .pointer("/metadata/annotations")
        .and_then(serde_json::Value::as_object);
    let bundles_raw = annotations
        .and_then(|a| a.get("ckodex.io/oci-signature-bundles"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let bundles: serde_json::Value = match serde_json::from_str::<serde_json::Value>(bundles_raw) {
        Ok(v) if v.is_object() => v,
        _ => {
            return deny(
                "missing or invalid ckodex.io/oci-signature-bundles annotation".to_string(),
                state,
            );
        }
    };
    let allowed_digests: Vec<String> = annotations
        .and_then(|a| a.get("ckodex.io/allowed-digests"))
        .and_then(serde_json::Value::as_str)
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let trusted_root_bytes: Vec<u8> = if let Some(ref pinned) = state.pinned_trusted_root {
        pinned.clone()
    } else if let Some(raw) = annotations
        .and_then(|a| a.get("ckodex.io/trusted-root"))
        .and_then(serde_json::Value::as_str)
    {
        raw.as_bytes().to_vec()
    } else {
        return deny(
            "no pinned trusted root or ckodex.io/trusted-root annotation present".to_string(),
            state,
        );
    };

    let mut receipt_hashes = Vec::with_capacity(images.len());
    for img in &images {
        let Some(bundle_val) = bundles.get(img) else {
            return deny(
                format!("missing ML-DSA-87 signature bundle for container image '{img}'"),
                state,
            );
        };
        let bundle_json = if let Some(s) = bundle_val.as_str() {
            s.to_string()
        } else {
            serde_json::to_string(bundle_val)
                .map_err(|e| HttpEvalError::Internal(format!("serialize bundle: {e}")))?
        };
        match admit_oci_image(
            img,
            &allowed_digests,
            bundle_json.as_bytes(),
            &trusted_root_bytes,
            &state.signer,
        ) {
            Ok((payload, _)) => receipt_hashes.push(sha384_hex(payload.as_bytes())),
            Err(err) => {
                return deny(format!("image '{img}' rejected: {err}"), state);
            }
        }
    }

    let leaf = format!(
        "k8s-admit-ok|{uid}|count={}|{}",
        images.len(),
        receipt_hashes.join(",")
    );
    let (idx, root) = state
        .lock_recorder()
        .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
        .record_raw_leaf(leaf.as_bytes());
    Ok((
        "200 OK",
        serde_json::json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "response": {
                "uid": uid,
                "allowed": true,
                "auditAnnotations": {
                    "ckodex.io/merkle-leaf-index": idx.to_string(),
                    "ckodex.io/merkle-root-sha384": root,
                    "ckodex.io/admitted-image-count": images.len().to_string()
                }
            }
        }),
    ))
}

fn evaluate_module_admit_http(
    req: &AdmitModuleHttpRequest,
    state: &GateState,
) -> Result<(&'static str, AdmitModuleHttpResponse), HttpEvalError> {
    let Some(req_pool) = parse_trust_tier(&req.manifest.required_pool) else {
        let leaf = format!("module-deny|{}|invalid_pool", req.manifest.module_ref);
        let (idx, root) = state
            .lock_recorder()
            .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
            .record_raw_leaf(leaf.as_bytes());
        return Ok((
            "403 Forbidden",
            AdmitModuleHttpResponse {
                allowed: false,
                module_ref: req.manifest.module_ref.clone(),
                error: Some("invalid required_pool".to_string()),
                receipt_signature_hex: String::new(),
                verifying_key_hex: state.signer.verifying_key_hex(),
                merkle_leaf_index: idx,
                merkle_root_sha384: root,
            },
        ));
    };
    let manifest_dom = ModuleCapabilityManifest {
        module_ref: req.manifest.module_ref.clone(),
        module_name: req.manifest.module_name.clone(),
        version: req.manifest.version.clone(),
        required_pool: req_pool,
        required_secret_schemes: req.manifest.required_secret_schemes.clone(),
        requires_network: req.manifest.requires_network,
        required_mounts: req.manifest.required_mounts.clone(),
        sbom_formats: req.manifest.sbom_formats.clone(),
    };
    let Some(effective_root_bytes) = state.pinned_trusted_root.as_deref() else {
        let (idx, root) = state
            .lock_recorder()
            .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
            .record_raw_leaf(b"module_admit_deny|unpinned_trusted_root");
        return Ok((
            "403 Forbidden",
            AdmitModuleHttpResponse {
                allowed: false,
                module_ref: req.manifest.module_ref.clone(),
                error: Some("pinned trusted root is not configured".to_string()),
                receipt_signature_hex: String::new(),
                verifying_key_hex: state.signer.verifying_key_hex(),
                merkle_leaf_index: idx,
                merkle_root_sha384: root,
            },
        ));
    };
    match admit_signed_module(
        &manifest_dom,
        &req.lease,
        req.bundle_json.as_bytes(),
        effective_root_bytes,
        req.now_unix_s,
        &state.signer,
    ) {
        Ok((payload, sig_hex)) => {
            let leaf = format!("{payload}|{sig_hex}");
            let (idx, root) = state
                .lock_recorder()
                .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
                .record_raw_leaf(leaf.as_bytes());
            Ok((
                "200 OK",
                AdmitModuleHttpResponse {
                    allowed: true,
                    module_ref: req.manifest.module_ref.clone(),
                    error: None,
                    receipt_signature_hex: sig_hex,
                    verifying_key_hex: state.signer.verifying_key_hex(),
                    merkle_leaf_index: idx,
                    merkle_root_sha384: root,
                },
            ))
        }
        Err(e) => {
            let leaf = format!("module-deny|{}|{}", req.manifest.module_ref, e);
            let (idx, root) = state
                .lock_recorder()
                .map_err(|m| HttpEvalError::Unavailable(m.to_string()))?
                .record_raw_leaf(leaf.as_bytes());
            Ok((
                "403 Forbidden",
                AdmitModuleHttpResponse {
                    allowed: false,
                    module_ref: req.manifest.module_ref.clone(),
                    error: Some(e.to_string()),
                    receipt_signature_hex: String::new(),
                    verifying_key_hex: state.signer.verifying_key_hex(),
                    merkle_leaf_index: idx,
                    merkle_root_sha384: root,
                },
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libdagger_domain::sha384_hex;
    use std::net::TcpStream;

    fn http_call(addr: SocketAddr, method: &str, path: &str, body: &str) -> (String, String) {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
        let status_line = head.lines().next().unwrap().to_string();
        (status_line, resp_body.to_string())
    }

    #[test]
    fn gate_server_authorizes_denies_checks_reuse_and_grows_merkle_ledger() {
        let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
        let srv = CkodexGateServer::start("127.0.0.1:0", signer, 64).unwrap();
        let addr = srv.local_addr();

        // 1. Initial health check
        let (st, h_body) = http_call(addr, "GET", "/healthz", "");
        assert!(st.contains("200 OK"));
        let health: LedgerRootResponse = serde_json::from_str(&h_body).unwrap();
        assert_eq!(health.receipt_count, 0);

        // 2. Protected route with pinned @sha256: artifact passes
        let good_req = serde_json::to_string(&RouteAuthzRequest {
            spiffe_id: "spiffe://ckodex.internal/ci/protected/main".to_string(),
            branch_tier: "protected".to_string(),
            workspace: "org/dagger-stack".to_string(),
            check_target: "security-gate".to_string(),
            policy_epoch: "epoch-2026-12".to_string(),
            artifact_ref: Some("registry.internal.corp/app@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6".to_string()),
            anti_violations: Vec::new(),
            scope_lease_id: None,
        })
        .unwrap();
        let (st, ok_body) = http_call(addr, "POST", "/v1/authorize-route", &good_req);
        assert!(st.contains("200 OK"));
        let ok_resp: RouteAuthzResponse = serde_json::from_str(&ok_body).unwrap();
        assert!(ok_resp.allowed);
        assert_eq!(ok_resp.decision, "ADMIT");
        assert_eq!(ok_resp.merkle_leaf_index, 0);

        // 3. Mutable :latest tag fails closed with 403
        let mut_req = serde_json::to_string(&RouteAuthzRequest {
            spiffe_id: "spiffe://ckodex.internal/ci/protected/main".to_string(),
            branch_tier: "protected".to_string(),
            workspace: "org/dagger-stack".to_string(),
            check_target: "security-gate".to_string(),
            policy_epoch: "epoch-2026-12".to_string(),
            artifact_ref: Some("registry.internal.corp/app:latest".to_string()),
            anti_violations: Vec::new(),
            scope_lease_id: None,
        })
        .unwrap();
        let (st, bad_body) = http_call(addr, "POST", "/v1/authorize-route", &mut_req);
        assert!(st.contains("403 Forbidden"));
        let bad_resp: RouteAuthzResponse = serde_json::from_str(&bad_body).unwrap();
        assert!(!bad_resp.allowed);
        assert_eq!(bad_resp.merkle_leaf_index, 1);

        // 4. PR SPIFFE escalation to protected pool fails closed with 403
        let esc_req = serde_json::to_string(&RouteAuthzRequest {
            spiffe_id: "spiffe://ckodex.internal/ci/pr/runner".to_string(),
            branch_tier: "protected".to_string(),
            workspace: "org/dagger-stack".to_string(),
            check_target: "security-gate".to_string(),
            policy_epoch: "epoch-2026-12".to_string(),
            artifact_ref: None,
            anti_violations: Vec::new(),
            scope_lease_id: None,
        })
        .unwrap();
        let (st, esc_body) = http_call(addr, "POST", "/v1/authorize-route", &esc_req);
        assert!(st.contains("403 Forbidden"));
        let esc_resp: RouteAuthzResponse = serde_json::from_str(&esc_body).unwrap();
        assert!(!esc_resp.allowed);

        // 5. Anti-invariant fails closed with SAFE_HOLD + DECOHERENT
        let anti_req = serde_json::to_string(&RouteAuthzRequest {
            spiffe_id: "spiffe://ckodex.internal/ci/protected/main".to_string(),
            branch_tier: "protected".to_string(),
            workspace: "org/dagger-stack".to_string(),
            check_target: "security-gate".to_string(),
            policy_epoch: "epoch-2026-12".to_string(),
            artifact_ref: None,
            anti_violations: vec!["EXECUTING+LEASE_REVOKED".to_string()],
            scope_lease_id: None,
        })
        .unwrap();
        let (st, anti_body) = http_call(addr, "POST", "/v1/authorize-route", &anti_req);
        assert!(st.contains("403 Forbidden"));
        let anti_resp: RouteAuthzResponse = serde_json::from_str(&anti_body).unwrap();
        assert_eq!(anti_resp.mode, "SAFE_HOLD");
        assert_eq!(anti_resp.coherence, "DECOHERENT");

        // 6. Cache reuse permit check (matching epochs -> 200; stale epoch -> 403)
        let cap = sha384_hex(b"cap");
        let inp = sha384_hex(b"inp");
        let rt = sha384_hex(b"rt");
        let reuse_ok_json = serde_json::to_string(&CacheReuseHttpRequest {
            entry_key: ok_resp.cache_partition.clone(),
            entry_capsule_sha384: cap.clone(),
            entry_input_commitments_sha384: inp.clone(),
            entry_runtime_sha384: rt.clone(),
            entry_policy_epoch: "pol-v1".to_string(),
            entry_trust_epoch: "trust-v1".to_string(),
            entry_trust_tier: "isolated-pr-ro".to_string(),
            entry_state_coherent: true,
            created_at_unix_s: 10,
            expires_at_unix_s: 500,
            invalidated: false,
            invalidation_reason: None,
            target_capsule_sha384: cap.clone(),
            input_commitments_sha384: inp.clone(),
            runtime_sha384: rt.clone(),
            current_policy_epoch: "pol-v1".to_string(),
            current_trust_epoch: "trust-v1".to_string(),
            target_tier: "isolated-pr-ro".to_string(),
            now_unix_s: 100,
        })
        .unwrap();
        let (st, r_ok) = http_call(addr, "POST", "/v1/cache-reuse", &reuse_ok_json);
        assert!(st.contains("200 OK"));
        let r_ok_parsed: CacheReuseHttpResponse = serde_json::from_str(&r_ok).unwrap();
        assert!(r_ok_parsed.allow_reuse);

        let reuse_stale_json = serde_json::to_string(&CacheReuseHttpRequest {
            entry_key: ok_resp.cache_partition,
            entry_capsule_sha384: cap.clone(),
            entry_input_commitments_sha384: inp.clone(),
            entry_runtime_sha384: rt.clone(),
            entry_policy_epoch: "pol-v1".to_string(),
            entry_trust_epoch: "trust-v1".to_string(),
            entry_trust_tier: "isolated-pr-ro".to_string(),
            entry_state_coherent: true,
            created_at_unix_s: 10,
            expires_at_unix_s: 500,
            invalidated: false,
            invalidation_reason: None,
            target_capsule_sha384: cap,
            input_commitments_sha384: inp,
            runtime_sha384: rt,
            current_policy_epoch: "pol-v2".to_string(),
            current_trust_epoch: "trust-v1".to_string(),
            target_tier: "isolated-pr-ro".to_string(),
            now_unix_s: 100,
        })
        .unwrap();
        let (st, r_bad) = http_call(addr, "POST", "/v1/cache-reuse", &reuse_stale_json);
        assert!(st.contains("403 Forbidden"));
        let r_bad_parsed: CacheReuseHttpResponse = serde_json::from_str(&r_bad).unwrap();
        assert!(!r_bad_parsed.allow_reuse);

        // 7. Embedded Microsoft regorus evaluation via HTTP (/v1/evaluate-policy)
        let rego_bad = serde_json::json!({
            "policy": "supply_chain",
            "input": {
                "build": {"offline": true},
                "sbom": {"formats": ["cyclonedx-1.5"], "components": []},
                "dagger_lock": {"references": []},
                "anti_violations": []
            }
        });
        let (st, rego_body) = http_call(addr, "POST", "/v1/evaluate-policy", &rego_bad.to_string());
        assert!(st.contains("403 Forbidden"));
        let rego_parsed: PolicyEvalHttpResponse = serde_json::from_str(&rego_body).unwrap();
        assert!(!rego_parsed.allowed);
        assert_eq!(
            rego_parsed.denies,
            vec!["MISSING_SBOM_FORMAT: cyclonedx-1.7 is mandatory"]
        );

        // 8. Leased Scope Rego evaluation via HTTP (/v1/evaluate-policy)
        let scope_ok = serde_json::json!({
            "policy": "leased_scope",
            "input": {
                "derive": {
                    "parent_pool_rank": 3,
                    "child_pool_rank": 2,
                    "parent_allow_network": false,
                    "child_allow_network": false,
                    "parent_deadline_remaining_ms": 10000,
                    "child_deadline_ms": 5000,
                    "parent_budget_steps_remaining": 10,
                    "child_budget_steps": 4,
                    "parent_budget_wall_ms_remaining": 10000,
                    "child_budget_wall_ms": 5000,
                    "parent_phase": "serving",
                    "parent_cancelled": false
                }
            }
        });
        let (st, s_ok_body) = http_call(addr, "POST", "/v1/evaluate-policy", &scope_ok.to_string());
        assert!(st.contains("200 OK"), "got {st}: {s_ok_body}");
        let s_ok_parsed: PolicyEvalHttpResponse = serde_json::from_str(&s_ok_body).unwrap();
        assert!(s_ok_parsed.allowed);
        assert!(s_ok_parsed.denies.is_empty());

        let scope_bad = serde_json::json!({
            "policy": "leased_scope",
            "input": {
                "derive": {
                    "parent_pool_rank": 1,
                    "child_pool_rank": 2,
                    "parent_phase": "draining"
                }
            }
        });
        let (st, s_bad_body) =
            http_call(addr, "POST", "/v1/evaluate-policy", &scope_bad.to_string());
        assert!(st.contains("403 Forbidden"), "got {st}: {s_bad_body}");
        let s_bad_parsed: PolicyEvalHttpResponse = serde_json::from_str(&s_bad_body).unwrap();
        assert!(!s_bad_parsed.allowed);
        assert!(
            s_bad_parsed
                .denies
                .iter()
                .any(|m| m.contains("I4 violation"))
        );

        // 9. Merkle ledger recorded all 9 evaluations (4 route + 2 reuse + 3 regorus)
        let (st, root_body) = http_call(addr, "GET", "/v1/ledger/root", "");
        assert!(st.contains("200 OK"));
        let root_resp: LedgerRootResponse = serde_json::from_str(&root_body).unwrap();
        assert_eq!(root_resp.receipt_count, 9);
        assert_eq!(
            root_resp.merkle_root_sha384,
            s_bad_parsed.merkle_root_sha384
        );

        srv.shutdown();
    }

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
        drop(g2);
        drop(g3);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn gate_server_enforces_413_400_and_404_http_boundaries() {
        let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
        let srv = CkodexGateServer::start("127.0.0.1:0", signer, 64).unwrap();
        let addr = srv.local_addr();

        let send_raw = |raw: &str| -> String {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream.write_all(raw.as_bytes()).unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).unwrap();
            resp
        };

        let too_large = send_raw(
            "POST /v1/authorize-route HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9999999\r\nConnection: close\r\n\r\n",
        );
        assert!(too_large.contains("413 Payload Too Large"));

        let bad_cl = send_raw(
            "POST /v1/authorize-route HTTP/1.1\r\nHost: localhost\r\nContent-Length: nope\r\nConnection: close\r\n\r\n",
        );
        assert!(bad_cl.contains("400 Bad Request"));

        let (st_404, _) = http_call(addr, "GET", "/does-not-exist", "");
        assert!(st_404.contains("404 Not Found"));

        srv.shutdown();
    }

    #[test]
    fn gate_server_attenuates_leases_and_admits_signed_modules() {
        use libdagger_adapters::{OFFLINE_BUNDLE_CONTEXT, SignedOfflineBundle};

        let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
        let mod_signer = MlDsa87Signer::generate_random().unwrap();
        let mod_vk_sha384 = sha384_hex(&hex::decode(mod_signer.verifying_key_hex()).unwrap());
        let trusted_root = format!(
            r#"{{"offlineOnly":true,"tufRequired":false,"tlogs":[{{"hashAlgorithm":"SHA2_384"}}],"trustedSigners":[{{"id":"spiffe://ckodex.internal/ci/signer/modules","algorithm":"ML-DSA-87","verifyingKeySha384":"{mod_vk_sha384}"}}]}}"#
        );
        let srv = CkodexGateServer::start_with_config(
            "127.0.0.1:0",
            signer,
            64,
            None,
            Some(trusted_root.as_bytes().to_vec()),
        )
        .unwrap();
        let addr = srv.local_addr();

        // 1. Mint root protected-rw lease
        let root_req = serde_json::to_string(&AttenuateLeaseHttpRequest {
            parent_lease: None,
            requested: LeaseSpecDto {
                lease_id: "root-01".to_string(),
                issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
                subject_spiffe_id: "spiffe://ckodex.internal/ci/protected/main".to_string(),
                allowed_pool: "protected-rw".to_string(),
                allowed_secret_schemes: vec!["vault://".to_string(), "env://".to_string()],
                allow_network: false,
                allowed_mounts: vec!["/workspace/".to_string()],
                issued_at_unix_s: 100,
                expires_at_unix_s: 1000,
            },
            now_unix_s: 150,
        })
        .unwrap();
        let (st, root_body) = http_call(addr, "POST", "/v1/lease/attenuate", &root_req);
        assert!(st.contains("200 OK"));
        let root_resp: AttenuateLeaseHttpResponse = serde_json::from_str(&root_body).unwrap();
        assert!(root_resp.allowed);
        let root_lease = root_resp.lease.unwrap();
        root_lease.verify().unwrap();

        // 2. Attenuate to isolated-pr-ro child lease
        let child_req = serde_json::to_string(&AttenuateLeaseHttpRequest {
            parent_lease: Some(root_lease.clone()),
            requested: LeaseSpecDto {
                lease_id: "child-01".to_string(),
                issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
                subject_spiffe_id: "spiffe://ckodex.internal/ci/pr/runner".to_string(),
                allowed_pool: "isolated-pr-ro".to_string(),
                allowed_secret_schemes: vec!["vault://".to_string()],
                allow_network: false,
                allowed_mounts: vec!["/workspace/mod".to_string()],
                issued_at_unix_s: 150,
                expires_at_unix_s: 500,
            },
            now_unix_s: 160,
        })
        .unwrap();
        let (st, child_body) = http_call(addr, "POST", "/v1/lease/attenuate", &child_req);
        assert!(st.contains("200 OK"));
        let child_resp: AttenuateLeaseHttpResponse = serde_json::from_str(&child_body).unwrap();
        let child_lease = child_resp.lease.unwrap();
        assert!(child_lease.parent_lease_sha384.is_some());

        // 3. Reject escalation (child -> protected-rw)
        let esc_req = serde_json::to_string(&AttenuateLeaseHttpRequest {
            parent_lease: Some(child_lease.clone()),
            requested: LeaseSpecDto {
                lease_id: "esc-01".to_string(),
                issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
                subject_spiffe_id: "spiffe://ckodex.internal/ci/protected/main".to_string(),
                allowed_pool: "protected-rw".to_string(),
                allowed_secret_schemes: vec!["vault://".to_string()],
                allow_network: false,
                allowed_mounts: vec!["/workspace/mod".to_string()],
                issued_at_unix_s: 160,
                expires_at_unix_s: 400,
            },
            now_unix_s: 170,
        })
        .unwrap();
        let (st, _) = http_call(addr, "POST", "/v1/lease/attenuate", &esc_req);
        assert!(st.contains("403 Forbidden"));

        // 4. Admit valid pinned signed module against attenuated lease
        let mod_ref = "registry.internal.corp/modules/rust-ci@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
        let payload_sha384 = sha384_hex(b"module-slsa-v1");
        let sig = mod_signer
            .sign_with_context(
                format!("{mod_ref}|{payload_sha384}").as_bytes(),
                OFFLINE_BUNDLE_CONTEXT,
            )
            .unwrap();
        let bundle_json = serde_json::to_string(&SignedOfflineBundle {
            artifact_digest_ref: mod_ref.to_string(),
            algorithm: "ML-DSA-87".to_string(),
            payload_sha384,
            verifying_key_hex: mod_signer.verifying_key_hex(),
            signature_hex: hex::encode(sig),
        })
        .unwrap();
        let admit_ok = serde_json::to_string(&AdmitModuleHttpRequest {
            manifest: ModuleManifestDto {
                module_ref: mod_ref.to_string(),
                module_name: "rust-ci".to_string(),
                version: "1.0.0".to_string(),
                required_pool: "isolated-pr-ro".to_string(),
                required_secret_schemes: vec!["vault://".to_string()],
                requires_network: false,
                required_mounts: vec!["/workspace/mod".to_string()],
                sbom_formats: vec!["cyclonedx-1.7".to_string()],
            },
            lease: child_lease.clone(),
            bundle_json: bundle_json.clone(),
            now_unix_s: 200,
        })
        .unwrap();
        let (st, admit_body) = http_call(addr, "POST", "/v1/module/admit", &admit_ok);
        assert!(st.contains("200 OK"), "status={st} body={admit_body}");
        let admit_resp: AdmitModuleHttpResponse = serde_json::from_str(&admit_body).unwrap();
        assert!(admit_resp.allowed);

        // 5. Deny module requiring undeclared secret scheme
        let admit_bad = serde_json::to_string(&AdmitModuleHttpRequest {
            manifest: ModuleManifestDto {
                module_ref: mod_ref.to_string(),
                module_name: "rust-ci".to_string(),
                version: "1.0.0".to_string(),
                required_pool: "isolated-pr-ro".to_string(),
                required_secret_schemes: vec!["aws+sm://".to_string()],
                requires_network: false,
                required_mounts: vec!["/workspace/mod".to_string()],
                sbom_formats: vec!["cyclonedx-1.7".to_string()],
            },
            lease: child_lease,
            bundle_json,
            now_unix_s: 200,
        })
        .unwrap();
        let (st, _) = http_call(addr, "POST", "/v1/module/admit", &admit_bad);
        assert!(st.contains("403 Forbidden"));

        srv.shutdown();
    }

    #[test]
    fn cas_authorize_endpoint_enforces_warm_read_and_quarantines_poisoning() {
        let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
        let srv = CkodexGateServer::start("127.0.0.1:0", signer, 16).unwrap();
        let addr = srv.local_addr();

        let cap = sha384_hex(b"cas-cap");
        let inp = sha384_hex(b"cas-inp");
        let rt = sha384_hex(b"cas-rt");
        let entry = CasAccessEntryDto {
            key: "/v2/ckodex-test/cas/blobs/sha256:abc".to_string(),
            capsule_sha384: cap.clone(),
            input_commitments_sha384: inp.clone(),
            runtime_sha384: rt.clone(),
            policy_epoch: "epoch-2026-04".to_string(),
            trust_epoch: "trust-2026-04".to_string(),
            trust_tier: "protected-rw".to_string(),
            state_coherent: true,
            created_at_unix_s: 100,
            expires_at_unix_s: 2000,
            invalidated: false,
            invalidation_reason: None,
        };

        // 1. protected-rw write -> 200 OK
        let rw_req = serde_json::to_string(&CasAccessHttpRequest {
            caller_spiffe_id: "spiffe://ckodex.internal/engines/protected-rw".to_string(),
            caller_tier: "protected-rw".to_string(),
            mode: "read-write".to_string(),
            object_key: entry.key.clone(),
            target_capsule_sha384: cap.clone(),
            input_commitments_sha384: inp.clone(),
            runtime_sha384: rt.clone(),
            current_policy_epoch: "epoch-2026-04".to_string(),
            current_trust_epoch: "trust-2026-04".to_string(),
            now_unix_s: 200,
            entry: None,
        })
        .unwrap();
        let (st, body) = http_call(addr, "POST", "/v1/cas/authorize", &rw_req);
        assert!(st.contains("200 OK"), "status={st} body={body}");
        let resp: CasAccessHttpResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.allowed);
        assert_eq!(resp.mode, "NORMAL");
        assert_eq!(resp.merkle_leaf_index, 0);

        // 2. isolated-pr-ro warm read of protected-rw entry -> 200 OK
        let pr_read_req = serde_json::to_string(&CasAccessHttpRequest {
            caller_spiffe_id: "spiffe://ckodex.internal/engines/isolated-pr-ro".to_string(),
            caller_tier: "isolated-pr-ro".to_string(),
            mode: "read-only".to_string(),
            object_key: entry.key.clone(),
            target_capsule_sha384: cap.clone(),
            input_commitments_sha384: inp.clone(),
            runtime_sha384: rt.clone(),
            current_policy_epoch: "epoch-2026-04".to_string(),
            current_trust_epoch: "trust-2026-04".to_string(),
            now_unix_s: 250,
            entry: Some(entry.clone()),
        })
        .unwrap();
        let (st, body) = http_call(addr, "POST", "/v1/cas/authorize", &pr_read_req);
        assert!(st.contains("200 OK"), "status={st} body={body}");
        let resp: CasAccessHttpResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.allowed);
        assert_eq!(resp.merkle_leaf_index, 1);

        // 3. isolated-pr-ro write -> 403 Forbidden + QUARANTINED
        let pr_write_req = serde_json::to_string(&CasAccessHttpRequest {
            caller_spiffe_id: "spiffe://ckodex.internal/engines/isolated-pr-ro".to_string(),
            caller_tier: "isolated-pr-ro".to_string(),
            mode: "read-write".to_string(),
            object_key: entry.key.clone(),
            target_capsule_sha384: cap.clone(),
            input_commitments_sha384: inp.clone(),
            runtime_sha384: rt.clone(),
            current_policy_epoch: "epoch-2026-04".to_string(),
            current_trust_epoch: "trust-2026-04".to_string(),
            now_unix_s: 260,
            entry: None,
        })
        .unwrap();
        let (st, body) = http_call(addr, "POST", "/v1/cas/authorize", &pr_write_req);
        assert!(st.contains("403 Forbidden"), "status={st} body={body}");
        let resp: CasAccessHttpResponse = serde_json::from_str(&body).unwrap();
        assert!(!resp.allowed);
        assert!(resp.poisoning_attempt);
        assert_eq!(resp.mode, "QUARANTINED");

        // 4. Stale policy epoch on isolated-pr-ro read -> 403 Forbidden + SAFE_HOLD
        let stale_req = serde_json::to_string(&CasAccessHttpRequest {
            caller_spiffe_id: "spiffe://ckodex.internal/engines/isolated-pr-ro".to_string(),
            caller_tier: "isolated-pr-ro".to_string(),
            mode: "read-only".to_string(),
            object_key: entry.key.clone(),
            target_capsule_sha384: cap,
            input_commitments_sha384: inp,
            runtime_sha384: rt,
            current_policy_epoch: "epoch-stale".to_string(),
            current_trust_epoch: "trust-2026-04".to_string(),
            now_unix_s: 270,
            entry: Some(entry),
        })
        .unwrap();
        let (st, body) = http_call(addr, "POST", "/v1/cas/authorize", &stale_req);
        assert!(st.contains("403 Forbidden"), "status={st} body={body}");
        let resp: CasAccessHttpResponse = serde_json::from_str(&body).unwrap();
        assert!(!resp.allowed);
        assert!(!resp.poisoning_attempt);
        assert_eq!(resp.mode, "SAFE_HOLD");

        srv.shutdown();
    }

    #[test]
    fn sandbox_authorize_step_endpoint_enforces_leases_budgets_and_quarantines_breakouts() {
        let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
        let srv = CkodexGateServer::start("127.0.0.1:0", signer, 16).unwrap();
        let addr = srv.local_addr();

        let mint = |pool: &str, subject: &str| -> SignedCapabilityLease {
            let body = serde_json::to_string(&AttenuateLeaseHttpRequest {
                parent_lease: None,
                requested: LeaseSpecDto {
                    lease_id: format!("lease-{pool}"),
                    issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
                    subject_spiffe_id: subject.to_string(),
                    allowed_pool: pool.to_string(),
                    allowed_secret_schemes: vec![],
                    allow_network: false,
                    allowed_mounts: vec!["/workspace".to_string()],
                    issued_at_unix_s: 100,
                    expires_at_unix_s: 1000,
                },
                now_unix_s: 150,
            })
            .unwrap();
            let (st, resp_body) = http_call(addr, "POST", "/v1/lease/attenuate", &body);
            assert!(st.contains("200 OK"), "mint failed: {st} {resp_body}");
            let resp: AttenuateLeaseHttpResponse = serde_json::from_str(&resp_body).unwrap();
            resp.lease.unwrap()
        };

        let sandbox_lease = mint("untrusted-sandbox", "spiffe://ckodex.internal/agents/coder");
        let rw_lease = mint(
            "protected-rw",
            "spiffe://ckodex.internal/engines/protected-rw",
        );
        let policy = SandboxPolicyDto {
            allowed_base_images: vec![
                "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6".to_string(),
            ],
            allow_network: false,
            forbid_dagger_in_dagger: true,
            forbid_insecure_root_capabilities: true,
            allowed_command_prefixes: vec!["cargo".to_string()],
            denied_command_patterns: vec!["curl".to_string(), "sudo".to_string()],
            writable_workspace_prefix: "/workspace".to_string(),
            budget: SandboxBudgetDto {
                max_steps: 2,
                max_wall_secs: 600,
                max_checkpoints: 10,
                max_branches: 4,
                max_output_bytes: 4096,
                max_cpu_millicores: 2000,
                max_memory_mib: 2048,
            },
        };

        // 1. Valid step -> 200 OK
        let ok_req = serde_json::to_string(&SandboxStepHttpRequest {
            session_id: "sess-1".to_string(),
            agent_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
            branch_name: "main".to_string(),
            lease: sandbox_lease.clone(),
            policy: policy.clone(),
            argv: vec!["cargo".to_string(), "--version".to_string()],
            working_dir: "/workspace".to_string(),
            total_steps: 0,
            checkpoint_count: 1,
            started_at_unix_s: 150,
            now_unix_s: 200,
            scope_lease_id: None,
        })
        .unwrap();
        let (st, body) = http_call(addr, "POST", "/v1/sandbox/authorize-step", &ok_req);
        assert!(st.contains("200 OK"), "status={st} body={body}");
        let resp: SandboxStepHttpResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.allowed);
        assert_eq!(resp.mode, "NORMAL");

        // 2. Breakout curl -> 403 QUARANTINED
        let breakout_req = serde_json::to_string(&SandboxStepHttpRequest {
            session_id: "sess-1".to_string(),
            agent_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
            branch_name: "main".to_string(),
            lease: sandbox_lease.clone(),
            policy: policy.clone(),
            argv: vec!["curl".to_string(), "https://evil.example".to_string()],
            working_dir: "/workspace".to_string(),
            total_steps: 1,
            checkpoint_count: 2,
            started_at_unix_s: 150,
            now_unix_s: 210,
            scope_lease_id: None,
        })
        .unwrap();
        let (st, body) = http_call(addr, "POST", "/v1/sandbox/authorize-step", &breakout_req);
        assert!(st.contains("403 Forbidden"), "status={st} body={body}");
        let resp: SandboxStepHttpResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.quarantined);
        assert_eq!(resp.mode, "QUARANTINED");

        // 3. protected-rw lease -> 403 QUARANTINED
        let rw_req = serde_json::to_string(&SandboxStepHttpRequest {
            session_id: "sess-1".to_string(),
            agent_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
            branch_name: "main".to_string(),
            lease: rw_lease,
            policy: policy.clone(),
            argv: vec!["cargo".to_string(), "--version".to_string()],
            working_dir: "/workspace".to_string(),
            total_steps: 0,
            checkpoint_count: 1,
            started_at_unix_s: 150,
            now_unix_s: 215,
            scope_lease_id: None,
        })
        .unwrap();
        let (st, body) = http_call(addr, "POST", "/v1/sandbox/authorize-step", &rw_req);
        assert!(st.contains("403 Forbidden"), "status={st} body={body}");
        let resp: SandboxStepHttpResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.quarantined);
        assert_eq!(resp.mode, "QUARANTINED");

        // 4. Budget exhausted -> 403 SAFE_HOLD
        let budget_req = serde_json::to_string(&SandboxStepHttpRequest {
            session_id: "sess-1".to_string(),
            agent_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
            branch_name: "main".to_string(),
            lease: sandbox_lease,
            policy,
            argv: vec!["cargo".to_string(), "--version".to_string()],
            working_dir: "/workspace".to_string(),
            total_steps: 2,
            checkpoint_count: 3,
            started_at_unix_s: 150,
            now_unix_s: 220,
            scope_lease_id: None,
        })
        .unwrap();
        let (st, body) = http_call(addr, "POST", "/v1/sandbox/authorize-step", &budget_req);
        assert!(st.contains("403 Forbidden"), "status={st} body={body}");
        let resp: SandboxStepHttpResponse = serde_json::from_str(&body).unwrap();
        assert!(!resp.quarantined);
        assert_eq!(resp.mode, "SAFE_HOLD");

        srv.shutdown();
    }

    #[test]
    fn scope_registry_cascade_heartbeat_reset_and_sandbox_gate() {
        use libdagger_adapters::SignedResetEvidence;
        use libdagger_domain::ResetEvidence;

        let reset_signer = MlDsa87Signer::generate_random().unwrap();
        let reset_vk_sha384 = sha384_hex(&hex::decode(reset_signer.verifying_key_hex()).unwrap());
        let trusted_root = format!(
            r#"{{"offlineOnly":true,"tufRequired":false,"tlogs":[{{"hashAlgorithm":"SHA2_384"}}],"trustedSigners":[{{"id":"spiffe://ckodex.internal/ci/signer/modules","algorithm":"ML-DSA-87","verifyingKeySha384":"{reset_vk_sha384}"}}],"resetAuthorities":[{{"actor":"human:secops","algorithm":"ML-DSA-87","verifyingKeySha384":"{reset_vk_sha384}"}}]}}"#
        );
        let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
        let srv = CkodexGateServer::start_with_config(
            "127.0.0.1:0",
            signer,
            16,
            None,
            Some(trusted_root.into_bytes()),
        )
        .unwrap();
        let addr = srv.local_addr();

        // Register parent + child
        let reg_p = serde_json::json!({
            "lease_id": "p1",
            "scope_urn": "urn:ckx:scope:p1",
            "subject_spiffe_id": "spiffe://ckodex.internal/ci/protected/runner",
            "revocable_by": ["spiffe://ckodex.internal/secops/oncall"],
            "heartbeat_interval_ms": 200,
            "deadline_remaining_ms": 60000,
            "traceparent": "00-11111111111111111111111111111111-1111111111111111-01"
        })
        .to_string();
        let (st, body) = http_call(addr, "POST", "/v1/scope/register", &reg_p);
        assert!(st.contains("200 OK"), "status={st} body={body}");

        let reg_c = serde_json::json!({
            "lease_id": "c1",
            "parent_lease_id": "p1",
            "scope_urn": "urn:ckx:scope:c1",
            "subject_spiffe_id": "spiffe://ckodex.internal/agents/coder",
            "heartbeat_interval_ms": 200,
            "deadline_remaining_ms": 30000,
            "traceparent": "00-11111111111111111111111111111111-2222222222222222-01"
        })
        .to_string();
        let (st, body) = http_call(addr, "POST", "/v1/scope/register", &reg_c);
        assert!(st.contains("200 OK"), "status={st} body={body}");

        // Heartbeat alive on child
        let (st, hb_ok) = http_call(addr, "POST", "/v1/scope/heartbeat", r#"{"lease_id":"c1"}"#);
        assert!(st.contains("200 OK"));
        let hb_v: serde_json::Value = serde_json::from_str(&hb_ok).unwrap();
        assert_eq!(hb_v["alive"], true);

        // Unauthorized revoke denied
        let unauth_rev = serde_json::json!({
            "lease_id": "p1",
            "actor_spiffe_id": "spiffe://ckodex.internal/agents/rogue",
            "cause_kind": "quarantine",
            "detail": "spoof"
        })
        .to_string();
        let (st, _) = http_call(addr, "POST", "/v1/scope/revoke", &unauth_rev);
        assert!(st.contains("403 Forbidden"));

        // Authorized quarantine on parent cascades to child
        let rev = serde_json::json!({
            "lease_id": "p1",
            "actor_spiffe_id": "spiffe://ckodex.internal/secops/oncall",
            "cause_kind": "quarantine",
            "detail": "incident-42"
        })
        .to_string();
        let (st, rev_body) = http_call(addr, "POST", "/v1/scope/revoke", &rev);
        assert!(st.contains("200 OK"), "status={st} body={rev_body}");
        let rev_v: serde_json::Value = serde_json::from_str(&rev_body).unwrap();
        assert_eq!(rev_v["quarantined"], true);
        assert_eq!(rev_v["cascaded_descendants"][0], "c1");
        let q_sha = rev_v["quarantine_receipt_sha384"]
            .as_str()
            .unwrap()
            .to_string();

        // Heartbeat on child reports quarantined
        let (st, hb_q) = http_call(addr, "POST", "/v1/scope/heartbeat", r#"{"lease_id":"c1"}"#);
        assert!(st.contains("200 OK"));
        let hbq_v: serde_json::Value = serde_json::from_str(&hb_q).unwrap();
        assert_eq!(hbq_v["alive"], false);
        assert_eq!(hbq_v["revoked"], true);
        assert_eq!(hbq_v["quarantined"], true);

        // Status endpoint exposes quarantined state
        let (st, status_body) = http_call(addr, "GET", "/v1/scope/status/c1", "");
        assert!(st.contains("200 OK"));
        let sv: serde_json::Value = serde_json::from_str(&status_body).unwrap();
        assert_eq!(sv["quarantined"], true);

        // Sandbox step bound to c1 is denied fail-closed
        let sbx_lease = mint_or_attenuate_lease(
            None,
            &CapabilityLease {
                lease_id: "sbx-l".to_string(),
                issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
                subject_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
                allowed_pool: CacheTrustTier::UntrustedSandbox,
                allowed_secret_schemes: vec![],
                allow_network: false,
                allowed_mounts: vec!["/workspace".to_string()],
                issued_at_unix_s: 100,
                expires_at_unix_s: 500,
                parent_lease_sha384: None,
            },
            150,
            &MlDsa87Signer::generate_random().unwrap(),
        )
        .unwrap();
        let sbx_req = serde_json::to_string(&SandboxStepHttpRequest {
            session_id: "s-bound".to_string(),
            agent_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
            branch_name: "main".to_string(),
            lease: sbx_lease,
            policy: SandboxPolicyDto {
                allowed_base_images: vec!["registry.internal.corp/app@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6".to_string()],
                allow_network: false,
                forbid_dagger_in_dagger: true,
                forbid_insecure_root_capabilities: true,
                allowed_command_prefixes: vec!["cargo".to_string()],
                denied_command_patterns: vec![],
                writable_workspace_prefix: "/workspace".to_string(),
                budget: SandboxBudgetDto {
                    max_steps: 4,
                    max_wall_secs: 600,
                    max_checkpoints: 8,
                    max_branches: 2,
                    max_output_bytes: 65536,
                    max_cpu_millicores: 1000,
                    max_memory_mib: 1024,
                },
            },
            argv: vec!["cargo".to_string(), "--version".to_string()],
            working_dir: "/workspace".to_string(),
            total_steps: 0,
            checkpoint_count: 1,
            started_at_unix_s: 150,
            now_unix_s: 200,
            scope_lease_id: Some("c1".to_string()),
        })
        .unwrap();
        let (st, sbx_body) = http_call(addr, "POST", "/v1/sandbox/authorize-step", &sbx_req);
        assert!(st.contains("403 Forbidden"), "status={st} body={sbx_body}");
        assert!(sbx_body.contains("QUARANTINED"));

        // L7 route authorization also denies quarantined scope_lease_id fail-closed
        let route_q_req = serde_json::to_string(&RouteAuthzRequest {
            spiffe_id: "spiffe://ckodex.internal/ci/protected/runner".to_string(),
            branch_tier: "protected".to_string(),
            workspace: "org/dagger-stack".to_string(),
            check_target: "security-gate".to_string(),
            policy_epoch: "epoch-2026-12".to_string(),
            artifact_ref: None,
            anti_violations: Vec::new(),
            scope_lease_id: Some("c1".to_string()),
        })
        .unwrap();
        let (st, route_q_body) = http_call(addr, "POST", "/v1/authorize-route", &route_q_req);
        assert!(
            st.contains("403 Forbidden"),
            "status={st} body={route_q_body}"
        );
        let rq_resp: RouteAuthzResponse = serde_json::from_str(&route_q_body).unwrap();
        assert!(!rq_resp.allowed);
        assert_eq!(rq_resp.mode, "SAFE_HOLD");
        assert_eq!(rq_resp.coherence, "DECOHERENT");

        // Re-registering quarantined urn without reset fails (I9)
        let (st, _) = http_call(addr, "POST", "/v1/scope/register", &reg_p);
        assert!(st.contains("403 Forbidden"));

        // Agent self-reset is denied
        let rogue_signer = MlDsa87Signer::generate_random().unwrap();
        let rogue_ev = ResetEvidence::new(
            "urn:ckx:scope:p1",
            &q_sha,
            "spiffe://ckodex.internal/agents/coder",
            "self-clear",
            1_765_000_000_000,
        )
        .unwrap();
        let rogue_signed = SignedResetEvidence::sign(&rogue_signer, rogue_ev).unwrap();
        let bad_reset = serde_json::json!({
            "scope_urn": "urn:ckx:scope:p1",
            "quarantined_receipt_sha384": q_sha,
            "approved_by_actor": "spiffe://ckodex.internal/agents/coder",
            "reason": "self-clear",
            "reset_evidence": crate::SignedResetEvidenceDto::from_signed(&rogue_signed)
        })
        .to_string();
        let (st, _) = http_call(addr, "POST", "/v1/scope/reset", &bad_reset);
        assert!(st.contains("403 Forbidden"));

        // Pinned human secops signed reset succeeds and returns verified ResetEvidence
        let good_ev = ResetEvidence::new(
            "urn:ckx:scope:p1",
            &q_sha,
            "human:secops",
            "incident remediated",
            1_765_000_000_000,
        )
        .unwrap();
        let good_signed = SignedResetEvidence::sign(&reset_signer, good_ev).unwrap();
        let good_reset = serde_json::json!({
            "scope_urn": "urn:ckx:scope:p1",
            "quarantined_receipt_sha384": q_sha,
            "approved_by_actor": "human:secops",
            "reason": "incident remediated",
            "reset_evidence": crate::SignedResetEvidenceDto::from_signed(&good_signed)
        })
        .to_string();
        let (st, reset_body) = http_call(addr, "POST", "/v1/scope/reset", &good_reset);
        assert!(st.contains("200 OK"), "status={st} body={reset_body}");
        let reset_v: serde_json::Value = serde_json::from_str(&reset_body).unwrap();
        assert_eq!(reset_v["cleared"], true);

        // Re-using the revoked/quarantined lease_id "p1" is still rejected
        let reg_p_dup = serde_json::json!({
            "lease_id": "p1",
            "scope_urn": "urn:ckx:scope:p1",
            "subject_spiffe_id": "spiffe://ckodex.internal/ci/protected/runner",
            "reset_evidence": reset_v["reset_evidence"],
            "heartbeat_interval_ms": 200,
            "deadline_remaining_ms": 60000
        })
        .to_string();
        let (st, body) = http_call(addr, "POST", "/v1/scope/register", &reg_p_dup);
        assert!(st.contains("403 Forbidden"), "status={st} body={body}");

        // Registering with a fresh lease_id "p2" after reset succeeds
        let reg_p_after = serde_json::json!({
            "lease_id": "p2",
            "scope_urn": "urn:ckx:scope:p1",
            "subject_spiffe_id": "spiffe://ckodex.internal/ci/protected/runner",
            "reset_evidence": reset_v["reset_evidence"],
            "heartbeat_interval_ms": 200,
            "deadline_remaining_ms": 60000
        })
        .to_string();
        let (st, body) = http_call(addr, "POST", "/v1/scope/register", &reg_p_after);
        assert!(st.contains("200 OK"), "status={st} body={body}");

        srv.shutdown();
    }

    #[test]
    fn unknown_leased_scope_id_fails_closed_across_all_endpoints() {
        let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
        let srv = CkodexGateServer::start("127.0.0.1:0", signer, 16).unwrap();
        let addr = srv.addr;

        // 1. Unknown scope_lease_id on /v1/authorize-route -> 403 SAFE_HOLD DECOHERENT
        let route_unknown = serde_json::to_string(&RouteAuthzRequest {
            spiffe_id: "spiffe://ckodex.internal/ci/protected/runner".to_string(),
            branch_tier: "protected".to_string(),
            workspace: "org/dagger-stack".to_string(),
            check_target: "security-gate".to_string(),
            policy_epoch: "epoch-2026-12".to_string(),
            artifact_ref: None,
            anti_violations: Vec::new(),
            scope_lease_id: Some("unregistered-lease".to_string()),
        })
        .unwrap();
        let (st, body) = http_call(addr, "POST", "/v1/authorize-route", &route_unknown);
        assert!(st.contains("403 Forbidden"), "status={st} body={body}");
        let resp: RouteAuthzResponse = serde_json::from_str(&body).unwrap();
        assert!(!resp.allowed);
        assert_eq!(resp.mode, "SAFE_HOLD");
        assert_eq!(resp.coherence, "DECOHERENT");

        // 2. Unknown scope_lease_id on /v1/sandbox/authorize-step -> 403 DENIED
        let sbx_lease = mint_or_attenuate_lease(
            None,
            &CapabilityLease {
                lease_id: "sbx-unknown".to_string(),
                issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
                subject_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
                allowed_pool: CacheTrustTier::UntrustedSandbox,
                allowed_secret_schemes: vec![],
                allow_network: false,
                allowed_mounts: vec!["/workspace".to_string()],
                issued_at_unix_s: 100,
                expires_at_unix_s: 500,
                parent_lease_sha384: None,
            },
            150,
            &MlDsa87Signer::generate_random().unwrap(),
        )
        .unwrap();
        let sbx_unknown = serde_json::to_string(&SandboxStepHttpRequest {
            session_id: "s-unknown".to_string(),
            agent_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
            branch_name: "main".to_string(),
            lease: sbx_lease,
            policy: SandboxPolicyDto {
                allowed_base_images: vec!["registry.internal.corp/app@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6".to_string()],
                allow_network: false,
                forbid_dagger_in_dagger: true,
                forbid_insecure_root_capabilities: true,
                allowed_command_prefixes: vec!["cargo".to_string()],
                denied_command_patterns: vec![],
                writable_workspace_prefix: "/workspace".to_string(),
                budget: SandboxBudgetDto {
                    max_steps: 4,
                    max_wall_secs: 600,
                    max_checkpoints: 8,
                    max_branches: 2,
                    max_output_bytes: 65536,
                    max_cpu_millicores: 1000,
                    max_memory_mib: 1024,
                },
            },
            argv: vec!["cargo".to_string(), "--version".to_string()],
            working_dir: "/workspace".to_string(),
            total_steps: 0,
            checkpoint_count: 1,
            started_at_unix_s: 150,
            now_unix_s: 200,
            scope_lease_id: Some("unregistered-lease".to_string()),
        })
        .unwrap();
        let (st, sbx_body) = http_call(addr, "POST", "/v1/sandbox/authorize-step", &sbx_unknown);
        assert!(st.contains("403 Forbidden"), "status={st} body={sbx_body}");
        assert!(sbx_body.contains("DENIED"));

        // 3. Unknown parent_lease_id on /v1/scope/register -> 403 Forbidden
        let orphan = serde_json::json!({
            "lease_id": "orphan-child",
            "parent_lease_id": "missing-parent",
            "scope_urn": "urn:ckx:scope:orphan",
            "subject_spiffe_id": "spiffe://ckodex.internal/ci/protected/runner",
            "heartbeat_interval_ms": 200,
            "deadline_remaining_ms": 60000
        })
        .to_string();
        let (st, orphan_body) = http_call(addr, "POST", "/v1/scope/register", &orphan);
        assert!(
            st.contains("403 Forbidden"),
            "status={st} body={orphan_body}"
        );

        // 4. Unscoped route (scope_lease_id: None) remains admitted
        let unscoped = serde_json::to_string(&RouteAuthzRequest {
            spiffe_id: "spiffe://ckodex.internal/ci/protected/runner".to_string(),
            branch_tier: "protected".to_string(),
            workspace: "org/dagger-stack".to_string(),
            check_target: "security-gate".to_string(),
            policy_epoch: "epoch-2026-12".to_string(),
            artifact_ref: None,
            anti_violations: Vec::new(),
            scope_lease_id: None,
        })
        .unwrap();
        let (st, ok_body) = http_call(addr, "POST", "/v1/authorize-route", &unscoped);
        assert!(st.contains("200 OK"), "status={st} body={ok_body}");

        srv.shutdown();
    }

    #[cfg(unix)]
    #[test]
    fn scope_register_and_revoke_forward_to_gate_bridge_uds() {
        use std::io::BufRead;
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "ckx-gate-uds-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("gate-bridge.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let received = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let recv_bg = Arc::clone(&received);

        let bridge_thread = thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let op = req["op"].as_str().unwrap_or("").to_string();
                recv_bg.lock().unwrap().push(req);
                let reply = match op.as_str() {
                    "register_scope" => serde_json::json!({
                        "status": "registered",
                        "http_status": "200 OK",
                        "body": { "admitted": true }
                    }),
                    "revoke_scope" => serde_json::json!({
                        "status": "revoked",
                        "http_status": "200 OK",
                        "body": { "revoked": true },
                        "notified_cell_ids": ["cell-vm-42"]
                    }),
                    _ => serde_json::json!({
                        "status": "error",
                        "reason": "unexpected op"
                    }),
                };
                let mut w = stream;
                w.write_all(format!("{reply}\n").as_bytes()).unwrap();
                w.flush().unwrap();
            }
        });

        let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
        let srv = CkodexGateServer::start_with_gate_bridge(
            "127.0.0.1:0",
            signer,
            16,
            Some(sock_path.clone()),
        )
        .unwrap();
        let addr = srv.local_addr();

        let reg = serde_json::json!({
            "lease_id": "lease-uds-1",
            "scope_urn": "urn:ckx:scope:uds-test",
            "subject_spiffe_id": "spiffe://ckodex.internal/agents/coder",
            "revocable_by": ["spiffe://ckodex.internal/secops/alice"],
            "heartbeat_interval_ms": 200,
            "deadline_remaining_ms": 60000
        })
        .to_string();
        let (st, _) = http_call(addr, "POST", "/v1/scope/register", &reg);
        assert!(st.contains("200 OK"));

        let rev = serde_json::json!({
            "lease_id": "lease-uds-1",
            "actor_spiffe_id": "spiffe://ckodex.internal/secops/alice",
            "cause_kind": "quarantine",
            "detail": "drift_detected",
            "level": "hard"
        })
        .to_string();
        let (st, rev_body) = http_call(addr, "POST", "/v1/scope/revoke", &rev);
        assert!(st.contains("200 OK"), "status={st} body={rev_body}");
        let rev_v: serde_json::Value = serde_json::from_str(&rev_body).unwrap();
        assert_eq!(
            rev_v["bridge_notified_cell_ids"],
            serde_json::json!(["cell-vm-42"])
        );

        bridge_thread.join().unwrap();
        let ops: Vec<String> = received
            .lock()
            .unwrap()
            .iter()
            .map(|v| v["op"].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(ops, vec!["register_scope", "revoke_scope"]);

        srv.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_te_smuggling_dup_cl_and_escapes_malformed_json_errors() {
        let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
        let srv = CkodexGateServer::start("127.0.0.1:0", signer, 16).unwrap();
        let addr = srv.local_addr();

        let send_raw = |raw: &[u8]| -> String {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(raw).unwrap();
            s.flush().unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        let te_resp = send_raw(
            b"POST /v1/authorize-route HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        );
        assert!(te_resp.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(te_resp.contains("X-Content-Type-Options: nosniff"));
        assert!(te_resp.contains("Cache-Control: no-store"));

        let dup_cl_resp = send_raw(
            b"POST /v1/authorize-route HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(dup_cl_resp.starts_with("HTTP/1.1 400 Bad Request"));

        let bad_json = b"{\"bad\": \"unterminated";
        let req = format!(
            "POST /v1/authorize-route HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            bad_json.len()
        );
        let mut buf = req.into_bytes();
        buf.extend_from_slice(bad_json);
        let bad_resp = send_raw(&buf);
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"));
        let (_, body) = bad_resp.split_once("\r\n\r\n").unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(body).expect("error body must be valid JSON");
        assert!(parsed["error"].as_str().unwrap().contains("invalid JSON"));

        srv.shutdown();
    }

    #[test]
    fn cas_entry_builder_sets_quarantined_lifecycle_when_incoherent() {
        let dto = CasAccessEntryDto {
            key: "/v2/x".to_string(),
            capsule_sha384: "a".repeat(96),
            input_commitments_sha384: "b".repeat(96),
            runtime_sha384: "c".repeat(96),
            policy_epoch: "ep".to_string(),
            trust_epoch: "tr".to_string(),
            trust_tier: "protected-rw".to_string(),
            state_coherent: false,
            created_at_unix_s: 1,
            expires_at_unix_s: 100,
            invalidated: false,
            invalidation_reason: None,
        };
        let entry = build_cas_entry(&dto, 1).unwrap();
        assert_eq!(entry.state_vector.lifecycle, DomLifecycle::Quarantined);
        assert_eq!(entry.state_vector.coherence, DomCoherence::Decoherent);
        assert_eq!(entry.state_vector.valence, DomValence::Negative);
    }

    fn make_signed_image_bundle_and_root(
        signer: &MlDsa87Signer,
        image_ref: &str,
    ) -> (String, String) {
        let payload = br#"{"kind":"oci-image-manifest"}"#;
        let payload_sha384 = sha384_hex(payload);
        let msg = format!("{image_ref}|{payload_sha384}");
        let sig = signer
            .sign_with_context(msg.as_bytes(), b"ckodex.libdagger.slsa.bundle.v1")
            .unwrap();
        let pk_hex = signer.verifying_key_hex();
        let pk_bytes = hex::decode(&pk_hex).unwrap();
        let pk_sha384 = sha384_hex(&pk_bytes);
        let bundle = serde_json::json!({
            "artifact_digest_ref": image_ref,
            "payload_sha384": payload_sha384,
            "algorithm": "ML-DSA-87",
            "signature_hex": hex::encode(sig),
            "verifying_key_hex": pk_hex,
        })
        .to_string();
        let root = serde_json::json!({
            "offlineOnly": true,
            "tufRequired": false,
            "tlogs": [{ "baseUrl": "https://rekor.internal.corp", "hashAlgorithm": "SHA2_384" }],
            "trustedSigners": [{
                "id": "spiffe://ckodex.internal/ci/signer/platform",
                "algorithm": "ML-DSA-87",
                "verifyingKeySha384": pk_sha384
            }]
        })
        .to_string();
        (bundle, root)
    }

    #[test]
    fn oci_image_and_k8s_admission_webhook_enforce_mldsa87_fail_closed() {
        let signer = MlDsa87Signer::from_seed([0x77u8; 32]);
        let other = MlDsa87Signer::from_seed([0x88u8; 32]);
        let img1_digest = "sha256:3050a15a41b92c07f2b7154359231ca55f7e7068fd60d059adbeeb724d34a646";
        let img1 = format!("registry.internal.corp/ckodex/ckodex-gate@{img1_digest}");
        let img2_digest = "sha256:ea541a92c9de57aadd173599c26b1ca49e9ffceee559502fbc5082a642f85f30";
        let img2 = format!("registry.internal.corp/ckodex/dagger-lb-rs@{img2_digest}");

        let (bundle1, root1) = make_signed_image_bundle_and_root(&signer, &img1);
        let (bad_bundle, _) = make_signed_image_bundle_and_root(&other, &img1);
        let mut tampered_val: serde_json::Value = serde_json::from_str(&bundle1).unwrap();
        let mut sig_hex = tampered_val["signature_hex"].as_str().unwrap().to_string();
        sig_hex.replace_range(0..2, if &sig_hex[0..2] == "00" { "ff" } else { "00" });
        tampered_val["signature_hex"] = serde_json::Value::String(sig_hex);
        let tampered_bundle = tampered_val.to_string();

        let srv = CkodexGateServer::start("127.0.0.1:0", Arc::new(signer), 8).unwrap();
        let addr = srv.local_addr();

        // 1. Positive OCI image admission
        let ok_req = serde_json::json!({
            "image_ref": img1,
            "allowed_digests": [img1_digest],
            "bundle_json": bundle1,
            "trusted_root_json": root1
        })
        .to_string();
        let (st, ok_body) = http_call(addr, "POST", "/v1/admission/oci-image", &ok_req);
        assert!(st.contains("200 OK"), "{st} {ok_body}");
        let ok_json: serde_json::Value = serde_json::from_str(&ok_body).unwrap();
        assert_eq!(ok_json["allowed"], true);
        let receipt_sig = hex::decode(ok_json["receipt_signature_hex"].as_str().unwrap()).unwrap();
        let receipt_vk = hex::decode(ok_json["verifying_key_hex"].as_str().unwrap()).unwrap();
        let receipt_payload = ok_json["receipt_payload"].as_str().unwrap();
        MlDsa87Signer::verify_with_context(
            &receipt_vk,
            receipt_payload.as_bytes(),
            crate::GATE_IMAGE_ADMIT_CONTEXT,
            &receipt_sig,
        )
        .unwrap();

        // 2. Negative: mutable tag
        let tag_req = serde_json::json!({
            "image_ref": "registry.internal.corp/ckodex/ckodex-gate:latest",
            "allowed_digests": [img1_digest],
            "bundle_json": bundle1,
            "trusted_root_json": root1
        })
        .to_string();
        let (st, body) = http_call(addr, "POST", "/v1/admission/oci-image", &tag_req);
        assert!(st.contains("403 Forbidden"), "{st} {body}");

        // 3. Negative: unpinned/disallowed digest
        let allow_req = serde_json::json!({
            "image_ref": img1,
            "allowed_digests": [img2_digest],
            "bundle_json": bundle1,
            "trusted_root_json": root1
        })
        .to_string();
        let (st, body) = http_call(addr, "POST", "/v1/admission/oci-image", &allow_req);
        assert!(st.contains("403 Forbidden"), "{st} {body}");

        // 4. Negative: empty allowlist
        let empty_req = serde_json::json!({
            "image_ref": img1,
            "allowed_digests": [],
            "bundle_json": bundle1,
            "trusted_root_json": root1
        })
        .to_string();
        let (st, body) = http_call(addr, "POST", "/v1/admission/oci-image", &empty_req);
        assert!(st.contains("403 Forbidden"), "{st} {body}");

        // 5. Negative: tampered signature
        let tamp_req = serde_json::json!({
            "image_ref": img1,
            "allowed_digests": [img1_digest],
            "bundle_json": tampered_bundle,
            "trusted_root_json": root1
        })
        .to_string();
        let (st, body) = http_call(addr, "POST", "/v1/admission/oci-image", &tamp_req);
        assert!(st.contains("403 Forbidden"), "{st} {body}");

        // 6. Negative: untrusted signer key
        let untrusted_req = serde_json::json!({
            "image_ref": img1,
            "allowed_digests": [img1_digest],
            "bundle_json": bad_bundle,
            "trusted_root_json": root1
        })
        .to_string();
        let (st, body) = http_call(addr, "POST", "/v1/admission/oci-image", &untrusted_req);
        assert!(st.contains("403 Forbidden"), "{st} {body}");

        // 7. Positive K8s AdmissionReview (Pod)
        let bundles_map = serde_json::json!({ img1.clone(): bundle1 }).to_string();
        let k8s_ok = serde_json::json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "req-ok-1",
                "object": {
                    "metadata": {
                        "annotations": {
                            "ckodex.io/oci-signature-bundles": bundles_map,
                            "ckodex.io/allowed-digests": img1_digest,
                            "ckodex.io/trusted-root": root1
                        }
                    },
                    "spec": {
                        "containers": [{ "name": "gate", "image": img1 }]
                    }
                }
            }
        })
        .to_string();
        let (st, body) = http_call(addr, "POST", "/v1/admission/k8s-validate", &k8s_ok);
        assert!(st.contains("200 OK"), "{st} {body}");
        let k8s_ok_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(k8s_ok_json["response"]["uid"], "req-ok-1");
        assert_eq!(k8s_ok_json["response"]["allowed"], true);

        // 8. Negative K8s AdmissionReview: valid container + unsigned initContainer fails closed
        let k8s_mixed = serde_json::json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "req-mixed-2",
                "object": {
                    "metadata": {
                        "annotations": {
                            "ckodex.io/oci-signature-bundles": bundles_map,
                            "ckodex.io/allowed-digests": format!("{img1_digest},{img2_digest}"),
                            "ckodex.io/trusted-root": root1
                        }
                    },
                    "spec": {
                        "initContainers": [{ "name": "init", "image": img2 }],
                        "containers": [{ "name": "gate", "image": img1 }]
                    }
                }
            }
        })
        .to_string();
        let (st, body) = http_call(addr, "POST", "/v1/admission/k8s-validate", &k8s_mixed);
        assert!(st.contains("200 OK"), "{st} {body}");
        let k8s_mixed_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(k8s_mixed_json["response"]["uid"], "req-mixed-2");
        assert_eq!(k8s_mixed_json["response"]["allowed"], false);
        assert!(
            k8s_mixed_json["response"]["status"]["message"]
                .as_str()
                .unwrap()
                .contains("missing ML-DSA-87 signature bundle")
        );

        srv.shutdown();
    }
}
