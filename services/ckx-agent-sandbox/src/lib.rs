#![forbid(unsafe_code)]
//! Zone Z3: Governed AI Agent Sandbox Runtime (`ckx-agent-sandbox`).
//!
//! Wraps content-addressed Dagger `v1.0.0` containers with:
//! - Proof-before-execution authorization via `ckodex-gate` (`POST /v1/sandbox/authorize-step`)
//! - Strict `ML-DSA-87` attenuated capability leases (zero `protected-rw` privilege)
//! - Append-only SHA-384 checkpoint DAG with speculative `branch`, `rewind`, and `replay`
//! - Hard fail-closed quarantine on breakout attempts (`curl`, `sudo`, path traversal)
//! - CNSA 2.0 TLS 1.3 mTLS with SPIFFE X.509-SVID anti-spoofing and hot-reload

use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub mod uds_broker;
pub use uds_broker::{
    AdmissionBrokerRequest, AdmissionBrokerResponse, UnixAdmissionBrokerClient,
    build_sandbox_step_oci_spec_json, push_gate_bridge_revoke,
};

use libdagger_adapters::{
    Cnsa2TlsAcceptor, LoopbackSessionClient, RotatingSvidSource, WireScopeHeaders,
};
use libdagger_domain::{
    AgentBudget, AgentSandboxPolicy, AgentSandboxSession, AgentSandboxStepInput, CacheTrustTier,
    CapabilityLease, LifecycleState, sha384_hex,
};
use serde::{Deserialize, Serialize};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_GATE_RESPONSE_BYTES: usize = 1024 * 1024;
const GATE_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const ERROR_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Default maximum concurrent HTTP/mTLS connections.
pub const DEFAULT_MAX_INFLIGHT: usize = 128;
/// Default maximum active sandbox sessions retained in memory.
pub const DEFAULT_MAX_SESSIONS: usize = 256;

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

/// Output returned by an execution backend for a single sandbox step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecBackendOutput {
    pub container_id: String,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

/// Hexagonal port abstracting container execution (Dagger GraphQL or deterministic mock).
pub trait SandboxExecBackend: Send + Sync {
    fn exec_step(
        &self,
        base_image_ref: &str,
        prev_container_id: Option<&str>,
        argv: &[String],
        working_dir: &str,
        max_output_bytes: usize,
    ) -> Result<ExecBackendOutput, String>;

    fn exec_step_scoped(
        &self,
        base_image_ref: &str,
        prev_container_id: Option<&str>,
        argv: &[String],
        working_dir: &str,
        max_output_bytes: usize,
        _scope_headers: Option<&WireScopeHeaders>,
    ) -> Result<ExecBackendOutput, String> {
        self.exec_step(
            base_image_ref,
            prev_container_id,
            argv,
            working_dir,
            max_output_bytes,
        )
    }
}

/// Pure content-addressed mock backend for deterministic tests and `--mock-backend` dry runs.
#[derive(Debug, Default)]
pub struct DeterministicMockBackend {
    exec_count: AtomicUsize,
}

impl DeterministicMockBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn exec_count(&self) -> usize {
        self.exec_count.load(Ordering::SeqCst)
    }
}

impl SandboxExecBackend for DeterministicMockBackend {
    fn exec_step(
        &self,
        base_image_ref: &str,
        prev_container_id: Option<&str>,
        argv: &[String],
        working_dir: &str,
        max_output_bytes: usize,
    ) -> Result<ExecBackendOutput, String> {
        let seq = self.exec_count.fetch_add(1, Ordering::SeqCst) + 1;
        let digest = sha384_hex(
            format!(
                "mock|{seq}|{base_image_ref}|{}|{}|{working_dir}",
                prev_container_id.unwrap_or("GENESIS"),
                argv.join("\x1f")
            )
            .as_bytes(),
        );
        let mut stdout = format!("mock-ok step={seq} cmd={}", argv.join(" ")).into_bytes();
        if stdout.len() > max_output_bytes {
            stdout.truncate(max_output_bytes);
        }
        Ok(ExecBackendOutput {
            container_id: format!("cid:{}", &digest[..32]),
            stdout,
            stderr: Vec::new(),
            exit_code: 0,
        })
    }
}

fn gql_quote(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' || c == '\x7f' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Builds a Dagger `v1.0.0` GraphQL query for a single sandboxed `withExec` step.
#[must_use]
pub fn build_dagger_sandbox_graphql(
    base_image_ref: &str,
    prev_container_id: Option<&str>,
    argv: &[String],
    working_dir: &str,
) -> String {
    let args_gql = argv
        .iter()
        .map(|a| gql_quote(a))
        .collect::<Vec<_>>()
        .join(",");
    let cwd_gql = gql_quote(working_dir);
    match prev_container_id {
        None => {
            let img_gql = gql_quote(base_image_ref);
            format!(
                "query {{ container {{ from(address: {img_gql}) {{ withWorkdir(path: {cwd_gql}) {{ withExec(args: [{args_gql}], expect: ANY, disableDaggerInDagger: true, insecureRootCapabilities: false) {{ id stdout stderr exitCode }} }} }} }} }}"
            )
        }
        Some(cid) => {
            let cid_gql = gql_quote(cid);
            format!(
                "query {{ node(id: {cid_gql}) {{ ... on Container {{ withWorkdir(path: {cwd_gql}) {{ withExec(args: [{args_gql}], expect: ANY, disableDaggerInDagger: true, insecureRootCapabilities: false) {{ id stdout stderr exitCode }} }} }} }} }}"
            )
        }
    }
}

/// Parses a Dagger `v1.0.0` GraphQL response into [`ExecBackendOutput`].
pub fn parse_dagger_sandbox_response(
    raw_json: &str,
    from_node: bool,
    max_output_bytes: usize,
) -> Result<ExecBackendOutput, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|e| format!("bad Dagger JSON: {e}"))?;
    if let Some(errs) = val.get("errors").and_then(|v| v.as_array())
        && !errs.is_empty()
    {
        return Err(format!("Dagger GraphQL error: {}", errs[0]));
    }
    let exec_node = if from_node {
        val.pointer("/data/node/withWorkdir/withExec")
    } else {
        val.pointer("/data/container/from/withWorkdir/withExec")
    }
    .ok_or_else(|| "missing withExec object in Dagger response".to_string())?;
    let container_id = exec_node
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing container id in Dagger response".to_string())?
        .to_string();
    let stdout_str = exec_node
        .get("stdout")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let stderr_str = exec_node
        .get("stderr")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let exit_code_raw = exec_node
        .get("exitCode")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| "missing or invalid exitCode in Dagger response".to_string())?;
    let exit_code = i32::try_from(exit_code_raw)
        .map_err(|_| format!("Dagger exitCode {exit_code_raw} out of i32 range"))?;
    let total_bytes = stdout_str.len().saturating_add(stderr_str.len());
    if total_bytes > max_output_bytes {
        return Err(format!(
            "Dagger step output {total_bytes} exceeds max_output_bytes {max_output_bytes}"
        ));
    }
    Ok(ExecBackendOutput {
        container_id,
        stdout: stdout_str.as_bytes().to_vec(),
        stderr: stderr_str.as_bytes().to_vec(),
        exit_code,
    })
}

/// Live Dagger `v1.0.0` GraphQL backend over loopback session HTTP.
#[derive(Debug, Clone)]
pub struct DaggerGraphQlBackend {
    endpoint: String,
    session_token: String,
}

impl DaggerGraphQlBackend {
    #[must_use]
    pub fn new(endpoint: impl Into<String>, session_token: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            session_token: session_token.into(),
        }
    }
}

impl SandboxExecBackend for DaggerGraphQlBackend {
    fn exec_step(
        &self,
        base_image_ref: &str,
        prev_container_id: Option<&str>,
        argv: &[String],
        working_dir: &str,
        max_output_bytes: usize,
    ) -> Result<ExecBackendOutput, String> {
        self.exec_step_scoped(
            base_image_ref,
            prev_container_id,
            argv,
            working_dir,
            max_output_bytes,
            None,
        )
    }

    fn exec_step_scoped(
        &self,
        base_image_ref: &str,
        prev_container_id: Option<&str>,
        argv: &[String],
        working_dir: &str,
        max_output_bytes: usize,
        scope_headers: Option<&WireScopeHeaders>,
    ) -> Result<ExecBackendOutput, String> {
        let query =
            build_dagger_sandbox_graphql(base_image_ref, prev_container_id, argv, working_dir);
        let client = LoopbackSessionClient::from_http_uri(&self.endpoint, &self.session_token)
            .map_err(|e| format!("invalid Dagger loopback endpoint: {e}"))?;
        let raw = match scope_headers {
            Some(h) => client.execute_graphql_scoped(&query, h, None),
            None => client.execute_graphql(&query, None),
        }
        .map_err(|e| format!("Dagger execution failed: {e}"))?;
        parse_dagger_sandbox_response(&raw, prev_container_id.is_some(), max_output_bytes)
    }
}

#[derive(Debug, Clone)]
pub struct SandboxServerConfig {
    pub gate_addr: String,
    pub max_inflight: usize,
    pub max_sessions: usize,
    pub admission_broker_socket: Option<PathBuf>,
    pub gate_bridge_socket: Option<PathBuf>,
}

impl SandboxServerConfig {
    #[must_use]
    pub fn new(gate_addr: impl Into<String>) -> Self {
        Self {
            gate_addr: gate_addr.into(),
            max_inflight: DEFAULT_MAX_INFLIGHT,
            max_sessions: DEFAULT_MAX_SESSIONS,
            admission_broker_socket: None,
            gate_bridge_socket: None,
        }
    }

    #[must_use]
    pub fn with_admission_broker_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.admission_broker_socket = Some(path.into());
        self
    }

    #[must_use]
    pub fn with_gate_bridge_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.gate_bridge_socket = Some(path.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedLeaseDto {
    pub lease_id: String,
    pub issuer_spiffe_id: String,
    pub subject_spiffe_id: String,
    pub allowed_pool: String,
    pub allowed_secret_schemes: Vec<String>,
    pub allow_network: bool,
    pub allowed_mounts: Vec<String>,
    pub issued_at_unix_s: u64,
    pub expires_at_unix_s: u64,
    #[serde(default)]
    pub parent_lease_sha384: Option<String>,
    pub lease_sha384: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl SignedLeaseDto {
    fn to_domain(&self) -> Result<CapabilityLease, &'static str> {
        let pool = match self.allowed_pool.as_str() {
            "protected-rw" | "protected" => CacheTrustTier::ProtectedRw,
            "isolated-pr-ro" | "pr" => CacheTrustTier::IsolatedPrRo,
            "untrusted-sandbox" => CacheTrustTier::UntrustedSandbox,
            _ => return Err("invalid lease allowed_pool"),
        };
        Ok(CapabilityLease {
            lease_id: self.lease_id.clone(),
            issuer_spiffe_id: self.issuer_spiffe_id.clone(),
            subject_spiffe_id: self.subject_spiffe_id.clone(),
            allowed_pool: pool,
            allowed_secret_schemes: self.allowed_secret_schemes.clone(),
            allow_network: self.allow_network,
            allowed_mounts: self.allowed_mounts.clone(),
            issued_at_unix_s: self.issued_at_unix_s,
            expires_at_unix_s: self.expires_at_unix_s,
            parent_lease_sha384: self.parent_lease_sha384.clone(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxBudgetDto {
    pub max_steps: u32,
    pub max_wall_secs: u64,
    pub max_checkpoints: usize,
    pub max_branches: usize,
    pub max_output_bytes: usize,
    pub max_cpu_millicores: u32,
    pub max_memory_mib: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

impl SandboxPolicyDto {
    fn to_domain(&self) -> AgentSandboxPolicy {
        AgentSandboxPolicy {
            allowed_base_images: self.allowed_base_images.clone(),
            allow_network: self.allow_network,
            forbid_dagger_in_dagger: self.forbid_dagger_in_dagger,
            forbid_insecure_root_capabilities: self.forbid_insecure_root_capabilities,
            allowed_command_prefixes: self.allowed_command_prefixes.clone(),
            denied_command_patterns: self.denied_command_patterns.clone(),
            writable_workspace_prefix: self.writable_workspace_prefix.clone(),
            budget: AgentBudget {
                max_steps: self.budget.max_steps,
                max_wall_secs: self.budget.max_wall_secs,
                max_checkpoints: self.budget.max_checkpoints,
                max_branches: self.budget.max_branches,
                max_output_bytes: self.budget.max_output_bytes,
                max_cpu_millicores: self.budget.max_cpu_millicores,
                max_memory_mib: self.budget.max_memory_mib,
            },
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct CreateSessionReq {
    session_id: String,
    base_image_ref: String,
    lease: SignedLeaseDto,
    policy: SandboxPolicyDto,
    #[serde(default)]
    now_unix_s: Option<u64>,
    #[serde(default)]
    scope_lease_id: Option<String>,
    #[serde(default)]
    scope_lease_token: Option<String>,
    #[serde(default)]
    traceparent: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ExecStepReq {
    argv: Vec<String>,
    working_dir: String,
    #[serde(default)]
    now_unix_s: Option<u64>,
    #[serde(default)]
    scope_lease_token: Option<String>,
    #[serde(default)]
    traceparent: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForkBranchReq {
    branch_name: String,
    #[serde(default)]
    from_checkpoint_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RewindReq {
    checkpoint_id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct QuarantineReq {
    reason: String,
}

#[derive(Debug, Clone, Serialize)]
struct GateSandboxStepReq {
    session_id: String,
    agent_spiffe_id: String,
    branch_name: String,
    lease: SignedLeaseDto,
    policy: SandboxPolicyDto,
    argv: Vec<String>,
    working_dir: String,
    total_steps: u32,
    checkpoint_count: usize,
    started_at_unix_s: u64,
    now_unix_s: u64,
    #[serde(default)]
    scope_lease_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct GateSandboxStepResp {
    allowed: bool,
    quarantined: bool,
    mode: String,
    denial_reasons: Vec<String>,
    merkle_root_sha384: String,
    signature_hex: String,
}

struct StoredSession {
    session: AgentSandboxSession,
    signed_lease: SignedLeaseDto,
    policy_dto: SandboxPolicyDto,
    container_ids: BTreeMap<String, Option<String>>,
    scope_lease_id: Option<String>,
    scope_lease_token: Option<String>,
    traceparent: Option<String>,
    exec_lock: Arc<Mutex<()>>,
}

#[derive(Default)]
struct SandboxCounters {
    executed_steps: AtomicU64,
    denied_steps: AtomicU64,
    quarantined_sessions: AtomicU64,
    gate_bridge_revoke_failures: AtomicU64,
}

struct ServerState {
    config: SandboxServerConfig,
    backend: Arc<dyn SandboxExecBackend>,
    sessions: Mutex<BTreeMap<String, StoredSession>>,
    counters: SandboxCounters,
}

enum ListenerMode {
    PlaintextLoopback,
    Tls(Arc<Cnsa2TlsAcceptor>),
    TlsRotating(Arc<RotatingSvidSource>),
}

/// Running HTTP/1.1 + CNSA 2.0 mTLS Governed AI Agent Sandbox Runtime server.
pub struct CkxAgentSandboxServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl CkxAgentSandboxServer {
    pub fn start_loopback(
        bind_addr: &str,
        config: SandboxServerConfig,
        backend: Arc<dyn SandboxExecBackend>,
    ) -> std::io::Result<Self> {
        let addr: SocketAddr = bind_addr
            .parse()
            .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, format!("{e}")))?;
        if !addr.ip().is_loopback() {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "refusing plaintext non-loopback bind; configure CNSA 2.0 TLS 1.3 mTLS",
            ));
        }
        Self::spawn(addr, config, backend, ListenerMode::PlaintextLoopback)
    }

    pub fn start_tls(
        bind_addr: &str,
        config: SandboxServerConfig,
        backend: Arc<dyn SandboxExecBackend>,
        acceptor: Arc<Cnsa2TlsAcceptor>,
    ) -> std::io::Result<Self> {
        let addr: SocketAddr = bind_addr
            .parse()
            .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, format!("{e}")))?;
        Self::spawn(addr, config, backend, ListenerMode::Tls(acceptor))
    }

    pub fn start_tls_rotating(
        bind_addr: &str,
        config: SandboxServerConfig,
        backend: Arc<dyn SandboxExecBackend>,
        svid_source: Arc<RotatingSvidSource>,
    ) -> std::io::Result<Self> {
        let addr: SocketAddr = bind_addr
            .parse()
            .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, format!("{e}")))?;
        Self::spawn(
            addr,
            config,
            backend,
            ListenerMode::TlsRotating(svid_source),
        )
    }

    fn spawn(
        bind_addr: SocketAddr,
        config: SandboxServerConfig,
        backend: Arc<dyn SandboxExecBackend>,
        mode: ListenerMode,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let inflight = Arc::new(AtomicUsize::new(0));
        let max_inflight = config.max_inflight.max(1);
        let state = Arc::new(ServerState {
            config,
            backend,
            sessions: Mutex::new(BTreeMap::new()),
            counters: SandboxCounters::default(),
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
                                    "error": "agent sandbox concurrency ceiling reached"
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
                                eprintln!("ckx-agent-sandbox: failed to set blocking mode: {err}");
                                return;
                            }
                            if let Err(err) = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT)) {
                                eprintln!("ckx-agent-sandbox: failed to set read timeout: {err}");
                                return;
                            }
                            if let Err(err) = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT)) {
                                eprintln!("ckx-agent-sandbox: failed to set write timeout: {err}");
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
                                        // Fail closed on invalid handshake.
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
                        eprintln!("ckx-agent-sandbox: fatal accept error: {e}");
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
            eprintln!("ckx-agent-sandbox: listener thread panicked during shutdown");
        }
    }

    pub fn shutdown(mut self) {
        self.stop_and_join();
    }
}

impl Drop for CkxAgentSandboxServer {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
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
            | "x-ckx-lease-token"
            | "traceparent"
            | "x-ckodex-policy-epoch"
            | "x-ckodex-trust-epoch"
    )
}

fn is_valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_target_no_encoded_traversal(target: &str) -> Result<String, &'static str> {
    let (path, query_opt) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    if !path.starts_with('/') || path.contains("..") || path.contains('\\') || has_any_ctl(path) {
        return Err("invalid request path");
    }
    let check_encoded = |s: &str, allow_slash_encoded: bool| -> Result<(), &'static str> {
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len() {
                    return Err("truncated percent-encoding");
                }
                let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                    return Err("invalid percent-encoding");
                };
                let b = (hi << 4) | lo;
                if b < 0x20
                    || b == 0x7f
                    || b == b'\\'
                    || b == b'%'
                    || b == b'.'
                    || (!allow_slash_encoded && b == b'/')
                {
                    return Err("encoded traversal or control byte rejected");
                }
                i += 3;
            } else {
                i += 1;
            }
        }
        Ok(())
    };
    check_encoded(path, false)?;
    for seg in path.split('/') {
        if seg == "." || seg == ".." {
            return Err("dot path segment rejected");
        }
    }
    if let Some(q) = query_opt {
        if q.contains('\\') || has_any_ctl(q) || q.contains("..") {
            return Err("unsafe query string");
        }
        check_encoded(q, false)?;
    }
    Ok(path.to_string())
}

fn generate_traceparent(session_id: &str, step: u32, now_s: u64) -> String {
    let digest = sha384_hex(format!("ckx-sbx-tp|{session_id}|{step}|{now_s}").as_bytes());
    let trace_id = &digest[..32];
    let span_id = &digest[32..48];
    format!("00-{trace_id}-{span_id}-01")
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

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn read_http_request<R: Read>(stream: &mut R) -> Result<HttpRequest, (&'static str, &'static str)> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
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
                "HTTP headers exceed 64 KiB bound",
            ));
        }
    }

    let head = std::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| ("400 Bad Request", "invalid UTF-8 headers"))?;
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
        .ok_or(("400 Bad Request", "missing method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or(("400 Bad Request", "missing target"))?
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
    if !is_valid_http_token(&method) || target.is_empty() {
        return Err(("400 Bad Request", "invalid request line"));
    }
    let path = validate_target_no_encoded_traversal(&target).map_err(|m| ("400 Bad Request", m))?;

    let mut headers = Vec::new();
    let mut seen_sec_headers = BTreeSet::new();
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
            has_te = true;
        }
        if low == "content-length" {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(("400 Bad Request", "invalid content-length"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| ("400 Bad Request", "invalid content-length"))?;
            if content_len.is_some() {
                return Err(("400 Bad Request", "duplicate content-length"));
            }
            if parsed > MAX_BODY_BYTES {
                return Err(("413 Payload Too Large", "body exceeds 4 MiB bound"));
            }
            content_len = Some(parsed);
        }
        headers.push((key.to_string(), val.to_string()));
    }
    if has_te {
        if content_len.is_some() {
            return Err((
                "400 Bad Request",
                "ambiguous Transfer-Encoding with Content-Length",
            ));
        }
        return Err((
            "400 Bad Request",
            "Transfer-Encoding not supported on agent sandbox",
        ));
    }

    let want = content_len.unwrap_or(0);
    let mut body = raw[header_end..].to_vec();
    while body.len() < want {
        let n = stream
            .read(&mut chunk)
            .map_err(|_| ("400 Bad Request", "body read error"))?;
        if n == 0 {
            return Err(("400 Bad Request", "unexpected EOF in body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(want);

    Ok(HttpRequest {
        method,
        path,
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

fn consult_gate(gate_addr: &str, req: &GateSandboxStepReq) -> Result<GateSandboxStepResp, String> {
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
    let raw_head = format!(
        "POST /v1/sandbox/authorize-step HTTP/1.1\r\nHost: {gate_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(raw_head.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(&body).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut resp_buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let pos = loop {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected EOF before gate headers".to_string());
        }
        resp_buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if resp_buf.len() > MAX_HEADER_BYTES {
            return Err("gate response headers exceeded 64 KiB".to_string());
        }
    };
    let head = std::str::from_utf8(&resp_buf[..pos]).map_err(|e| e.to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let proto = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if (proto != "HTTP/1.1" && proto != "HTTP/1.0")
        || code_str.len() != 3
        || !code_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("malformed gate status line '{status_line}'"));
    }
    let status_code = code_str
        .parse::<u16>()
        .map_err(|_| format!("invalid gate status code '{code_str}'"))?;
    if status_code != 200 && status_code != 403 {
        return Err(format!("unexpected gate status '{status_line}'"));
    }
    let mut content_len: Option<usize> = None;
    let mut has_te = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed gate header line".to_string());
        };
        let key = k.trim();
        let val = v.trim();
        if !is_valid_http_token(key) || has_ctl_except_tab(val) {
            return Err("invalid gate header".to_string());
        }
        if key.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        } else if key.eq_ignore_ascii_case("content-length") {
            if content_len.is_some() || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid or duplicate gate content-length".to_string());
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| "invalid gate content-length".to_string())?;
            if parsed > MAX_GATE_RESPONSE_BYTES {
                return Err("gate response exceeded 1 MiB bound".to_string());
            }
            content_len = Some(parsed);
        }
    }
    if has_te {
        return Err("unsupported transfer-encoding from gate".to_string());
    }
    let mut body_buf = resp_buf[pos + 4..].to_vec();
    if let Some(want) = content_len {
        while body_buf.len() < want {
            let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("truncated gate response body".to_string());
            }
            body_buf.extend_from_slice(&chunk[..n]);
        }
        body_buf.truncate(want);
    } else {
        loop {
            let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            if body_buf.len().saturating_add(n) > MAX_GATE_RESPONSE_BYTES {
                return Err("gate response exceeded 1 MiB bound".to_string());
            }
            body_buf.extend_from_slice(&chunk[..n]);
        }
    }
    serde_json::from_slice(&body_buf).map_err(|e| format!("bad gate json: {e}"))
}

fn handle_connection<S: Read + Write>(
    stream: &mut S,
    mtls_spiffe: Option<&str>,
    state: &ServerState,
) -> std::io::Result<()> {
    let req = match read_http_request(stream) {
        Ok(r) => r,
        Err((status, msg)) => {
            let body = serde_json::json!({ "error": msg }).to_string();
            return write_json(stream, status, &body, &[]);
        }
    };

    if req.method == "GET" && req.path == "/healthz" {
        let active = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        let body = serde_json::json!({
            "status": "ok",
            "service": "ckx-agent-sandbox",
            "active_sessions": active,
            "quarantined_sessions": state.counters.quarantined_sessions.load(Ordering::Relaxed),
            "executed_steps": state.counters.executed_steps.load(Ordering::Relaxed),
            "denied_steps": state.counters.denied_steps.load(Ordering::Relaxed),
            "gate_bridge_revoke_failures": state
                .counters
                .gate_bridge_revoke_failures
                .load(Ordering::Relaxed),
        })
        .to_string();
        return write_json(stream, "200 OK", &body, &[]);
    }

    let header_spiffe = find_header(&req.headers, "x-spiffe-id");
    let caller_spiffe = match (mtls_spiffe, header_spiffe) {
        (Some(verified), Some(claimed)) if claimed != verified => {
            state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
            let body = serde_json::json!({
                "error": "X-Spiffe-Id header does not match verified mTLS X.509-SVID",
                "mode": "QUARANTINED",
            })
            .to_string();
            return write_json(
                stream,
                "403 Forbidden",
                &body,
                &[("X-Ckodex-Sandbox-Mode", "QUARANTINED")],
            );
        }
        (Some(verified), _) => verified.to_string(),
        (None, Some(claimed)) => claimed.to_string(),
        (None, None) => {
            state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
            let body = serde_json::json!({ "error": "missing caller SPIFFE identity" }).to_string();
            return write_json(stream, "403 Forbidden", &body, &[]);
        }
    };

    if req.method == "POST" && req.path == "/v1/sessions" {
        let parsed: CreateSessionReq = match serde_json::from_slice(&req.body) {
            Ok(r) => r,
            Err(e) => {
                return write_json(
                    stream,
                    "400 Bad Request",
                    &serde_json::json!({ "error": format!("invalid JSON: {e}") }).to_string(),
                    &[],
                );
            }
        };
        if !is_valid_session_id(&parsed.session_id) {
            return write_json(
                stream,
                "400 Bad Request",
                &serde_json::json!({ "error": "invalid session_id format" }).to_string(),
                &[],
            );
        }
        let lease_dom = match parsed.lease.to_domain() {
            Ok(l) => l,
            Err(msg) => {
                return write_json(
                    stream,
                    "403 Forbidden",
                    &serde_json::json!({ "error": msg }).to_string(),
                    &[],
                );
            }
        };
        let now = parsed.now_unix_s.unwrap_or_else(now_unix_s);
        let policy_dom = parsed.policy.to_domain();
        let sess = match AgentSandboxSession::create(
            &parsed.session_id,
            &caller_spiffe,
            &parsed.base_image_ref,
            lease_dom,
            policy_dom,
            now,
        ) {
            Ok(s) => s,
            Err(err) => {
                state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
                return write_json(
                    stream,
                    "403 Forbidden",
                    &serde_json::json!({ "error": err.to_string(), "mode": "QUARANTINED" })
                        .to_string(),
                    &[("X-Ckodex-Sandbox-Mode", "QUARANTINED")],
                );
            }
        };
        let genesis = sess.head_checkpoint_id().unwrap_or("").to_string();
        let mut container_ids = BTreeMap::new();
        container_ids.insert(genesis.clone(), None);

        let mut map = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= state.config.max_sessions {
            let body =
                serde_json::json!({ "error": "max active sandbox sessions reached" }).to_string();
            return write_json(stream, "503 Service Unavailable", &body, &[]);
        }
        if map.contains_key(&parsed.session_id) {
            let body = serde_json::json!({ "error": "session_id already exists" }).to_string();
            return write_json(stream, "409 Conflict", &body, &[]);
        }
        let header_lease_token = find_header(&req.headers, "x-ckx-lease-token").map(str::to_string);
        let header_traceparent = find_header(&req.headers, "traceparent").map(str::to_string);
        map.insert(
            parsed.session_id.clone(),
            StoredSession {
                session: sess,
                signed_lease: parsed.lease,
                policy_dto: parsed.policy,
                container_ids,
                scope_lease_id: parsed.scope_lease_id.clone(),
                scope_lease_token: parsed.scope_lease_token.or(header_lease_token),
                traceparent: parsed.traceparent.or(header_traceparent),
                exec_lock: Arc::new(Mutex::new(())),
            },
        );
        let body = serde_json::json!({
            "session_id": parsed.session_id,
            "active_branch": "main",
            "genesis_checkpoint_id": genesis,
            "mode": "NORMAL",
            "scope_lease_id": parsed.scope_lease_id,
        })
        .to_string();
        return write_json(stream, "201 Created", &body, &[]);
    }

    let Some(rest) = req.path.strip_prefix("/v1/sessions/") else {
        let body = serde_json::json!({ "error": "unknown sandbox route" }).to_string();
        return write_json(stream, "404 Not Found", &body, &[]);
    };
    let Some((session_id, action)) = rest.split_once('/') else {
        let body = serde_json::json!({ "error": "missing session action" }).to_string();
        return write_json(stream, "404 Not Found", &body, &[]);
    };
    if !is_valid_session_id(session_id) {
        let body = serde_json::json!({ "error": "invalid session_id format" }).to_string();
        return write_json(stream, "400 Bad Request", &body, &[]);
    }

    match (req.method.as_str(), action) {
        ("POST", "exec") => handle_exec(
            stream,
            session_id,
            &caller_spiffe,
            &req.headers,
            &req.body,
            state,
        ),
        ("POST", "branch") => handle_branch(stream, session_id, &caller_spiffe, &req.body, state),
        ("POST", "rewind") => handle_rewind(stream, session_id, &caller_spiffe, &req.body, state),
        ("GET", "replay") => handle_replay(stream, session_id, &caller_spiffe, state),
        ("POST", "quarantine") => {
            handle_quarantine(stream, session_id, &caller_spiffe, &req.body, state)
        }
        _ => write_json(
            stream,
            "404 Not Found",
            r#"{"error":"unknown session action"}"#,
            &[],
        ),
    }
}

fn get_session_exec_lock(state: &ServerState, session_id: &str) -> Option<Arc<Mutex<()>>> {
    let map = state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.get(session_id).map(|s| Arc::clone(&s.exec_lock))
}

fn session_is_quarantined(state: &ServerState, session_id: &str) -> bool {
    let map = state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.get(session_id)
        .is_some_and(|s| s.session.state_vector.lifecycle == LifecycleState::Quarantined)
}

fn handle_exec<S: Read + Write>(
    stream: &mut S,
    session_id: &str,
    caller_spiffe: &str,
    headers: &[(String, String)],
    body: &[u8],
    state: &ServerState,
) -> std::io::Result<()> {
    let parsed: ExecStepReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return write_json(
                stream,
                "400 Bad Request",
                &serde_json::json!({ "error": format!("invalid JSON: {e}") }).to_string(),
                &[],
            );
        }
    };
    let Some(exec_lock) = get_session_exec_lock(state, session_id) else {
        let body = serde_json::json!({ "error": "unknown session_id" }).to_string();
        return write_json(stream, "404 Not Found", &body, &[]);
    };
    // Serialize all exec/branch/rewind mutations per session across gate, broker, and backend.
    let _session_guard = exec_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let now = parsed.now_unix_s.unwrap_or_else(now_unix_s);
    let req_lease_token = parsed
        .scope_lease_token
        .clone()
        .or_else(|| find_header(headers, "x-ckx-lease-token").map(str::to_string));
    let req_traceparent = parsed
        .traceparent
        .clone()
        .or_else(|| find_header(headers, "traceparent").map(str::to_string));

    // Snapshot session state needed for Proof-Before gate consultation & backend call.
    let (
        gate_req,
        base_image_ref,
        prev_cid,
        policy_dom,
        eff_lease_token,
        eff_traceparent,
        eff_scope_id,
    ) = {
        let map = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(stored) = map.get(session_id) else {
            let body = serde_json::json!({ "error": "unknown session_id" }).to_string();
            return write_json(stream, "404 Not Found", &body, &[]);
        };
        if stored.session.agent_spiffe_id != caller_spiffe {
            state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
            let body = serde_json::json!({
                "error": "caller SPIFFE does not own session",
                "mode": "QUARANTINED",
            })
            .to_string();
            return write_json(
                stream,
                "403 Forbidden",
                &body,
                &[("X-Ckodex-Sandbox-Mode", "QUARANTINED")],
            );
        }
        if stored.session.state_vector.lifecycle == LifecycleState::Quarantined {
            state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
            let body = serde_json::json!({
                "error": "session is QUARANTINED",
                "mode": "QUARANTINED",
                "quarantined": true,
            })
            .to_string();
            return write_json(
                stream,
                "403 Forbidden",
                &body,
                &[("X-Ckodex-Sandbox-Mode", "QUARANTINED")],
            );
        }
        let head = stored.session.head_checkpoint_id().unwrap_or("");
        let prev_cid = stored.container_ids.get(head).cloned().flatten();
        let gate_req = GateSandboxStepReq {
            session_id: session_id.to_string(),
            agent_spiffe_id: stored.session.agent_spiffe_id.clone(),
            branch_name: stored.session.active_branch.clone(),
            lease: stored.signed_lease.clone(),
            policy: stored.policy_dto.clone(),
            argv: parsed.argv.clone(),
            working_dir: parsed.working_dir.clone(),
            total_steps: stored.session.total_steps,
            checkpoint_count: stored.session.checkpoints.len(),
            started_at_unix_s: stored.session.started_at_unix_s,
            now_unix_s: now,
            scope_lease_id: stored.scope_lease_id.clone(),
        };
        (
            gate_req,
            stored.session.base_image_ref.clone(),
            prev_cid,
            stored.session.policy.clone(),
            req_lease_token.or_else(|| stored.scope_lease_token.clone()),
            req_traceparent.or_else(|| stored.traceparent.clone()),
            stored.scope_lease_id.clone(),
        )
    };
    let max_out = policy_dom.budget.max_output_bytes;

    // Proof Before: consult ckodex-gate fail-closed.
    let gate_resp = match consult_gate(&state.config.gate_addr, &gate_req) {
        Ok(r) => r,
        Err(err) => {
            state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
            return write_json(
                stream,
                "503 Service Unavailable",
                &serde_json::json!({ "error": "ckodex-gate unavailable (fail-closed)", "detail": err }).to_string(),
                &[],
            );
        }
    };

    if !gate_resp.allowed {
        state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
        if gate_resp.quarantined {
            let mut map = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(stored) = map.get_mut(session_id)
                && stored.session.state_vector.lifecycle != LifecycleState::Quarantined
            {
                let reason = gate_resp
                    .denial_reasons
                    .first()
                    .map_or("gate quarantine", String::as_str);
                stored.session.quarantine(reason);
                state
                    .counters
                    .quarantined_sessions
                    .fetch_add(1, Ordering::Relaxed);
            }
            drop(map);
            if let (Some(sock), Some(sid)) = (
                state.config.gate_bridge_socket.as_deref(),
                eff_scope_id.as_deref(),
            ) {
                let detail = gate_resp
                    .denial_reasons
                    .first()
                    .map_or("gate quarantine", String::as_str);
                if let Err(err) =
                    push_gate_bridge_revoke(sock, sid, caller_spiffe, "quarantine", detail)
                {
                    state
                        .counters
                        .gate_bridge_revoke_failures
                        .fetch_add(1, Ordering::Relaxed);
                    eprintln!("ckx-agent-sandbox: gate-bridge revoke push error: {err}");
                }
            }
        }
        let body = serde_json::json!({
            "error": "sandbox step denied by ckodex-gate",
            "mode": gate_resp.mode,
            "quarantined": gate_resp.quarantined,
            "denial_reasons": gate_resp.denial_reasons,
            "merkle_root_sha384": gate_resp.merkle_root_sha384,
        })
        .to_string();
        return write_json(
            stream,
            "403 Forbidden",
            &body,
            &[
                ("X-Ckodex-Sandbox-Mode", &gate_resp.mode),
                ("X-Ckodex-Gate-Receipt-Root", &gate_resp.merkle_root_sha384),
            ],
        );
    }

    if session_is_quarantined(state, session_id) {
        state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::json!({
            "error": "session was quarantined during step authorization",
            "mode": "QUARANTINED",
            "quarantined": true,
        })
        .to_string();
        return write_json(
            stream,
            "403 Forbidden",
            &body,
            &[("X-Ckodex-Sandbox-Mode", "QUARANTINED")],
        );
    }

    let elapsed_s = now.saturating_sub(gate_req.started_at_unix_s);
    let remaining_s = policy_dom.budget.max_wall_secs.saturating_sub(elapsed_s);
    if policy_dom.budget.max_wall_secs > 0 && remaining_s == 0 {
        state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::json!({
            "error": "sandbox session wall-clock budget exhausted",
            "mode": "SAFE_HOLD",
        })
        .to_string();
        return write_json(stream, "403 Forbidden", &body, &[]);
    }

    // Optional host-side OCI admission via ckx-runner admission-broker (SO_PEERCRED UDS).
    if let Some(ref broker_sock) = state.config.admission_broker_socket {
        let client = match UnixAdmissionBrokerClient::connect(broker_sock) {
            Ok(c) => c,
            Err(err) => {
                state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
                return write_json(
                    stream,
                    "503 Service Unavailable",
                    &serde_json::json!({
                        "error": "admission-broker unavailable (fail-closed)",
                        "detail": err
                    })
                    .to_string(),
                    &[],
                );
            }
        };
        let raw_config_json = match build_sandbox_step_oci_spec_json(
            &parsed.argv,
            &parsed.working_dir,
            &policy_dom,
        ) {
            Ok(spec) => spec,
            Err(err) => {
                state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
                return write_json(
                    stream,
                    "400 Bad Request",
                    &serde_json::json!({ "error": err }).to_string(),
                    &[],
                );
            }
        };
        let step_digest = sha384_hex(
            format!(
                "{session_id}|{}|{}",
                gate_req.total_steps,
                parsed.argv.join(" ")
            )
            .as_bytes(),
        );
        let req = AdmissionBrokerRequest::AdmitDaggerSpec {
            container_id: format!("sbx-{}", &step_digest[..16]),
            raw_config_json,
            operation: "oci:run".to_string(),
            requested_ttl_secs: Some(remaining_s.clamp(1, 3600)),
            scope_lease_token: eff_lease_token.clone(),
            scope_lease_id: eff_scope_id.clone(),
            traceparent: eff_traceparent.clone(),
        };
        match client.admit_dagger_spec(&req) {
            Ok(AdmissionBrokerResponse::Admitted { .. }) => {}
            Ok(AdmissionBrokerResponse::Denied { reason }) => {
                state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
                return write_json(
                    stream,
                    "403 Forbidden",
                    &serde_json::json!({
                        "error": "sandbox step denied by admission-broker",
                        "reason": reason
                    })
                    .to_string(),
                    &[],
                );
            }
            Ok(AdmissionBrokerResponse::TeardownRenewed { .. }) => {
                state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
                let body = serde_json::json!({
                    "error": "unexpected teardown renewal from admission-broker"
                })
                .to_string();
                return write_json(stream, "403 Forbidden", &body, &[]);
            }
            Err(err) => {
                state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
                return write_json(
                    stream,
                    "503 Service Unavailable",
                    &serde_json::json!({
                        "error": "admission-broker RPC failed (fail-closed)",
                        "detail": err
                    })
                    .to_string(),
                    &[],
                );
            }
        }
    }

    if session_is_quarantined(state, session_id) {
        state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::json!({
            "error": "session was quarantined before execution",
            "mode": "QUARANTINED",
            "quarantined": true,
        })
        .to_string();
        return write_json(
            stream,
            "403 Forbidden",
            &body,
            &[("X-Ckodex-Sandbox-Mode", "QUARANTINED")],
        );
    }

    // Execution under bounded budget & zero-DinD (forwarding scoped headers when present).
    let scope_headers_opt = match (&eff_scope_id, &eff_lease_token, &eff_traceparent) {
        (Some(sid), tok, tp) => Some(WireScopeHeaders {
            traceparent: tp
                .clone()
                .unwrap_or_else(|| generate_traceparent(session_id, gate_req.total_steps, now)),
            lease_id: sid.clone(),
            deadline_remaining_ms: remaining_s.saturating_mul(1000),
            lease_token_b64: tok.clone(),
        }),
        _ => None,
    };
    let out = match state.backend.exec_step_scoped(
        &base_image_ref,
        prev_cid.as_deref(),
        &parsed.argv,
        &parsed.working_dir,
        max_out,
        scope_headers_opt.as_ref(),
    ) {
        Ok(o) => o,
        Err(err) => {
            return write_json(
                stream,
                "502 Bad Gateway",
                &serde_json::json!({ "error": "sandbox backend failed", "detail": err })
                    .to_string(),
                &[],
            );
        }
    };

    // Receipt After: commit chained SHA-384 checkpoint (unless quarantined concurrently).
    let out_bytes = out.stdout.len().saturating_add(out.stderr.len());
    let step_in = AgentSandboxStepInput {
        argv: parsed.argv,
        working_dir: parsed.working_dir,
        container_id_digest_sha384: sha384_hex(out.container_id.as_bytes()),
        stdout_sha384: sha384_hex(&out.stdout),
        stderr_sha384: sha384_hex(&out.stderr),
        output_bytes: out_bytes,
        exit_code: out.exit_code,
        now_unix_s: now,
    };

    let ckpt = {
        let mut map = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(stored) = map.get_mut(session_id) else {
            let body = serde_json::json!({ "error": "session disappeared" }).to_string();
            return write_json(stream, "404 Not Found", &body, &[]);
        };
        if stored.session.state_vector.lifecycle == LifecycleState::Quarantined {
            state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
            let body = serde_json::json!({
                "error": "session was quarantined while step executed",
                "mode": "QUARANTINED",
                "quarantined": true,
            })
            .to_string();
            return write_json(
                stream,
                "403 Forbidden",
                &body,
                &[("X-Ckodex-Sandbox-Mode", "QUARANTINED")],
            );
        }
        match stored.session.record_step_checkpoint(&step_in) {
            Ok(c) => {
                stored
                    .container_ids
                    .insert(c.checkpoint_id.clone(), Some(out.container_id));
                c
            }
            Err(err) => {
                state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
                return write_json(
                    stream,
                    "403 Forbidden",
                    &serde_json::json!({ "error": err.to_string() }).to_string(),
                    &[],
                );
            }
        }
    };

    state
        .counters
        .executed_steps
        .fetch_add(1, Ordering::Relaxed);
    let resp = serde_json::json!({
        "checkpoint_id": ckpt.checkpoint_id,
        "checkpoint_sha384": ckpt.checkpoint_sha384,
        "branch_name": ckpt.branch_name,
        "step_index": ckpt.step_index,
        "exit_code": out.exit_code,
        "stdout": String::from_utf8_lossy(&out.stdout),
        "stderr": String::from_utf8_lossy(&out.stderr),
        "merkle_root_sha384": gate_resp.merkle_root_sha384,
        "gate_signature_hex": gate_resp.signature_hex,
    })
    .to_string();
    write_json(
        stream,
        "200 OK",
        &resp,
        &[
            ("X-Ckodex-Sandbox-Mode", "NORMAL"),
            ("X-Ckodex-Gate-Receipt-Root", &gate_resp.merkle_root_sha384),
        ],
    )
}

fn handle_branch<S: Read + Write>(
    stream: &mut S,
    session_id: &str,
    caller_spiffe: &str,
    body: &[u8],
    state: &ServerState,
) -> std::io::Result<()> {
    let parsed: ForkBranchReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return write_json(
                stream,
                "400 Bad Request",
                &serde_json::json!({ "error": format!("invalid JSON: {e}") }).to_string(),
                &[],
            );
        }
    };
    let Some(exec_lock) = get_session_exec_lock(state, session_id) else {
        let body = serde_json::json!({ "error": "unknown session_id" }).to_string();
        return write_json(stream, "404 Not Found", &body, &[]);
    };
    let _session_guard = exec_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut map = state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(stored) = map.get_mut(session_id) else {
        let body = serde_json::json!({ "error": "unknown session_id" }).to_string();
        return write_json(stream, "404 Not Found", &body, &[]);
    };
    if stored.session.agent_spiffe_id != caller_spiffe {
        let body =
            serde_json::json!({ "error": "caller SPIFFE identity does not own sandbox session" })
                .to_string();
        return write_json(stream, "403 Forbidden", &body, &[]);
    }
    match stored
        .session
        .fork_branch(&parsed.branch_name, parsed.from_checkpoint_id.as_deref())
    {
        Ok(head) => write_json(
            stream,
            "200 OK",
            &serde_json::json!({ "branch_name": parsed.branch_name, "head_checkpoint_id": head })
                .to_string(),
            &[],
        ),
        Err(err) => write_json(
            stream,
            "403 Forbidden",
            &serde_json::json!({ "error": err.to_string() }).to_string(),
            &[],
        ),
    }
}

fn handle_rewind<S: Read + Write>(
    stream: &mut S,
    session_id: &str,
    caller_spiffe: &str,
    body: &[u8],
    state: &ServerState,
) -> std::io::Result<()> {
    let parsed: RewindReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return write_json(
                stream,
                "400 Bad Request",
                &serde_json::json!({ "error": format!("invalid JSON: {e}") }).to_string(),
                &[],
            );
        }
    };
    let Some(exec_lock) = get_session_exec_lock(state, session_id) else {
        let body = serde_json::json!({ "error": "unknown session_id" }).to_string();
        return write_json(stream, "404 Not Found", &body, &[]);
    };
    let _session_guard = exec_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut map = state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(stored) = map.get_mut(session_id) else {
        let body = serde_json::json!({ "error": "unknown session_id" }).to_string();
        return write_json(stream, "404 Not Found", &body, &[]);
    };
    if stored.session.agent_spiffe_id != caller_spiffe {
        let body =
            serde_json::json!({ "error": "caller SPIFFE identity does not own sandbox session" })
                .to_string();
        return write_json(stream, "403 Forbidden", &body, &[]);
    }
    match stored.session.rewind(&parsed.checkpoint_id) {
        Ok(ckpt) => write_json(
            stream,
            "200 OK",
            &serde_json::json!({
                "branch_name": stored.session.active_branch,
                "checkpoint_id": ckpt.checkpoint_id,
                "checkpoint_sha384": ckpt.checkpoint_sha384,
            })
            .to_string(),
            &[],
        ),
        Err(err) => write_json(
            stream,
            "403 Forbidden",
            &serde_json::json!({ "error": err.to_string() }).to_string(),
            &[],
        ),
    }
}

fn handle_replay<S: Read + Write>(
    stream: &mut S,
    session_id: &str,
    caller_spiffe: &str,
    state: &ServerState,
) -> std::io::Result<()> {
    let map = state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(stored) = map.get(session_id) else {
        return write_json(
            stream,
            "404 Not Found",
            r#"{"error":"unknown session_id"}"#,
            &[],
        );
    };
    if stored.session.agent_spiffe_id != caller_spiffe
        && !caller_spiffe.starts_with("spiffe://ckodex.internal/secops/")
    {
        return write_json(
            stream,
            "403 Forbidden",
            r#"{"error":"caller SPIFFE identity does not own sandbox session"}"#,
            &[],
        );
    }
    let dag_ok = stored.session.verify_dag_integrity().is_ok();
    let checkpoints: Vec<serde_json::Value> = stored
        .session
        .checkpoints
        .values()
        .map(|c| {
            serde_json::json!({
                "checkpoint_id": c.checkpoint_id,
                "parent_checkpoint_id": c.parent_checkpoint_id,
                "branch_name": c.branch_name,
                "step_index": c.step_index,
                "command": c.command,
                "working_dir": c.working_dir,
                "exit_code": c.exit_code,
                "checkpoint_sha384": c.checkpoint_sha384,
            })
        })
        .collect();
    let body = serde_json::json!({
        "session_id": stored.session.session_id,
        "active_branch": stored.session.active_branch,
        "branches": stored.session.branches,
        "total_steps": stored.session.total_steps,
        "lifecycle": format!("{:?}", stored.session.state_vector.lifecycle),
        "dag_integrity_verified": dag_ok,
        "checkpoints": checkpoints,
    })
    .to_string();
    write_json(stream, "200 OK", &body, &[])
}

fn handle_quarantine<S: Read + Write>(
    stream: &mut S,
    session_id: &str,
    caller_spiffe: &str,
    body: &[u8],
    state: &ServerState,
) -> std::io::Result<()> {
    let parsed: QuarantineReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return write_json(
                stream,
                "400 Bad Request",
                &serde_json::json!({ "error": format!("invalid JSON: {e}") }).to_string(),
                &[],
            );
        }
    };
    let scope_lease_id = {
        let mut map = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(stored) = map.get_mut(session_id) else {
            let body = serde_json::json!({ "error": "unknown session_id" }).to_string();
            return write_json(stream, "404 Not Found", &body, &[]);
        };
        if stored.session.agent_spiffe_id != caller_spiffe
            && !caller_spiffe.starts_with("spiffe://ckodex.internal/secops/")
        {
            state.counters.denied_steps.fetch_add(1, Ordering::Relaxed);
            let body = serde_json::json!({
                "error": "caller SPIFFE identity is not session owner or secops"
            })
            .to_string();
            return write_json(stream, "403 Forbidden", &body, &[]);
        }
        if stored.session.state_vector.lifecycle != LifecycleState::Quarantined {
            stored.session.quarantine(&parsed.reason);
            state
                .counters
                .quarantined_sessions
                .fetch_add(1, Ordering::Relaxed);
        }
        stored.scope_lease_id.clone()
    };
    if let (Some(sock), Some(sid)) = (
        state.config.gate_bridge_socket.as_deref(),
        scope_lease_id.as_deref(),
    ) && let Err(err) =
        push_gate_bridge_revoke(sock, sid, caller_spiffe, "quarantine", &parsed.reason)
    {
        state
            .counters
            .gate_bridge_revoke_failures
            .fetch_add(1, Ordering::Relaxed);
        eprintln!("ckx-agent-sandbox: gate-bridge quarantine push error: {err}");
    }
    let resp = serde_json::json!({
        "mode": "QUARANTINED",
        "quarantined": true,
    })
    .to_string();
    write_json(
        stream,
        "200 OK",
        &resp,
        &[("X-Ckodex-Sandbox-Mode", "QUARANTINED")],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gql_quote_escapes_control_characters() {
        let q = gql_quote("a\x00b\x1bc\x08d\x7fe\n\"\\");
        assert_eq!(q, "\"a\\u0000b\\u001bc\\u0008d\\u007fe\\n\\\"\\\\\"");
    }

    #[test]
    fn parse_dagger_sandbox_response_rejects_truncation_and_missing_exit_code() {
        let overflow = r#"{"data":{"container":{"from":{"withWorkdir":{"withExec":{"id":"c1","stdout":"","stderr":"","exitCode":3000000000}}}}}}"#;
        assert!(parse_dagger_sandbox_response(overflow, false, 1024).is_err());

        let missing = r#"{"data":{"container":{"from":{"withWorkdir":{"withExec":{"id":"c1","stdout":"","stderr":""}}}}}}"#;
        assert!(parse_dagger_sandbox_response(missing, false, 1024).is_err());
    }

    #[test]
    fn session_id_and_encoded_traversal_and_duplicate_sec_headers_rejected() {
        assert!(is_valid_session_id("sbx-coder_1"));
        assert!(!is_valid_session_id(""));
        assert!(!is_valid_session_id(&"a".repeat(65)));
        assert!(!is_valid_session_id("a..b"));
        assert!(!is_valid_session_id("a/b"));
        assert!(!is_valid_session_id("a%2eb"));

        assert!(validate_target_no_encoded_traversal("/v1/sessions/s1/%2e%2e/exec").is_err());
        assert!(validate_target_no_encoded_traversal("/v1/sessions/s1%2fexec").is_err());
        assert!(validate_target_no_encoded_traversal("/v1/sessions/s1%5cexec").is_err());
        assert!(validate_target_no_encoded_traversal("/v1/sessions/s1%00exec").is_err());

        for hdr in ["X-Spiffe-Id", "x-ckx-lease-token", "traceparent"] {
            let raw =
                format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n{hdr}: a\r\n{hdr}: b\r\n\r\n");
            assert!(
                read_http_request(&mut std::io::Cursor::new(raw.as_bytes())).is_err(),
                "expected duplicate {hdr} rejection"
            );
        }

        let tp = generate_traceparent("s1", 3, 1700000000);
        assert!(tp.starts_with("00-") && tp.ends_with("-01"));
        assert!(!tp.contains("00000000000000000000000000000000"));
    }
}
