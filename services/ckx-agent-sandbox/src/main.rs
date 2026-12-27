#![forbid(unsafe_code)]
//! CLI entry point for `ckx-agent-sandbox` (Governed AI Agent Sandbox Runtime).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use ckx_agent_sandbox::{
    CkxAgentSandboxServer, DaggerGraphQlBackend, DeterministicMockBackend, SandboxExecBackend,
    SandboxServerConfig,
};
use libdagger_adapters::{
    Cnsa2TlsProfile, DeterministicAirgapAdapter, RotatingSvidSource, TlsServerConfigSpec,
};
use libdagger_domain::{
    AgentBudget, AgentSandboxPolicy, AgentSandboxSession, AgentSandboxStepInput, CacheTrustTier,
    CapabilityLease, CryptoFipsPort, LifecycleState, sha384_hex,
};

fn run_self_check() -> ExitCode {
    let adapter = DeterministicAirgapAdapter {
        spiffe_id: "spiffe://ckodex.internal/services/ckx-agent-sandbox".to_string(),
        simulate_post_failure: false,
    };
    let post = match adapter.verify_fips_post() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FIPS POST failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let base_img = "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6".to_string();
    let lease = CapabilityLease {
        lease_id: "self-check-lease".to_string(),
        issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
        subject_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
        allowed_pool: CacheTrustTier::UntrustedSandbox,
        allowed_secret_schemes: vec![],
        allow_network: false,
        allowed_mounts: vec!["/workspace".to_string()],
        issued_at_unix_s: 10,
        expires_at_unix_s: 1000,
        parent_lease_sha384: None,
    };
    let policy = AgentSandboxPolicy {
        allowed_base_images: vec![base_img.clone()],
        allow_network: false,
        forbid_dagger_in_dagger: true,
        forbid_insecure_root_capabilities: true,
        allowed_command_prefixes: vec!["cargo".to_string()],
        denied_command_patterns: vec!["curl".to_string(), "sudo".to_string()],
        writable_workspace_prefix: "/workspace".to_string(),
        budget: AgentBudget::default(),
    };
    let mut sess = match AgentSandboxSession::create(
        "self-check",
        "spiffe://ckodex.internal/agents/coder",
        base_img,
        lease,
        policy,
        100,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("self-check session create failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let genesis = sess.head_checkpoint_id().unwrap_or("").to_string();
    let step_ok = AgentSandboxStepInput {
        argv: vec!["cargo".to_string(), "--version".to_string()],
        working_dir: "/workspace".to_string(),
        container_id_digest_sha384: sha384_hex(b"cid-1"),
        stdout_sha384: sha384_hex(b"cargo 1.98"),
        stderr_sha384: sha384_hex(b""),
        output_bytes: 10,
        exit_code: 0,
        now_unix_s: 110,
    };
    let ok = sess.record_step_checkpoint(&step_ok).is_ok()
        && sess.fork_branch("spec-a", Some(&genesis)).is_ok()
        && sess.rewind(&genesis).is_ok()
        && sess.verify_dag_integrity().is_ok();
    let breakout = AgentSandboxStepInput {
        argv: vec!["curl".to_string(), "https://evil.example".to_string()],
        working_dir: "/workspace".to_string(),
        container_id_digest_sha384: sha384_hex(b"cid-bad"),
        stdout_sha384: sha384_hex(b""),
        stderr_sha384: sha384_hex(b""),
        output_bytes: 0,
        exit_code: 1,
        now_unix_s: 120,
    };
    let quarantined = sess.record_step_checkpoint(&breakout).is_err()
        && sess.state_vector.lifecycle == LifecycleState::Quarantined;

    if !ok || !quarantined {
        eprintln!("ckx-agent-sandbox self-check invariant failure");
        return ExitCode::FAILURE;
    }

    let out = serde_json::json!({
        "status": "ok",
        "service": "ckx-agent-sandbox",
        "fips_module": post.module_name,
        "cmvp_certificate": post.cmvp_certificate,
        "dag_verified": true,
        "breakout_quarantined": true,
    });
    println!("{out}");
    ExitCode::SUCCESS
}

fn help_text() -> &'static str {
    "Usage: ckx-agent-sandbox [OPTIONS]\n\n\
     Options:\n\
       --listen <ADDR>                   Listen address (default: 127.0.0.1:8445)\n\
       --gate-addr <ADDR>                ckodex-gate address (default: 127.0.0.1:9090)\n\
       --dagger-endpoint <URI>           Dagger session HTTP(S) endpoint\n\
       --mock-backend                    Use deterministic in-memory mock backend\n\
       --admission-broker-socket <PATH>  UDS path for ckx-runner admission-broker\n\
       --gate-bridge-socket <PATH>       UDS path for GateScopeBridge revoke push\n\
       --tls-ca <FILE>                   SPIFFE CA bundle PEM (requires cert and key)\n\
       --tls-cert <FILE>                 Server X.509-SVID cert PEM\n\
       --tls-key <FILE>                  Server X.509-SVID private key PEM\n\
       --tls-profile <PROFILE>           strict | transitional (default: strict)\n\
       --svid-reload-secs <SECS>         SVID reload interval 1..=86400 (default: 30)\n\
       --self-check                      Run offline FIPS/policy self-check and exit\n\
       -h, --help                        Print help and exit\n"
}

fn validate_non_empty_no_ctl(val: &str, name: &str) -> Result<String, String> {
    if val.trim().is_empty() || val.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!(
            "{name} must be non-empty and contain no control characters"
        ));
    }
    Ok(val.to_string())
}

fn parse_session_port(raw: &str) -> Result<u16, String> {
    let s = raw.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid DAGGER_SESSION_PORT '{raw}'"));
    }
    let port = s
        .parse::<u16>()
        .map_err(|e| format!("invalid DAGGER_SESSION_PORT '{raw}': {e}"))?;
    if port == 0 {
        return Err("DAGGER_SESSION_PORT must be in 1..=65535".to_string());
    }
    Ok(port)
}

fn parse_bounded_secs(raw: &str, flag: &str) -> Result<u64, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("bad {flag} '{raw}': expected digits in 1..=86400"));
    }
    let val = raw
        .parse::<u64>()
        .map_err(|e| format!("bad {flag} '{raw}': {e}"))?;
    if !(1..=86_400).contains(&val) {
        return Err(format!("{flag} must be in 1..=86400, got {val}"));
    }
    Ok(val)
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn run_server(args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut listen = "127.0.0.1:8445".to_string();
    let mut gate_addr = "127.0.0.1:9090".to_string();
    let mut dagger_endpoint: Option<String> = None;
    let mut use_mock = false;
    let mut tls_ca: Option<PathBuf> = None;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut tls_profile = Cnsa2TlsProfile::Strict;
    let mut svid_reload_secs: u64 = 30;
    let mut admission_broker_socket: Option<PathBuf> = std::env::var("CKX_ADMISSION_BROKER_SOCKET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let mut gate_bridge_socket: Option<PathBuf> = std::env::var("CKX_GATE_BRIDGE_SOCKET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);

    let mut it = args;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--listen" => {
                listen = validate_non_empty_no_ctl(&next_arg(&mut it, "--listen")?, "--listen")?;
            }
            "--gate-addr" => {
                gate_addr =
                    validate_non_empty_no_ctl(&next_arg(&mut it, "--gate-addr")?, "--gate-addr")?;
            }
            "--dagger-endpoint" => {
                dagger_endpoint = Some(validate_non_empty_no_ctl(
                    &next_arg(&mut it, "--dagger-endpoint")?,
                    "--dagger-endpoint",
                )?);
            }
            "--mock-backend" => use_mock = true,
            "--admission-broker-socket" => {
                admission_broker_socket = Some(PathBuf::from(next_arg(
                    &mut it,
                    "--admission-broker-socket",
                )?));
            }
            "--gate-bridge-socket" => {
                gate_bridge_socket =
                    Some(PathBuf::from(next_arg(&mut it, "--gate-bridge-socket")?));
            }
            "--tls-ca" => tls_ca = Some(PathBuf::from(next_arg(&mut it, "--tls-ca")?)),
            "--tls-cert" => tls_cert = Some(PathBuf::from(next_arg(&mut it, "--tls-cert")?)),
            "--tls-key" => tls_key = Some(PathBuf::from(next_arg(&mut it, "--tls-key")?)),
            "--tls-profile" => {
                let raw = next_arg(&mut it, "--tls-profile")?;
                tls_profile = match raw.as_str() {
                    "strict" | "cnsa2" => Cnsa2TlsProfile::Strict,
                    "transitional" => Cnsa2TlsProfile::TransitionalX509,
                    other => {
                        return Err(format!(
                            "unsupported --tls-profile '{other}' (expected strict or transitional)"
                        ));
                    }
                };
            }
            "--svid-reload-secs" => {
                svid_reload_secs = parse_bounded_secs(
                    &next_arg(&mut it, "--svid-reload-secs")?,
                    "--svid-reload-secs",
                )?;
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
    }

    let backend: Arc<dyn SandboxExecBackend> = if use_mock {
        Arc::new(DeterministicMockBackend::new())
    } else if let Some(ep) = dagger_endpoint {
        let raw_token = std::env::var("DAGGER_SESSION_TOKEN").unwrap_or_default();
        let token = raw_token.trim().to_string();
        if raw_token.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("DAGGER_SESSION_TOKEN contains control characters".to_string());
        }
        if (ep.starts_with("http://") || ep.starts_with("https://")) && token.is_empty() {
            return Err(
                "DAGGER_SESSION_TOKEN is required and must be non-empty for HTTP(S) --dagger-endpoint"
                    .to_string(),
            );
        }
        Arc::new(DaggerGraphQlBackend::new(ep, token))
    } else if let (Ok(port_raw), Ok(token_raw)) = (
        std::env::var("DAGGER_SESSION_PORT"),
        std::env::var("DAGGER_SESSION_TOKEN"),
    ) {
        let port = parse_session_port(&port_raw)?;
        let token = validate_non_empty_no_ctl(&token_raw, "DAGGER_SESSION_TOKEN")?;
        Arc::new(DaggerGraphQlBackend::new(
            format!("http://127.0.0.1:{port}"),
            token.trim().to_string(),
        ))
    } else {
        return Err(
            "specify --dagger-endpoint, DAGGER_SESSION_PORT+DAGGER_SESSION_TOKEN, or --mock-backend"
                .to_string(),
        );
    };

    let mut cfg = SandboxServerConfig::new(gate_addr);
    cfg.admission_broker_socket = admission_broker_socket;
    cfg.gate_bridge_socket = gate_bridge_socket;
    let (srv, _watcher) = match (tls_ca, tls_cert, tls_key) {
        (Some(ca), Some(cert), Some(key)) => {
            let source = Arc::new(
                RotatingSvidSource::from_spec(TlsServerConfigSpec {
                    ca_path: ca,
                    cert_path: cert,
                    key_path: key,
                    profile: tls_profile,
                    require_client_auth: true,
                })
                .map_err(|e| format!("failed to load SPIFFE SVID bundle: {e}"))?,
            );
            let watcher = source.start_watcher(Duration::from_secs(svid_reload_secs));
            let server = CkxAgentSandboxServer::start_tls_rotating(&listen, cfg, backend, source)
                .map_err(|e| format!("failed to start TLS sandbox server: {e}"))?;
            (server, Some(watcher))
        }
        (None, None, None) => {
            let server = CkxAgentSandboxServer::start_loopback(&listen, cfg, backend)
                .map_err(|e| format!("failed to start loopback sandbox server: {e}"))?;
            (server, None)
        }
        _ => {
            return Err(
                "all three of --tls-ca, --tls-cert, and --tls-key must be provided together"
                    .to_string(),
            );
        }
    };

    eprintln!("ckx-agent-sandbox listening on {}", srv.local_addr());
    let running = AtomicBool::new(true);
    while running.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_secs(3600));
    }
    srv.shutdown();
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") {
        print!("{}", help_text());
        return ExitCode::SUCCESS;
    }
    if args.len() == 1 && args[0] == "--self-check" {
        return run_self_check();
    }
    match run_server(args.into_iter()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ckx-agent-sandbox error: {e}");
            ExitCode::FAILURE
        }
    }
}
