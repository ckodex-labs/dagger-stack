#![forbid(unsafe_code)]
//! CLI entry point for `ckx-cas-proxy` (Distributed Two-Tier Sovereign CAS Proxy).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ckx_cas_proxy::{CasProxyConfig, CkxCasProxyServer, DEFAULT_UPSTREAM_TIMEOUT};
use libdagger_adapters::{
    Cnsa2TlsProfile, DeterministicAirgapAdapter, RotatingSvidSource, TlsServerConfigSpec,
};
use libdagger_domain::{
    CacheTrustTier, CachedStateEntry, CasAccessMode, CasAccessRequest, Coherence, CryptoFipsPort,
    EvidenceStatus, LifecycleState, Presence, StateVector, Valence, evaluate_cas_access,
    sha384_hex,
};

fn run_self_check() -> ExitCode {
    let adapter = DeterministicAirgapAdapter {
        spiffe_id: "spiffe://ckodex.internal/services/ckx-cas-proxy".to_string(),
        simulate_post_failure: false,
    };
    let post = match adapter.verify_fips_post() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FIPS POST failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let cap = sha384_hex(b"self-check-capsule");
    let inp = sha384_hex(b"self-check-inputs");
    let rt = sha384_hex(b"self-check-runtime");
    let entry = CachedStateEntry {
        key: "/v2/self-check/blobs/sha256:0000".to_string(),
        capsule_sha384: cap.clone(),
        input_commitments_sha384: inp.clone(),
        runtime_sha384: rt.clone(),
        policy_epoch: "epoch-self-check".to_string(),
        trust_epoch: "trust-self-check".to_string(),
        trust_tier: CacheTrustTier::ProtectedRw,
        state_vector: StateVector {
            presence: Presence::Present,
            valence: Valence::Positive,
            coherence: Coherence::Coherent,
            evidence_status: EvidenceStatus::Verified,
            lifecycle: LifecycleState::VerifiedHermetic,
            epoch: 1,
            anti_relations: Vec::new(),
        },
        created_at_unix_s: 10,
        expires_at_unix_s: 1000,
        invalidated: false,
        invalidation_reason: None,
    };

    let rw_ok = evaluate_cas_access(
        None,
        &CasAccessRequest {
            caller_spiffe_id: "spiffe://ckodex.internal/engines/protected-rw".to_string(),
            caller_tier: CacheTrustTier::ProtectedRw,
            mode: CasAccessMode::ReadWrite,
            object_key: entry.key.clone(),
            target_capsule_sha384: cap.clone(),
            input_commitments_sha384: inp.clone(),
            runtime_sha384: rt.clone(),
            current_policy_epoch: "epoch-self-check".to_string(),
            current_trust_epoch: "trust-self-check".to_string(),
            now_unix_s: 100,
        },
    )
    .allowed;
    let ro_ok = evaluate_cas_access(
        Some(&entry),
        &CasAccessRequest {
            caller_spiffe_id: "spiffe://ckodex.internal/engines/isolated-pr-ro".to_string(),
            caller_tier: CacheTrustTier::IsolatedPrRo,
            mode: CasAccessMode::ReadOnly,
            object_key: entry.key.clone(),
            target_capsule_sha384: cap.clone(),
            input_commitments_sha384: inp.clone(),
            runtime_sha384: rt.clone(),
            current_policy_epoch: "epoch-self-check".to_string(),
            current_trust_epoch: "trust-self-check".to_string(),
            now_unix_s: 100,
        },
    )
    .allowed;
    let pr_write = evaluate_cas_access(
        None,
        &CasAccessRequest {
            caller_spiffe_id: "spiffe://ckodex.internal/engines/isolated-pr-ro".to_string(),
            caller_tier: CacheTrustTier::IsolatedPrRo,
            mode: CasAccessMode::ReadWrite,
            object_key: entry.key,
            target_capsule_sha384: cap,
            input_commitments_sha384: inp,
            runtime_sha384: rt,
            current_policy_epoch: "epoch-self-check".to_string(),
            current_trust_epoch: "trust-self-check".to_string(),
            now_unix_s: 100,
        },
    );

    if !rw_ok || !ro_ok || pr_write.allowed || !pr_write.poisoning_attempt {
        eprintln!("ckx-cas-proxy self-check invariant failure");
        return ExitCode::FAILURE;
    }

    println!(
        "{{\"status\":\"ok\",\"service\":\"ckx-cas-proxy\",\"fips_module\":\"{}\",\"cmvp_certificate\":\"{}\",\"rw_allowed\":true,\"downward_ro_allowed\":true,\"pr_write_quarantined\":true}}",
        post.module_name, post.cmvp_certificate
    );
    ExitCode::SUCCESS
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn run_server(args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut listen = "127.0.0.1:8444".to_string();
    let mut upstream = "127.0.0.1:28500".to_string();
    let mut gate_addr = "127.0.0.1:9090".to_string();
    let mut policy_epoch = "epoch-2026-04".to_string();
    let mut trust_epoch = "trust-2026-04".to_string();
    let mut tls_ca: Option<PathBuf> = None;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut tls_profile = Cnsa2TlsProfile::Strict;
    let mut svid_reload_secs: u64 = 30;
    let mut upstream_timeout_secs: u64 = DEFAULT_UPSTREAM_TIMEOUT.as_secs();

    let mut it = args;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--listen" => listen = next_arg(&mut it, "--listen")?,
            "--upstream" => upstream = next_arg(&mut it, "--upstream")?,
            "--gate-addr" => gate_addr = next_arg(&mut it, "--gate-addr")?,
            "--policy-epoch" => policy_epoch = next_arg(&mut it, "--policy-epoch")?,
            "--trust-epoch" => trust_epoch = next_arg(&mut it, "--trust-epoch")?,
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
                svid_reload_secs = next_arg(&mut it, "--svid-reload-secs")?
                    .parse::<u64>()
                    .map_err(|e| format!("bad --svid-reload-secs: {e}"))?;
            }
            "--upstream-timeout-secs" => {
                upstream_timeout_secs = next_arg(&mut it, "--upstream-timeout-secs")?
                    .parse::<u64>()
                    .map_err(|e| format!("bad --upstream-timeout-secs: {e}"))?
                    .clamp(1, 86_400);
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
    }

    let mut cfg = CasProxyConfig::new(upstream, gate_addr);
    cfg.active_policy_epoch = policy_epoch;
    cfg.active_trust_epoch = trust_epoch;
    cfg.upstream_timeout = Duration::from_secs(upstream_timeout_secs);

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
            let watcher = source.start_watcher(Duration::from_secs(svid_reload_secs.max(1)));
            let server = CkxCasProxyServer::start_tls_rotating(&listen, cfg, source)
                .map_err(|e| format!("failed to start TLS CAS proxy: {e}"))?;
            (server, Some(watcher))
        }
        (None, None, None) => {
            let server = CkxCasProxyServer::start_loopback(&listen, cfg)
                .map_err(|e| format!("failed to start loopback CAS proxy: {e}"))?;
            (server, None)
        }
        _ => {
            return Err(
                "all three of --tls-ca, --tls-cert, and --tls-key must be provided together"
                    .to_string(),
            );
        }
    };

    eprintln!("ckx-cas-proxy listening on {}", srv.local_addr());
    let running = AtomicBool::new(true);
    while running.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_secs(3600));
    }
    srv.shutdown();
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--self-check") {
        return run_self_check();
    }
    match run_server(args.into_iter()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ckx-cas-proxy error: {e}");
            ExitCode::FAILURE
        }
    }
}
