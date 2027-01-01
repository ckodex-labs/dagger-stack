#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ckodex_gate::{
    AdmitModuleHttpRequest, AttenuateLeaseHttpRequest, CasAccessEntryDto, CasAccessHttpRequest,
    CasAccessHttpResponse, CkodexGateServer, GateBridgeRequest, MAX_GATE_BRIDGE_MESSAGE_BYTES,
    RouteAuthzRequest, RouteAuthzResponse, SandboxBudgetDto, SandboxPolicyDto,
    SandboxStepHttpRequest, SignedResetEvidenceDto, UnixGateBridgeClient,
};
use libdagger_adapters::{
    MlDsa87Signer, OFFLINE_BUNDLE_CONTEXT, SignedOfflineBundle, SignedResetEvidence,
};
use libdagger_domain::{ResetEvidence, sha384_hex};

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let subsec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{subsec}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_raw(addr: SocketAddr, raw: &[u8]) -> (String, String) {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(raw).unwrap();
    s.flush().unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap_or((out.as_str(), ""));
    let status = head.lines().next().unwrap_or("").to_string();
    (status, body.to_string())
}

fn http_json(addr: SocketAddr, method: &str, path: &str, body: &str) -> (String, String) {
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    http_raw(addr, req.as_bytes())
}

#[test]
fn rejects_zero_max_inflight_and_malformed_http_request_lines() {
    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    assert!(CkodexGateServer::start("127.0.0.1:0", Arc::clone(&signer), 0).is_err());

    let srv = CkodexGateServer::start("127.0.0.1:0", signer, 8).unwrap();
    let addr = srv.local_addr();

    for bad_req in [
        b"GET /healthz\r\nHost: localhost\r\n\r\n".as_slice(),
        b"GET /healthz HTTP/2.0\r\nHost: localhost\r\n\r\n".as_slice(),
        b"GET /healthz HTTP/1.1 EXTRA\r\nHost: localhost\r\n\r\n".as_slice(),
        b"GET  /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
        b"GET healthz HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
    ] {
        let (st, _) = http_raw(addr, bad_req);
        assert!(
            st.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for {bad_req:?}, got {st}"
        );
    }

    let (st, _) = http_json(addr, "GET", "/v1/scope/status/bad%20id", "");
    assert!(st.starts_with("HTTP/1.1 400 Bad Request"), "got {st}");

    srv.shutdown();
}

#[test]
fn rejects_duplicate_lease_overwrite_and_enforces_reset_key_pinning() {
    let reset_signer = MlDsa87Signer::generate_random().unwrap();
    let rogue_signer = MlDsa87Signer::generate_random().unwrap();
    let reset_vk_sha384 = sha384_hex(&hex::decode(reset_signer.verifying_key_hex()).unwrap());
    let trusted_root = format!(
        r#"{{"offlineOnly":true,"tufRequired":false,"tlogs":[{{"hashAlgorithm":"SHA2_384"}}],"trustedSigners":[{{"id":"spiffe://ckodex.internal/ci/signer/modules","algorithm":"ML-DSA-87","verifyingKeySha384":"{reset_vk_sha384}"}}],"resetAuthorities":[{{"actor":"human:secops","algorithm":"ML-DSA-87","verifyingKeySha384":"{reset_vk_sha384}"}}]}}"#
    );
    let srv = CkodexGateServer::start_with_config(
        "127.0.0.1:0",
        Arc::new(MlDsa87Signer::generate_random().unwrap()),
        16,
        None,
        Some(trusted_root.into_bytes()),
    )
    .unwrap();
    let addr = srv.local_addr();

    let reg = serde_json::json!({
        "lease_id": "dup-lease-1",
        "scope_urn": "urn:ckx:scope:dup-1",
        "subject_spiffe_id": "spiffe://ckodex.internal/agents/worker",
        "revocable_by": ["spiffe://ckodex.internal/secops/oncall"],
        "heartbeat_interval_ms": 100,
        "deadline_remaining_ms": 60000
    })
    .to_string();
    let (st, _) = http_json(addr, "POST", "/v1/scope/register", &reg);
    assert!(st.contains("200 OK"), "got {st}");

    // Active duplicate rejected
    let (st, body) = http_json(addr, "POST", "/v1/scope/register", &reg);
    assert!(st.contains("403 Forbidden"), "got {st}: {body}");

    // Self-parent cycle rejected
    let self_parent = serde_json::json!({
        "lease_id": "self-cyc",
        "parent_lease_id": "self-cyc",
        "scope_urn": "urn:ckx:scope:self-cyc",
        "subject_spiffe_id": "spiffe://ckodex.internal/agents/worker",
        "heartbeat_interval_ms": 100,
        "deadline_remaining_ms": 60000
    })
    .to_string();
    let (st, _) = http_json(addr, "POST", "/v1/scope/register", &self_parent);
    assert!(st.contains("403 Forbidden"), "got {st}");

    // Invalid revoke level rejected with 400
    let bad_level = serde_json::json!({
        "lease_id": "dup-lease-1",
        "actor_spiffe_id": "spiffe://ckodex.internal/secops/oncall",
        "cause_kind": "quarantine",
        "detail": "bad-level",
        "level": "medium"
    })
    .to_string();
    let (st, _) = http_json(addr, "POST", "/v1/scope/revoke", &bad_level);
    assert!(st.contains("400 Bad Request"), "got {st}");

    // Valid quarantine revoke succeeds
    let rev = serde_json::json!({
        "lease_id": "dup-lease-1",
        "actor_spiffe_id": "spiffe://ckodex.internal/secops/oncall",
        "cause_kind": "quarantine",
        "detail": "incident",
        "level": "hard"
    })
    .to_string();
    let (st, rev_body) = http_json(addr, "POST", "/v1/scope/revoke", &rev);
    assert!(st.contains("200 OK"), "got {st}: {rev_body}");
    let q_sha =
        serde_json::from_str::<serde_json::Value>(&rev_body).unwrap()["quarantine_receipt_sha384"]
            .as_str()
            .unwrap()
            .to_string();

    // Missing reset_evidence rejected with 400
    let no_ev = serde_json::json!({
        "scope_urn": "urn:ckx:scope:dup-1",
        "quarantined_receipt_sha384": q_sha,
        "approved_by_actor": "human:secops",
        "reason": "no sig"
    })
    .to_string();
    let (st, _) = http_json(addr, "POST", "/v1/scope/reset", &no_ev);
    assert!(st.contains("400 Bad Request"), "got {st}");

    // Unpinned rogue key signing as human:secops rejected with 403
    let rogue_ev = ResetEvidence::new(
        "urn:ckx:scope:dup-1",
        &q_sha,
        "human:secops",
        "forged",
        1_765_000_000_000,
    )
    .unwrap();
    let rogue_signed = SignedResetEvidence::sign(&rogue_signer, rogue_ev).unwrap();
    let rogue_reset = serde_json::json!({
        "scope_urn": "urn:ckx:scope:dup-1",
        "quarantined_receipt_sha384": q_sha,
        "approved_by_actor": "human:secops",
        "reason": "forged",
        "reset_evidence": SignedResetEvidenceDto::from_signed(&rogue_signed)
    })
    .to_string();
    let (st, body) = http_json(addr, "POST", "/v1/scope/reset", &rogue_reset);
    assert!(st.contains("403 Forbidden"), "got {st}: {body}");

    // Pinned secops key accepted
    let good_ev = ResetEvidence::new(
        "urn:ckx:scope:dup-1",
        &q_sha,
        "human:secops",
        "verified",
        1_765_000_000_000,
    )
    .unwrap();
    let good_signed = SignedResetEvidence::sign(&reset_signer, good_ev).unwrap();
    let good_reset = serde_json::json!({
        "scope_urn": "urn:ckx:scope:dup-1",
        "quarantined_receipt_sha384": q_sha,
        "approved_by_actor": "human:secops",
        "reason": "verified",
        "reset_evidence": SignedResetEvidenceDto::from_signed(&good_signed)
    })
    .to_string();
    let (st, body) = http_json(addr, "POST", "/v1/scope/reset", &good_reset);
    assert!(st.contains("200 OK"), "got {st}: {body}");

    // Revoked duplicate lease_id STILL rejected even after reset
    let (st, _) = http_json(addr, "POST", "/v1/scope/register", &reg);
    assert!(st.contains("403 Forbidden"), "got {st}");

    srv.shutdown();
}

#[test]
fn rejects_whitespace_scope_lease_id_and_handles_incoherent_cas() {
    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let srv = CkodexGateServer::start("127.0.0.1:0", Arc::clone(&signer), 16).unwrap();
    let addr = srv.local_addr();

    // Whitespace-only scope_lease_id must fail closed with 403 on /v1/authorize-route
    let route_ws = serde_json::to_string(&RouteAuthzRequest {
        spiffe_id: "spiffe://ckodex.internal/ci/protected/main".to_string(),
        branch_tier: "protected".to_string(),
        workspace: "org/dagger-stack".to_string(),
        check_target: "security-gate".to_string(),
        policy_epoch: "epoch-2026-12".to_string(),
        artifact_ref: None,
        anti_violations: Vec::new(),
        scope_lease_id: Some("   ".to_string()),
    })
    .unwrap();
    let (st, body) = http_json(addr, "POST", "/v1/authorize-route", &route_ws);
    assert!(st.contains("403 Forbidden"), "got {st}: {body}");
    let resp: RouteAuthzResponse = serde_json::from_str(&body).unwrap();
    assert!(!resp.allowed);

    // Whitespace-only scope_lease_id must fail closed with 403 on /v1/sandbox/authorize-step
    let mint = serde_json::json!({
        "requested": {
            "lease_id": "sbx-ws",
            "issuer_spiffe_id": "spiffe://ckodex.internal/services/ckodex-gate",
            "subject_spiffe_id": "spiffe://ckodex.internal/agents/coder",
            "allowed_pool": "untrusted-sandbox",
            "allowed_secret_schemes": [],
            "allow_network": false,
            "allowed_mounts": ["/workspace"],
            "issued_at_unix_s": 100,
            "expires_at_unix_s": 1000
        },
        "now_unix_s": 150
    })
    .to_string();
    let (st, m_body) = http_json(addr, "POST", "/v1/lease/attenuate", &mint);
    assert!(st.contains("200 OK"), "got {st}: {m_body}");
    let lease = serde_json::from_str::<serde_json::Value>(&m_body).unwrap()["lease"].clone();
    let sbx_ws = serde_json::to_string(&SandboxStepHttpRequest {
        session_id: "sess-ws".to_string(),
        agent_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
        branch_name: "main".to_string(),
        lease: serde_json::from_value(lease).unwrap(),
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
                max_output_bytes: 4096,
                max_cpu_millicores: 1000,
                max_memory_mib: 1024,
            },
        },
        argv: vec!["cargo".to_string()],
        working_dir: "/workspace".to_string(),
        total_steps: 0,
        checkpoint_count: 1,
        started_at_unix_s: 150,
        now_unix_s: 200,
        scope_lease_id: Some("\t ".to_string()),
    })
    .unwrap();
    let (st, body) = http_json(addr, "POST", "/v1/sandbox/authorize-step", &sbx_ws);
    assert!(st.contains("403 Forbidden"), "got {st}: {body}");

    // CAS with state_coherent: false must set Quarantined lifecycle and deny
    let d = sha384_hex(b"cas-x");
    let cas_req = serde_json::to_string(&CasAccessHttpRequest {
        caller_spiffe_id: "spiffe://ckodex.internal/engines/isolated-pr-ro".to_string(),
        caller_tier: "isolated-pr-ro".to_string(),
        mode: "read-only".to_string(),
        object_key: "/v2/test/blobs/sha256:x".to_string(),
        target_capsule_sha384: d.clone(),
        input_commitments_sha384: d.clone(),
        runtime_sha384: d.clone(),
        current_policy_epoch: "ep-1".to_string(),
        current_trust_epoch: "tr-1".to_string(),
        now_unix_s: 200,
        entry: Some(CasAccessEntryDto {
            key: "/v2/test/blobs/sha256:x".to_string(),
            capsule_sha384: d.clone(),
            input_commitments_sha384: d.clone(),
            runtime_sha384: d,
            policy_epoch: "ep-1".to_string(),
            trust_epoch: "tr-1".to_string(),
            trust_tier: "protected-rw".to_string(),
            state_coherent: false,
            created_at_unix_s: 100,
            expires_at_unix_s: 1000,
            invalidated: false,
            invalidation_reason: None,
        }),
    })
    .unwrap();
    let (st, body) = http_json(addr, "POST", "/v1/cas/authorize", &cas_req);
    assert!(st.contains("403 Forbidden"), "got {st}: {body}");
    let cas_resp: CasAccessHttpResponse = serde_json::from_str(&body).unwrap();
    assert!(!cas_resp.allowed);
    assert!(
        cas_resp.state_summary.contains("Decoherent"),
        "summary: {}",
        cas_resp.state_summary
    );
    assert!(
        cas_resp
            .denial_reasons
            .iter()
            .any(|r| r.contains("non-conformant")),
        "denials: {:?}",
        cas_resp.denial_reasons
    );

    srv.shutdown();
}

#[cfg(unix)]
#[test]
fn gate_bridge_failure_returns_502_or_503_and_records_merkle_leaf() {
    use std::os::unix::net::UnixListener;

    let dir = unique_temp_dir("cg");
    let sock_path = dir.join("b.sock");

    // 1. Bridge returning error payload -> 502 Bad Gateway + Merkle entry
    let listener = UnixListener::bind(&sock_path).unwrap();
    let bt = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut r = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let mut w = stream;
        w.write_all(b"{\"status\":\"error\",\"reason\":\"bridge down\"}\n")
            .unwrap();
        w.flush().unwrap();
    });

    let srv = CkodexGateServer::start_with_gate_bridge(
        "127.0.0.1:0",
        Arc::new(MlDsa87Signer::generate_random().unwrap()),
        8,
        Some(sock_path.clone()),
    )
    .unwrap();
    let addr = srv.local_addr();

    let (_, before_body) = http_json(addr, "GET", "/v1/ledger/root", "");
    let before_count =
        serde_json::from_str::<serde_json::Value>(&before_body).unwrap()["receipt_count"]
            .as_u64()
            .unwrap();

    let reg = serde_json::json!({
        "lease_id": "bridge-502",
        "scope_urn": "urn:ckx:bridge-502",
        "subject_spiffe_id": "spiffe://ckodex.internal/agents/a",
        "heartbeat_interval_ms": 100,
        "deadline_remaining_ms": 60000
    })
    .to_string();
    let (st, body) = http_json(addr, "POST", "/v1/scope/register", &reg);
    assert!(st.contains("502 Bad Gateway"), "got {st}: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["local_state_committed"], true);
    bt.join().unwrap();

    let (_, after_502) = http_json(addr, "GET", "/v1/ledger/root", "");
    let after_502_count =
        serde_json::from_str::<serde_json::Value>(&after_502).unwrap()["receipt_count"]
            .as_u64()
            .unwrap();
    assert_eq!(after_502_count, before_count + 2);

    // 2. Removed socket -> 503 Service Unavailable + Merkle entry
    std::fs::remove_file(&sock_path).unwrap();
    let reg2 = serde_json::json!({
        "lease_id": "bridge-503",
        "scope_urn": "urn:ckx:bridge-503",
        "subject_spiffe_id": "spiffe://ckodex.internal/agents/a",
        "heartbeat_interval_ms": 100,
        "deadline_remaining_ms": 60000
    })
    .to_string();
    let (st, body) = http_json(addr, "POST", "/v1/scope/register", &reg2);
    assert!(st.contains("503 Service Unavailable"), "got {st}: {body}");
    let (_, after_503) = http_json(addr, "GET", "/v1/ledger/root", "");
    let after_503_count =
        serde_json::from_str::<serde_json::Value>(&after_503).unwrap()["receipt_count"]
            .as_u64()
            .unwrap();
    assert_eq!(after_503_count, after_502_count + 2);

    // 3. Off-by-one framing guard in UnixGateBridgeClient
    let sock_for_size = dir.join("s.sock");
    let _l = UnixListener::bind(&sock_for_size).unwrap();
    let client = UnixGateBridgeClient::connect(&sock_for_size).unwrap();
    let huge = "x".repeat(MAX_GATE_BRIDGE_MESSAGE_BYTES);
    let err = client
        .call(&GateBridgeRequest::EvaluatePolicy {
            policy: huge,
            input: serde_json::json!({}),
        })
        .unwrap_err();
    assert!(err.contains("byte bound"), "unexpected err: {err}");

    srv.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn module_admit_enforces_supply_chain_rego_policy() {
    let mod_signer = MlDsa87Signer::generate_random().unwrap();
    let mod_vk_sha384 = sha384_hex(&hex::decode(mod_signer.verifying_key_hex()).unwrap());
    let trusted_root = format!(
        r#"{{"offlineOnly":true,"tufRequired":false,"tlogs":[{{"hashAlgorithm":"SHA2_384"}}],"trustedSigners":[{{"id":"spiffe://ckodex.internal/ci/signer/modules","algorithm":"ML-DSA-87","verifyingKeySha384":"{mod_vk_sha384}"}}]}}"#
    );
    let srv = CkodexGateServer::start_with_config(
        "127.0.0.1:0",
        Arc::new(MlDsa87Signer::generate_random().unwrap()),
        8,
        None,
        Some(trusted_root.into_bytes()),
    )
    .unwrap();
    let addr = srv.local_addr();

    let lease_req = serde_json::to_string(&AttenuateLeaseHttpRequest {
        parent_lease: None,
        requested: serde_json::from_value(serde_json::json!({
            "lease_id": "mod-l1",
            "issuer_spiffe_id": "spiffe://ckodex.internal/services/ckodex-gate",
            "subject_spiffe_id": "spiffe://ckodex.internal/ci/pr/runner",
            "allowed_pool": "isolated-pr-ro",
            "allowed_secret_schemes": [],
            "allow_network": false,
            "allowed_mounts": ["/workspace"],
            "issued_at_unix_s": 100,
            "expires_at_unix_s": 1000
        }))
        .unwrap(),
        now_unix_s: 150,
    })
    .unwrap();
    let (_, lb) = http_json(addr, "POST", "/v1/lease/attenuate", &lease_req);
    let lease = serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(&lb).unwrap()["lease"].clone(),
    )
    .unwrap();

    let mod_ref = "registry.internal.corp/modules/demo@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
    let payload_sha384 = sha384_hex(b"demo");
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

    // Retired spdx-2.3 fails supply_chain.rego
    let admit_req = serde_json::to_string(&AdmitModuleHttpRequest {
        manifest: serde_json::from_value(serde_json::json!({
            "module_ref": mod_ref,
            "module_name": "demo",
            "version": "1.0.0",
            "required_pool": "isolated-pr-ro",
            "required_secret_schemes": [],
            "requires_network": false,
            "required_mounts": ["/workspace"],
            "sbom_formats": ["spdx-2.3"]
        }))
        .unwrap(),
        lease,
        bundle_json,
        now_unix_s: 200,
    })
    .unwrap();
    let (st, body) = http_json(addr, "POST", "/v1/module/admit", &admit_req);
    assert!(st.contains("403 Forbidden"), "got {st}: {body}");
    assert!(
        body.contains("PROHIBITED_SBOM_FORMAT") || body.contains("cyclonedx-1.7"),
        "body: {body}"
    );

    srv.shutdown();
}

#[test]
fn cli_parser_and_health_check_enforce_strict_validation() {
    let bin = env!("CARGO_BIN_EXE_ckodex-gate");

    for bad_args in [
        vec!["--unknown"],
        vec!["--listen"],
        vec!["--listen", "127.0.0.1:0", "--listen", "127.0.0.1:1"],
        vec!["--self-check", "--health-check", "http://127.0.0.1:9999"],
        vec!["stray-positional"],
    ] {
        let status = Command::new(bin).args(&bad_args).status().unwrap();
        assert!(!status.success(), "expected failure for {bad_args:?}");
    }

    let status = Command::new(bin).arg("--self-check").status().unwrap();
    assert!(status.success());

    // --health-check succeeds against live server
    let srv = CkodexGateServer::start(
        "127.0.0.1:0",
        Arc::new(MlDsa87Signer::generate_random().unwrap()),
        4,
    )
    .unwrap();
    let ok = Command::new(bin)
        .args([
            "--health-check",
            &format!("http://{}/healthz", srv.local_addr()),
        ])
        .status()
        .unwrap();
    assert!(ok.success());
    srv.shutdown();

    // --health-check rejects fake non-HTTP/1.x status containing "200"
    let fake = TcpListener::bind("127.0.0.1:0").unwrap();
    let fake_addr = fake.local_addr().unwrap();
    let ft = thread::spawn(move || {
        let (mut s, _) = fake.accept().unwrap();
        let mut buf = [0u8; 512];
        let _ = s.read(&mut buf);
        let _ = s.write_all(b"GARBAGE 200\r\n\r\n");
        let _ = s.flush();
    });
    let bad = Command::new(bin)
        .args(["--health-check", &format!("http://{fake_addr}/healthz")])
        .status()
        .unwrap();
    assert!(!bad.success());
    ft.join().unwrap();
}
