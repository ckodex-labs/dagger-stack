use std::fs;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ckodex_gate::CkodexGateServer;
use ckx_agent_sandbox::{CkxAgentSandboxServer, DeterministicMockBackend, SandboxServerConfig};
use ckx_dagger::run_cli;
use libdagger_adapters::{MlDsa87Signer, OFFLINE_BUNDLE_CONTEXT, SignedOfflineBundle};
use libdagger_domain::{MerkleFlightRecorder, sha384_hex};
use serde_json::{Value, json};

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn tmp_dir(label: &str) -> std::path::PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("ckx-dagger-cli-{label}-{ts}"));
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn cli_self_check_doctor_init_and_verify() {
    let sc = run_cli(&args(&["--self-check"]));
    assert_eq!(sc.exit_code, 0, "stderr={}", sc.stderr);
    let sc_json: Value = serde_json::from_str(&sc.stdout).unwrap();
    assert_eq!(sc_json["status"], "ok");
    assert_eq!(sc_json["mutable_tag_rejected"], true);
    assert_eq!(sc_json["trace_diff_verified"], true);

    // Doctor against live gate -> exit 0
    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 16).unwrap();
    let gate_addr = gate.local_addr().to_string();
    let doc_ok = run_cli(&args(&["doctor", "--gate-addr", &gate_addr, "--json"]));
    assert_eq!(
        doc_ok.exit_code, 0,
        "stdout={} stderr={}",
        doc_ok.stdout, doc_ok.stderr
    );
    let doc_json: Value = serde_json::from_str(&doc_ok.stdout).unwrap();
    assert_eq!(doc_json["probes"][0]["status"], "UP");
    gate.shutdown();

    // Doctor against stopped gate -> exit 1 truthfully
    let doc_down = run_cli(&args(&["doctor", "--gate-addr", &gate_addr, "--json"]));
    assert_eq!(doc_down.exit_code, 1);

    // Init scaffold + mutable tag rejection + overwrite guard
    let dir = tmp_dir("init");
    let img = "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
    let bad_init = run_cli(&args(&[
        "init",
        dir.to_str().unwrap(),
        "--image",
        "rust:latest",
    ]));
    assert_eq!(bad_init.exit_code, 1);

    let ok_init = run_cli(&args(&[
        "init",
        dir.to_str().unwrap(),
        "--image",
        img,
        "--name",
        "demo-mod",
        "--lang",
        "rust",
        "--json",
    ]));
    assert_eq!(ok_init.exit_code, 0, "stderr={}", ok_init.stderr);
    assert!(dir.join("dagger.toml").exists());
    assert!(dir.join("ckx-module.json").exists());
    assert!(dir.join("ckx-sandbox-policy.json").exists());
    assert!(dir.join("src/main.rs").exists());

    let dup_init = run_cli(&args(&["init", dir.to_str().unwrap(), "--image", img]));
    assert_eq!(dup_init.exit_code, 1);

    // Verify offline ML-DSA-87 bundle + trusted_root + RFC 9162 Merkle proof
    let mod_signer = MlDsa87Signer::generate_random().unwrap();
    let payload_sha = sha384_hex(b"release-payload-v1");
    let sig = mod_signer
        .sign_with_context(
            format!("{img}|{payload_sha}").as_bytes(),
            OFFLINE_BUNDLE_CONTEXT,
        )
        .unwrap();
    let bundle = SignedOfflineBundle {
        artifact_digest_ref: img.to_string(),
        algorithm: "ML-DSA-87".to_string(),
        payload_sha384: payload_sha,
        verifying_key_hex: mod_signer.verifying_key_hex(),
        signature_hex: hex::encode(sig),
    };
    let bundle_path = dir.join("bundle.json");
    let root_path = dir.join("trusted-root.json");
    let proof_path = dir.join("proof.json");
    fs::write(&bundle_path, serde_json::to_string(&bundle).unwrap()).unwrap();
    fs::write(
        &root_path,
        serde_json::to_string(&json!({
            "offlineOnly": true,
            "tufRequired": false,
            "tlogs": [{ "hashAlgorithm": "SHA2_384" }],
            "trustedSigners": [{
                "id": "spiffe://ckodex.internal/ci/signer/e2e-test",
                "algorithm": "ML-DSA-87",
                "verifyingKeySha384": sha384_hex(&hex::decode(mod_signer.verifying_key_hex()).unwrap()),
                "verifyingKeyHex": mod_signer.verifying_key_hex(),
            }],
        }))
        .unwrap(),
    )
    .unwrap();

    let mut rec = MerkleFlightRecorder::new();
    let leaf = "stage=release|status=ok";
    rec.append(leaf.as_bytes());
    let proof = rec.inclusion_proof(0).unwrap();
    fs::write(
        &proof_path,
        serde_json::to_string(&json!({
            "leaf_index": proof.leaf_index,
            "tree_size": proof.tree_size,
            "leaf_hash_hex": proof.leaf_hash_hex,
            "audit_path_hex": proof.audit_path_hex,
            "root_hex": proof.root_hex,
        }))
        .unwrap(),
    )
    .unwrap();

    let ver_ok = run_cli(&args(&[
        "verify",
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--trusted-root",
        root_path.to_str().unwrap(),
        "--expected-ref",
        img,
        "--merkle-proof",
        proof_path.to_str().unwrap(),
        "--leaf-text",
        leaf,
        "--json",
    ]));
    assert_eq!(
        ver_ok.exit_code, 0,
        "stdout={} stderr={}",
        ver_ok.stdout, ver_ok.stderr
    );
    let ver_json: Value = serde_json::from_str(&ver_ok.stdout).unwrap();
    assert_eq!(ver_json["verified"], true);
    assert_eq!(ver_json["merkle_verified"], true);

    // Tamper bundle signature -> fail closed (exit 1)
    let mut bad_bundle = bundle;
    bad_bundle.signature_hex = "00".repeat(bad_bundle.signature_hex.len() / 2);
    let bad_path = dir.join("bundle-bad.json");
    fs::write(&bad_path, serde_json::to_string(&bad_bundle).unwrap()).unwrap();
    let ver_bad = run_cli(&args(&[
        "verify",
        "--bundle",
        bad_path.to_str().unwrap(),
        "--trusted-root",
        root_path.to_str().unwrap(),
        "--expected-ref",
        img,
    ]));
    assert_eq!(ver_bad.exit_code, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_lease_cas_and_sandbox_full_lifecycle() {
    let dir = tmp_dir("lifecycle");
    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 32).unwrap();
    let gate_addr = gate.local_addr().to_string();

    let backend = Arc::new(DeterministicMockBackend::new());
    let sbx = CkxAgentSandboxServer::start_loopback(
        "127.0.0.1:0",
        SandboxServerConfig::new(&gate_addr),
        backend,
    )
    .unwrap();
    let sbx_addr = sbx.local_addr().to_string();

    let img = "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
    let init_out = run_cli(&args(&[
        "init",
        dir.to_str().unwrap(),
        "--image",
        img,
        "--pool",
        "untrusted-sandbox",
    ]));
    assert_eq!(init_out.exit_code, 0, "stderr={}", init_out.stderr);

    let agent = "spiffe://ckodex.internal/agents/coder";
    let lease_path = dir.join("lease.json");
    let mint = run_cli(&args(&[
        "lease",
        "mint",
        "--gate-addr",
        &gate_addr,
        "--subject",
        agent,
        "--pool",
        "untrusted-sandbox",
        "--mount",
        "/workspace",
        "--out",
        lease_path.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(
        mint.exit_code, 0,
        "stdout={} stderr={}",
        mint.stdout, mint.stderr
    );

    // CAS check: protected-rw write -> 0; isolated-pr-ro write -> 1 QUARANTINED
    let cas_ok = run_cli(&args(&[
        "cas",
        "check",
        "--gate-addr",
        &gate_addr,
        "--spiffe",
        "spiffe://ckodex.internal/engines/protected-rw",
        "--tier",
        "protected-rw",
        "--mode",
        "read-write",
        "--object-key",
        "/v2/demo/blobs/sha256:abc",
        "--json",
    ]));
    assert_eq!(cas_ok.exit_code, 0);

    let cas_bad = run_cli(&args(&[
        "cas",
        "check",
        "--gate-addr",
        &gate_addr,
        "--spiffe",
        "spiffe://ckodex.internal/engines/isolated-pr-ro",
        "--tier",
        "isolated-pr-ro",
        "--mode",
        "read-write",
        "--object-key",
        "/v2/demo/blobs/sha256:abc",
        "--json",
    ]));
    assert_eq!(cas_bad.exit_code, 1);
    assert!(cas_bad.stdout.contains("QUARANTINED"));

    // Sandbox lifecycle via CLI
    let policy_path = dir.join("ckx-sandbox-policy.json");
    let create = run_cli(&args(&[
        "sandbox",
        "create",
        "--sandbox-addr",
        &sbx_addr,
        "--spiffe",
        agent,
        "--session-id",
        "cli-s1",
        "--image",
        img,
        "--lease-file",
        lease_path.to_str().unwrap(),
        "--policy-file",
        policy_path.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(
        create.exit_code, 0,
        "stdout={} stderr={}",
        create.stdout, create.stderr
    );
    let genesis = serde_json::from_str::<Value>(&create.stdout).unwrap()["genesis_checkpoint_id"]
        .as_str()
        .unwrap()
        .to_string();

    let exec_ok = run_cli(&args(&[
        "sandbox",
        "exec",
        "--sandbox-addr",
        &sbx_addr,
        "--spiffe",
        agent,
        "--session-id",
        "cli-s1",
        "--workdir",
        "/workspace",
        "--json",
        "--",
        "cargo",
        "--version",
    ]));
    assert_eq!(
        exec_ok.exit_code, 0,
        "stdout={} stderr={}",
        exec_ok.stdout, exec_ok.stderr
    );

    assert_eq!(
        run_cli(&args(&[
            "sandbox",
            "branch",
            "--sandbox-addr",
            &sbx_addr,
            "--spiffe",
            agent,
            "--session-id",
            "cli-s1",
            "--name",
            "try-b",
            "--from",
            &genesis,
        ]))
        .exit_code,
        0
    );
    assert_eq!(
        run_cli(&args(&[
            "sandbox",
            "rewind",
            "--sandbox-addr",
            &sbx_addr,
            "--spiffe",
            agent,
            "--session-id",
            "cli-s1",
            "--checkpoint",
            &genesis,
        ]))
        .exit_code,
        0
    );

    let replay = run_cli(&args(&[
        "sandbox",
        "replay",
        "--sandbox-addr",
        &sbx_addr,
        "--spiffe",
        agent,
        "--session-id",
        "cli-s1",
        "--json",
    ]));
    assert_eq!(replay.exit_code, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&replay.stdout).unwrap()["dag_integrity_verified"],
        true
    );

    let exec_bad = run_cli(&args(&[
        "sandbox",
        "exec",
        "--sandbox-addr",
        &sbx_addr,
        "--spiffe",
        agent,
        "--session-id",
        "cli-s1",
        "--workdir",
        "/workspace",
        "--json",
        "--",
        "curl",
        "https://evil.example",
    ]));
    assert_eq!(exec_bad.exit_code, 1);
    assert!(exec_bad.stdout.contains("QUARANTINED"));

    sbx.shutdown();
    gate.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_trace_analyze_and_diff_offline() {
    let dir = tmp_dir("trace");
    let h = |c: &str| c.repeat(96);
    let base = json!({
        "run_id": "cli-base",
        "trace_id": "cli-t1",
        "workspace": "dagger-stack",
        "policy_epoch": "epoch-2026-04",
        "trust_epoch": "trust-2026-04",
        "spans": [
            {
                "span_id": "s1", "parent_span_id": null, "operation": "build",
                "vertex_digest_sha384": h("a"), "input_digest_sha384": h("1"),
                "policy_epoch": "epoch-2026-04", "trust_epoch": "trust-2026-04",
                "trust_tier": "protected-rw", "cached": true,
                "start_ms": 0, "end_ms": 250, "status_ok": true
            }
        ]
    });
    let mut cand = base.clone();
    cand["run_id"] = json!("cli-cand");
    cand["spans"][0]["policy_epoch"] = json!("epoch-2026-05");
    cand["spans"][0]["cached"] = json!(false);
    cand["spans"][0]["end_ms"] = json!(900);

    let base_f = dir.join("base.json");
    let cand_f = dir.join("cand.json");
    fs::write(&base_f, serde_json::to_string(&base).unwrap()).unwrap();
    fs::write(&cand_f, serde_json::to_string(&cand).unwrap()).unwrap();

    let ana = run_cli(&args(&[
        "trace",
        "analyze",
        base_f.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(ana.exit_code, 0, "stderr={}", ana.stderr);
    let ana_j: Value = serde_json::from_str(&ana.stdout).unwrap();
    assert_eq!(ana_j["critical_path_ms"], 250);
    assert_eq!(ana_j["cache_hit_ratio_bps"], 10000);

    let diff = run_cli(&args(&[
        "trace",
        "diff",
        base_f.to_str().unwrap(),
        cand_f.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(diff.exit_code, 0, "stderr={}", diff.stderr);
    let diff_j: Value = serde_json::from_str(&diff.stdout).unwrap();
    assert_eq!(
        diff_j["root_cause_misses"][0]["cause"],
        "POLICY_EPOCH_CHANGED"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_native_check_and_changeset_z0_guard() {
    let chk = run_cli(&args(&["check", "--repo-root", "../..", "--json"]));
    assert_eq!(
        chk.exit_code, 0,
        "stdout={} stderr={}",
        chk.stdout, chk.stderr
    );
    let chk_j: Value = serde_json::from_str(&chk.stdout).unwrap();
    assert_eq!(chk_j["passed"], true);
    assert!(chk_j["total_checks"].as_u64().unwrap() >= 7);

    let dir = tmp_dir("changeset");
    let clean_f = dir.join("clean.json");
    let bad_f = dir.join("bad-z0.json");
    fs::write(
        &clean_f,
        serde_json::to_string(&json!({
            "changeset_id": "cs-clean",
            "added_paths": ["docs/notes.md"],
            "modified_paths": ["services/ckx-dagger/src/lib.rs"],
            "removed_paths": [],
            "patch_bytes": 100,
            "conflict_mode": "FAIL_EARLY"
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &bad_f,
        serde_json::to_string(&json!({
            "changeset_id": "cs-bad-z0",
            "added_paths": [],
            "modified_paths": ["specs/abi/dagger.h"],
            "removed_paths": [],
            "patch_bytes": 100,
            "conflict_mode": "FAIL_EARLY"
        }))
        .unwrap(),
    )
    .unwrap();

    let ok = run_cli(&args(&[
        "changeset",
        "check",
        "--changeset-file",
        clean_f.to_str().unwrap(),
        "--manifest",
        "../../specs/formal/manifest.sha384.json",
        "--json",
    ]));
    assert_eq!(ok.exit_code, 0, "stdout={} stderr={}", ok.stdout, ok.stderr);
    assert_eq!(
        serde_json::from_str::<Value>(&ok.stdout).unwrap()["admitted"],
        true
    );

    let bad = run_cli(&args(&[
        "changeset",
        "check",
        "--changeset-file",
        bad_f.to_str().unwrap(),
        "--manifest",
        "../../specs/formal/manifest.sha384.json",
        "--json",
    ]));
    assert_eq!(bad.exit_code, 1);
    let bad_j: Value = serde_json::from_str(&bad.stdout).unwrap();
    assert_eq!(bad_j["frozen_zone_violation"], true);
    assert_eq!(bad_j["state_vector"]["lifecycle"], "Quarantined");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_cross_process_scope_quarantine_heartbeat_sandbox_reset_and_studio() {
    use ckx_dagger::studio::{StudioBridgeConfig, StudioBridgeServer};
    use libdagger_adapters::{LiveScope, SignedResetEvidence};
    use libdagger_domain::{
        BootInputs, CacheTrustTier, CapabilityLease, LeaseKind, ResetEvidence, ScopeAttenuation,
        ScopeBudget, ScopeLeaseConfig, ShutdownPlan, TraceContext, TraceExportMeta,
    };

    let dir = tmp_dir("scope-e2e");
    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let reset_signer = MlDsa87Signer::generate_random().unwrap();
    let reset_vk_sha384 = sha384_hex(&hex::decode(reset_signer.verifying_key_hex()).unwrap());
    let trusted_root = format!(
        r#"{{"offlineOnly":true,"tufRequired":false,"tlogs":[{{"hashAlgorithm":"SHA2_384"}}],"trustedSigners":[{{"id":"spiffe://ckodex.internal/ci/signer/modules","algorithm":"ML-DSA-87","verifyingKeySha384":"{reset_vk_sha384}"}}],"resetAuthorities":[{{"actor":"human:secops","algorithm":"ML-DSA-87","verifyingKeySha384":"{reset_vk_sha384}"}}]}}"#
    );
    let recorder = Arc::new(std::sync::Mutex::new(MerkleFlightRecorder::new()));

    let gate = CkodexGateServer::start_with_config(
        "127.0.0.1:0",
        Arc::clone(&signer),
        32,
        None,
        Some(trusted_root.into_bytes()),
    )
    .unwrap();
    let gate_addr = gate.local_addr().to_string();

    let backend = Arc::new(DeterministicMockBackend::new());
    let sbx = CkxAgentSandboxServer::start_loopback(
        "127.0.0.1:0",
        SandboxServerConfig::new(&gate_addr),
        backend,
    )
    .unwrap();
    let sbx_addr = sbx.local_addr().to_string();

    let web_dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sdks/wasm-browser/web");
    let mut studio_cfg = StudioBridgeConfig::default_from_web_dir(web_dir);
    studio_cfg.port = 0;
    let studio = StudioBridgeServer::start(studio_cfg).unwrap();
    let studio_addr = studio.local_addr().to_string();

    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (parent, _) = LiveScope::boot(
        ScopeLeaseConfig {
            lease_id: "xproc-parent".to_string(),
            scope_urn: "urn:ckx:scope:xproc-parent".to_string(),
            kind: LeaseKind::Context,
            authority: CapabilityLease {
                lease_id: "cap-xp".to_string(),
                issuer_spiffe_id: "spiffe://ckodex.internal/ci/protected/issuer".to_string(),
                subject_spiffe_id: "spiffe://ckodex.internal/ci/protected/runner".to_string(),
                allowed_pool: CacheTrustTier::ProtectedRw,
                allowed_secret_schemes: vec!["vault://".to_string()],
                allow_network: true,
                allowed_mounts: vec!["/workspace/".to_string()],
                issued_at_unix_s: now_s.saturating_sub(10),
                expires_at_unix_s: now_s + 3_600,
                parent_lease_sha384: None,
            },
            deadline_remaining_ms: 60_000,
            evidence_deadline_ms: 2_000,
            heartbeat_interval_ms: 200,
            revocable_by: vec!["spiffe://ckodex.internal/secops/responder".to_string()],
            budget: ScopeBudget {
                steps: 20,
                wall_ms: 60_000,
                checkpoints: 10,
                branches: 2,
                output_bytes: 1_048_576,
                cpu_millicores: 2_000,
                memory_mib: 1_024,
            },
            trace: TraceContext::new_root("xproc-parent"),
            now_unix_ms: now_s * 1_000,
        },
        BootInputs {
            capability_lock_digest: "lock-1".to_string(),
            expected_capability_lock_digest: "lock-1".to_string(),
            policy_bundle_hash: "pol-1".to_string(),
            expected_policy_bundle_hash: "pol-1".to_string(),
            last_shutdown_receipt: None,
            reset_evidence: None,
            init_deadline_ms: 5_000,
            dependencies: Vec::new(),
        },
        None,
        |_, _| Ok(()),
        |_| {},
        Arc::clone(&signer),
        Arc::clone(&recorder),
    )
    .unwrap();

    let child = parent
        .derive(ScopeAttenuation {
            child_lease_id: "xproc-child".to_string(),
            child_scope_urn: "urn:ckx:scope:xproc-child".to_string(),
            kind: LeaseKind::Capability,
            authority: CapabilityLease {
                lease_id: "cap-xc".to_string(),
                issuer_spiffe_id: "spiffe://ckodex.internal/ci/protected/issuer".to_string(),
                subject_spiffe_id: "spiffe://ckodex.internal/ci/protected/runner".to_string(),
                allowed_pool: CacheTrustTier::IsolatedPrRo,
                allowed_secret_schemes: vec!["vault://".to_string()],
                allow_network: false,
                allowed_mounts: vec!["/workspace/sub".to_string()],
                issued_at_unix_s: now_s.saturating_sub(5),
                expires_at_unix_s: now_s + 1_800,
                parent_lease_sha384: None,
            },
            requested_deadline_ms: 30_000,
            budget: ScopeBudget {
                steps: 10,
                wall_ms: 30_000,
                checkpoints: 5,
                branches: 1,
                output_bytes: 65_536,
                cpu_millicores: 1_000,
                memory_mib: 512,
            },
            evidence_deadline_ms: 2_000,
            revocable_by: vec!["spiffe://ckodex.internal/secops/responder".to_string()],
        })
        .unwrap();

    parent.register_with_gate(&gate_addr).unwrap();
    child.register_with_gate(&gate_addr).unwrap();

    let img = "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
    assert_eq!(
        run_cli(&args(&[
            "init",
            dir.to_str().unwrap(),
            "--image",
            img,
            "--pool",
            "untrusted-sandbox",
        ]))
        .exit_code,
        0
    );
    let agent = "spiffe://ckodex.internal/agents/coder";
    let lease_path = dir.join("lease.json");
    assert_eq!(
        run_cli(&args(&[
            "lease",
            "mint",
            "--gate-addr",
            &gate_addr,
            "--subject",
            agent,
            "--pool",
            "untrusted-sandbox",
            "--mount",
            "/workspace",
            "--out",
            lease_path.to_str().unwrap(),
        ]))
        .exit_code,
        0
    );

    // Bind sandbox session to xproc-child
    let policy_path = dir.join("ckx-sandbox-policy.json");
    let create = run_cli(&args(&[
        "sandbox",
        "create",
        "--sandbox-addr",
        &sbx_addr,
        "--spiffe",
        agent,
        "--session-id",
        "bound-s1",
        "--image",
        img,
        "--lease-file",
        lease_path.to_str().unwrap(),
        "--policy-file",
        policy_path.to_str().unwrap(),
        "--scope-lease-id",
        "xproc-child",
        "--json",
    ]));
    assert_eq!(
        create.exit_code, 0,
        "stdout={} stderr={}",
        create.stdout, create.stderr
    );

    // Allowed before revocation
    let ok_exec = run_cli(&args(&[
        "sandbox",
        "exec",
        "--sandbox-addr",
        &sbx_addr,
        "--spiffe",
        agent,
        "--session-id",
        "bound-s1",
        "--json",
        "--",
        "cargo",
        "--version",
    ]));
    assert_eq!(ok_exec.exit_code, 0, "stdout={}", ok_exec.stdout);

    // Quarantine parent via CLI
    let rev = run_cli(&args(&[
        "scope",
        "revoke",
        "--gate-addr",
        &gate_addr,
        "--lease-id",
        "xproc-parent",
        "--actor",
        "spiffe://ckodex.internal/secops/responder",
        "--cause",
        "quarantine",
        "--detail",
        "cli-incident",
        "--json",
    ]));
    assert_eq!(rev.exit_code, 0, "stdout={}", rev.stdout);
    let rev_j: Value = serde_json::from_str(&rev.stdout).unwrap();
    let q_sha = rev_j["quarantine_receipt_sha384"].as_str().unwrap();

    // Child heartbeat sees cascaded quarantine
    let alive = child.poll_gate_heartbeat(&gate_addr).unwrap();
    assert!(!alive);
    assert!(child.cancel_record().unwrap().is_quarantine());

    // Status CLI confirms both quarantined
    let st_out = run_cli(&args(&[
        "scope",
        "status",
        "--gate-addr",
        &gate_addr,
        "--json",
    ]));
    assert_eq!(st_out.exit_code, 0);
    assert!(st_out.stdout.contains("xproc-child"));
    assert!(st_out.stdout.contains("quarantine:cli-incident"));

    // Heartbeat CLI exits 1 on quarantined child
    assert_eq!(
        run_cli(&args(&[
            "scope",
            "heartbeat",
            "--gate-addr",
            &gate_addr,
            "--lease-id",
            "xproc-child",
        ]))
        .exit_code,
        1
    );

    // Bound sandbox exec fails closed now
    let denied_exec = run_cli(&args(&[
        "sandbox",
        "exec",
        "--sandbox-addr",
        &sbx_addr,
        "--spiffe",
        agent,
        "--session-id",
        "bound-s1",
        "--json",
        "--",
        "cargo",
        "--version",
    ]));
    assert_eq!(denied_exec.exit_code, 1);
    assert!(denied_exec.stdout.contains("QUARANTINED"));

    // Agent self-reset fails closed (even with signed evidence from unpinned actor)
    let bad_ev = ResetEvidence::new(
        "urn:ckx:scope:xproc-parent",
        q_sha,
        agent,
        "self-reset",
        now_s * 1_000,
    )
    .unwrap();
    let bad_signed = SignedResetEvidence::sign(&reset_signer, bad_ev).unwrap();
    let bad_reset_ev_path = dir.join("bad-reset-ev.json");
    fs::write(
        &bad_reset_ev_path,
        serde_json::to_string(&ckodex_gate::SignedResetEvidenceDto::from_signed(
            &bad_signed,
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        run_cli(&args(&[
            "scope",
            "reset",
            "--gate-addr",
            &gate_addr,
            "--scope-urn",
            "urn:ckx:scope:xproc-parent",
            "--quarantine-receipt",
            q_sha,
            "--actor",
            agent,
            "--reason",
            "self-reset",
            "--reset-evidence-file",
            bad_reset_ev_path.to_str().unwrap(),
        ]))
        .exit_code,
        1
    );

    // Human secops reset with pinned ML-DSA-87 ResetEvidence succeeds
    let good_ev = ResetEvidence::new(
        "urn:ckx:scope:xproc-parent",
        q_sha,
        "human:secops",
        "incident cleared",
        now_s * 1_000,
    )
    .unwrap();
    let good_signed = SignedResetEvidence::sign(&reset_signer, good_ev).unwrap();
    let good_reset_ev_path = dir.join("good-reset-ev.json");
    fs::write(
        &good_reset_ev_path,
        serde_json::to_string(&ckodex_gate::SignedResetEvidenceDto::from_signed(
            &good_signed,
        ))
        .unwrap(),
    )
    .unwrap();
    let reset_path = dir.join("reset.json");
    let ok_reset = run_cli(&args(&[
        "scope",
        "reset",
        "--gate-addr",
        &gate_addr,
        "--scope-urn",
        "urn:ckx:scope:xproc-parent",
        "--quarantine-receipt",
        q_sha,
        "--actor",
        "human:secops",
        "--reason",
        "incident cleared",
        "--reset-evidence-file",
        good_reset_ev_path.to_str().unwrap(),
        "--out",
        reset_path.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(ok_reset.exit_code, 0, "stdout={}", ok_reset.stdout);
    let rj: Value = serde_json::from_str(&fs::read_to_string(&reset_path).unwrap()).unwrap();
    let signed_reset = SignedResetEvidence {
        evidence: ResetEvidence {
            scope_urn: rj["scope_urn"].as_str().unwrap().to_string(),
            quarantined_receipt_sha384: rj["quarantined_receipt_sha384"]
                .as_str()
                .unwrap()
                .to_string(),
            approved_by_actor: rj["approved_by_actor"].as_str().unwrap().to_string(),
            reason: rj["reason"].as_str().unwrap().to_string(),
            issued_at_unix_ms: rj["issued_at_unix_ms"].as_u64().unwrap(),
            reset_sha384: rj["reset_sha384"].as_str().unwrap().to_string(),
        },
        algorithm: rj["algorithm"].as_str().unwrap().to_string(),
        verifying_key_hex: rj["verifying_key_hex"].as_str().unwrap().to_string(),
        signature_hex: rj["signature_hex"].as_str().unwrap().to_string(),
    };
    let sd = parent
        .shutdown(ShutdownPlan::default_standard(), |_| {})
        .unwrap();
    let mut sd_inner = sd.as_shutdown().unwrap().clone();
    sd_inner.receipt_sha384 = q_sha.to_string();
    signed_reset
        .verify("urn:ckx:scope:xproc-parent", &sd_inner)
        .unwrap();

    // Push quarantined trace to live Studio collector
    let meta = TraceExportMeta {
        run_id: "xproc-scope-run".to_string(),
        workspace: "dagger-stack".to_string(),
        policy_epoch: "epoch-2026-04".to_string(),
        trust_epoch: "trust-2026-04".to_string(),
    };
    let pushed = parent.push_to_studio(&studio_addr, &meta).unwrap();
    assert_eq!(pushed["status"], "ingested");

    studio.shutdown();
    sbx.shutdown();
    gate.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn query_and_studio_reject_unknown_flags_fail_closed() {
    let q_bad = ckx_dagger::run_cli(&[
        "query".to_string(),
        "--query".to_string(),
        "{version}".to_string(),
    ]);
    assert_ne!(q_bad.exit_code, 0);
    assert!(
        q_bad.stderr.contains("unknown") && q_bad.stderr.contains("--query"),
        "stderr={}",
        q_bad.stderr
    );

    let q_bad2 = ckx_dagger::run_cli(&[
        "query".to_string(),
        "--scope-lease-id".to_string(),
        "x".to_string(),
    ]);
    assert_ne!(q_bad2.exit_code, 0);
    assert!(q_bad2.stderr.contains("--scope-lease-id"));

    let s_bad = ckx_dagger::run_cli(&["studio".to_string(), "--bogus-flag".to_string()]);
    assert_ne!(s_bad.exit_code, 0);
    assert!(s_bad.stderr.contains("--bogus-flag"));

    #[cfg(unix)]
    {
        let base = tmp_dir("init-symlink");
        let real = base.join("real");
        fs::create_dir_all(&real).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let img = "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
        let res = run_cli(&args(&["init", link.to_str().unwrap(), "--image", img]));
        assert_eq!(res.exit_code, 1, "expected symlink rejection in init");
        assert!(res.stderr.contains("symlink"), "stderr={}", res.stderr);
        let _ = fs::remove_dir_all(&base);
    }
}
