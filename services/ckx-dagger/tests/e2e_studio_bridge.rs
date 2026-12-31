#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use ckx_dagger::studio::{
    MAX_GRAPHQL_BODY_BYTES, MAX_TRACE_BODY_BYTES, StudioBridgeConfig, StudioBridgeServer,
    is_allowed_origin, parse_session_port, validate_bind_host,
};
use serde_json::json;

fn raw_http(addr: std::net::SocketAddr, req: &[u8]) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    s.write_all(req).unwrap();
    s.flush().unwrap();
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let txt = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

fn web_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sdks/wasm-browser/web")
}

#[test]
fn studio_origin_host_and_port_validation() {
    assert!(is_allowed_origin("http://127.0.0.1:8787"));
    assert!(is_allowed_origin("http://localhost:3000"));
    assert!(is_allowed_origin("http://127.0.0.1"));
    assert!(is_allowed_origin("http://[::1]:8787"));
    assert!(is_allowed_origin("http://[::1]"));
    assert!(!is_allowed_origin("http://[::1]:0"));
    assert!(!is_allowed_origin("http://localhost.evil.com"));
    assert!(!is_allowed_origin("http://127.0.0.1.attacker.io:8787"));
    assert!(!is_allowed_origin("https://localhost:8787"));
    assert!(!is_allowed_origin("javascript:alert(1)"));
    assert!(!is_allowed_origin(""));

    assert!(validate_bind_host("127.0.0.1", false));
    assert!(validate_bind_host("localhost", false));
    assert!(validate_bind_host("::1", false));
    assert!(!validate_bind_host("0.0.0.0", false));
    assert!(validate_bind_host("0.0.0.0", true));

    assert_eq!(parse_session_port("8080"), Some(8080));
    assert_eq!(parse_session_port("0"), None);
    assert_eq!(parse_session_port("70000"), None);
    assert_eq!(parse_session_port("not-a-port"), None);
}

#[test]
fn studio_live_http_security_boundaries() {
    let mut cfg = StudioBridgeConfig::default_from_web_dir(web_dir());
    cfg.port = 0;
    let srv = StudioBridgeServer::start(cfg).unwrap();
    let addr = srv.local_addr();

    for asset in ["/", "/cockpit.mjs", "/healthz"] {
        let req = format!("GET {asset} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        let (status, head, _) = raw_http(addr, req.as_bytes());
        assert_eq!(status, 200, "expected 200 for {asset}");
        assert!(head.contains("Content-Security-Policy:"));
        assert!(head.contains("X-Content-Type-Options: nosniff"));
        assert!(head.contains("X-Frame-Options: DENY"));
    }

    // Unreachable upstream port must return 401 when DAGGER_SESSION_TOKEN is unset,
    // and 502 JSON without crashing when a deterministic loopback token is configured.
    // Spawn isolated child runs so we keep `#![forbid(unsafe_code)]` under Rust 2024.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = probe.local_addr().unwrap().port();
    drop(probe);
    let self_exe = std::env::current_exe().unwrap();
    let missing_status = std::process::Command::new(&self_exe)
        .args([
            "--exact",
            "studio_dead_upstream_child_helper",
            "--nocapture",
        ])
        .env_remove("DAGGER_SESSION_TOKEN")
        .env("CKX_TEST_EXPECT_DEAD_STATUS", "401")
        .status()
        .unwrap();
    assert!(
        missing_status.success(),
        "expected 401 fail-closed when DAGGER_SESSION_TOKEN is unset"
    );
    let dead_status = std::process::Command::new(&self_exe)
        .args([
            "--exact",
            "studio_dead_upstream_child_helper",
            "--nocapture",
        ])
        .env("DAGGER_SESSION_TOKEN", "ckx-studio-test-token")
        .env("CKX_TEST_EXPECT_DEAD_STATUS", "502")
        .status()
        .unwrap();
    assert!(
        dead_status.success(),
        "expected 502 on dead upstream when DAGGER_SESSION_TOKEN is configured"
    );

    // Evil origin is rejected fail-closed with 403 and must NOT receive Access-Control-Allow-Origin.
    let (status, head, _) = raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost.evil.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 403);
    assert!(!head.contains("Access-Control-Allow-Origin:"));

    // Valid bound loopback origin receives exact reflection; different loopback port does NOT.
    let bound_origin = format!("http://127.0.0.1:{}", addr.port());
    let own_req = format!(
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {bound_origin}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    let (status, head, health_body) = raw_http(addr, own_req.as_bytes());
    assert_eq!(status, 200);
    assert!(
        head.contains(&format!("Access-Control-Allow-Origin: {bound_origin}")),
        "head={head}"
    );
    assert!(health_body.contains("\"session_port_override\":false"));

    let other_port = if addr.port() == 8787 { 8788 } else { 8787 };
    let other_req = format!(
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{other_port}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    let (status, head, _) = raw_http(addr, other_req.as_bytes());
    assert_eq!(status, 200);
    assert!(
        !head.contains("Access-Control-Allow-Origin:"),
        "must not reflect mismatched origin: {head}"
    );

    // Empty Origin header and duplicate security headers rejected.
    let (st_empty, _, _) = raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: \r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_empty, 403);
    let (st_dup_host, _, _) = raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_dup_host, 400);
    let (st_dup_orig, _, _) = raw_http(
        addr,
        format!(
            "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {bound_origin}\r\nOrigin: {bound_origin}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(st_dup_orig, 400);
    let (st_bad_ct, _, _) = raw_http(
        addr,
        b"POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json-evil\r\nX-Ckodex-Studio: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert_eq!(st_bad_ct, 403);

    // Verify session_port_override is reflected in /healthz.
    let mut cfg_ov = StudioBridgeConfig::default_from_web_dir(web_dir());
    cfg_ov.port = 0;
    cfg_ov.session_port_override = Some(dead_port);
    let srv_ov = StudioBridgeServer::start(cfg_ov).unwrap();
    let (st_ov, _, body_ov) = raw_http(
        srv_ov.local_addr(),
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    srv_ov.shutdown();
    assert_eq!(st_ov, 200);
    let ov_j: serde_json::Value = serde_json::from_str(&body_ov).unwrap();
    assert_eq!(ov_j["session_configured"], true);
    assert_eq!(ov_j["session_port_override"], true);

    // Invalid Content-Length rejected with 400.
    let (status, _, _) = raw_http(
        addr,
        b"POST /graphql HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: abc\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 400);

    // Oversized Content-Length rejected with 413.
    let huge = format!(
        "POST /graphql HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nX-Ckodex-Studio: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        MAX_GRAPHQL_BODY_BYTES + 1
    );
    let (status, _, _) = raw_http(addr, huge.as_bytes());
    assert_eq!(status, 413);

    srv.shutdown();
}

#[test]
fn studio_trace_collector_otlp_and_native() {
    let mut cfg = StudioBridgeConfig::default_from_web_dir(web_dir());
    cfg.port = 0;
    let srv = StudioBridgeServer::start(cfg).unwrap();
    let addr = srv.local_addr();

    let otlp = json!({
        "run_id": "otlp-run-1",
        "resourceSpans": [{
            "scopeSpans": [{
                "spans": [{
                    "traceId": "0123456789abcdef0123456789abcdef",
                    "spanId": "sp1",
                    "name": "cargo-build",
                    "startTimeUnixNano": "1000000000",
                    "endTimeUnixNano": "1500000000",
                    "status": {"code": 1},
                    "attributes": [
                        {"key": "ckodex.policy_epoch", "value": {"stringValue": "epoch-2026-04"}},
                        {"key": "dagger.cached", "value": {"boolValue": true}}
                    ]
                }]
            }]
        }]
    });
    let payload = serde_json::to_vec(&otlp).unwrap();
    let req = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nX-Ckodex-Studio: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let mut full = req.into_bytes();
    full.extend_from_slice(&payload);
    let (status, _, body) = raw_http(addr, &full);
    assert_eq!(status, 201);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["span_count"], 1);

    let (status, headers, body) = raw_http(
        addr,
        b"GET /v1/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    let hdr_low = headers.to_ascii_lowercase();
    assert!(
        hdr_low.contains("x-content-type-options: nosniff"),
        "studio missing nosniff: {headers}"
    );
    assert!(
        hdr_low.contains("cache-control: no-store"),
        "studio missing no-store: {headers}"
    );
    let listing: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(listing["count"].as_u64().unwrap() >= 1);

    let (status, _, body) = raw_http(
        addr,
        b"GET /v1/traces/otlp-run-1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    let fetched: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(fetched["spans"][0]["operation"], "cargo-build");
    assert_eq!(fetched["spans"][0]["cached"], true);

    let huge = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nX-Ckodex-Studio: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        MAX_TRACE_BODY_BYTES + 1
    );
    let (status, _, _) = raw_http(addr, huge.as_bytes());
    assert_eq!(status, 413);

    srv.shutdown();
}

#[test]
fn studio_help_flag_prints_usage_and_exits_zero() {
    for flag in ["--help", "-h"] {
        let out = ckx_dagger::studio::cmd_studio(&[flag.to_string()]);
        assert_eq!(out.exit_code, 0, "expected exit 0 for {flag}");
        assert!(out.stderr.is_empty(), "expected empty stderr for {flag}");
        assert!(
            out.stdout.contains("Usage: ckx-dagger studio"),
            "unexpected stdout for {flag}: {}",
            out.stdout
        );
    }
}

#[test]
fn studio_ingests_live_leased_scope_with_merkle_and_quarantine_metadata() {
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use libdagger_adapters::{LiveScope, MlDsa87Signer};
    use libdagger_domain::{
        BootInputs, CacheTrustTier, CancelCause, CancelLevel, CapabilityLease, LeaseKind,
        MerkleFlightRecorder, ScopeBudget, ScopeLeaseConfig, ShutdownPlan, TraceContext,
        TraceExportMeta,
    };

    let mut cfg = StudioBridgeConfig::default_from_web_dir(web_dir());
    cfg.port = 0;
    let srv = StudioBridgeServer::start(cfg).unwrap();
    let addr = srv.local_addr();

    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signer = Arc::new(MlDsa87Signer::from_seed([0x77; 32]));
    let recorder = Arc::new(Mutex::new(MerkleFlightRecorder::new()));

    let (scope, _) = LiveScope::boot(
        ScopeLeaseConfig {
            lease_id: "studio-q-1".to_string(),
            scope_urn: "urn:ckx:scope:studio-q-1".to_string(),
            kind: LeaseKind::Context,
            authority: CapabilityLease {
                lease_id: "cap-studio-q-1".to_string(),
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
            deadline_remaining_ms: 15_000,
            evidence_deadline_ms: 2_000,
            heartbeat_interval_ms: 200,
            revocable_by: vec!["spiffe://ckodex.internal/gate".to_string()],
            budget: ScopeBudget {
                steps: 10,
                wall_ms: 15_000,
                checkpoints: 5,
                branches: 2,
                output_bytes: 65_536,
                cpu_millicores: 1_000,
                memory_mib: 512,
            },
            trace: TraceContext::new_root("studio-q-1"),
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
        signer,
        recorder,
    )
    .unwrap();

    scope.cancel(CancelCause::Deadline, CancelLevel::Soft);
    scope.cancel(
        CancelCause::Quarantine {
            trigger: "studio-breakout".to_string(),
        },
        CancelLevel::Hard,
    );
    let _ = scope
        .shutdown(ShutdownPlan::default_standard(), |_| {})
        .unwrap();

    let meta = TraceExportMeta {
        run_id: "leased-scope-q-run".to_string(),
        workspace: "dagger-stack".to_string(),
        policy_epoch: "epoch-2026-04".to_string(),
        trust_epoch: "trust-2026-04".to_string(),
    };
    let pushed = scope.push_to_studio(&addr.to_string(), &meta).unwrap();
    assert_eq!(pushed["status"], "ingested");

    let (status, headers, body) = raw_http(
        addr,
        b"GET /v1/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    let hdr_low = headers.to_ascii_lowercase();
    assert!(
        hdr_low.contains("x-content-type-options: nosniff"),
        "studio missing nosniff: {headers}"
    );
    assert!(
        hdr_low.contains("cache-control: no-store"),
        "studio missing no-store: {headers}"
    );
    let listing: serde_json::Value = serde_json::from_str(&body).unwrap();
    let entry = listing["traces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["run_id"] == "leased-scope-q-run")
        .unwrap();
    assert_eq!(entry["quarantined"], true);
    assert_eq!(
        entry["evidence_merkle_root_sha384"].as_str().unwrap().len(),
        96
    );

    let (status, _, body) = raw_http(
        addr,
        b"GET /v1/traces/leased-scope-q-run HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    let fetched: serde_json::Value = serde_json::from_str(&body).unwrap();
    let spans = fetched["spans"].as_array().unwrap();
    assert!(spans.iter().any(|s| {
        s.pointer("/leased_scope/effective_cause")
            .and_then(|v| v.as_str())
            == Some("quarantine:studio-breakout")
    }));
    assert!(spans.iter().any(|s| s.get("merkle_leaf_index").is_some()));

    srv.shutdown();
}

#[test]
fn studio_rejects_te_smuggling_dup_cl_and_truncated_body() {
    let mut cfg = StudioBridgeConfig::default_from_web_dir(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sdks/wasm-browser/web"),
    );
    cfg.port = 0;
    let srv = StudioBridgeServer::start(cfg).unwrap();
    let addr = srv.local_addr();

    let (st_te, _, _) = raw_http(
        addr,
        b"POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    );
    assert_eq!(st_te, 400);

    let (st_dup, _, _) = raw_http(
        addr,
        b"POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(st_dup, 400);

    let (st_trunc, _, _) = raw_http(
        addr,
        b"POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nX-Ckodex-Studio: 1\r\nContent-Length: 100\r\n\r\n{\"short\":true}",
    );
    assert_eq!(st_trunc, 400);

    srv.shutdown();
}

#[test]
fn studio_rejects_symlink_assets_and_returns_exit_one_on_bind_failure() {
    #[cfg(unix)]
    {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ckx-studio-sym-{}-{ts}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let secret = dir.join("secret.txt");
        std::fs::write(&secret, b"top-secret").unwrap();
        std::os::unix::fs::symlink(&secret, dir.join("index.html")).unwrap();
        let wasm_link = dir.join("kernel.wasm");
        std::os::unix::fs::symlink(&secret, &wasm_link).unwrap();

        let mut cfg = StudioBridgeConfig::default_from_web_dir(dir.clone());
        cfg.port = 0;
        cfg.wasm_path = wasm_link;
        let srv = StudioBridgeServer::start(cfg).unwrap();
        let (st_idx, _, _) = raw_http(
            srv.local_addr(),
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        let (st_wasm, _, _) = raw_http(
            srv.local_addr(),
            b"GET /dagger_browser_kernel.wasm HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        srv.shutdown();
        assert_eq!(st_idx, 404);
        assert_eq!(st_wasm, 404);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Bind failure (refusing non-loopback without flag) returns exit code 1, not 2
    let fail = ckx_dagger::studio::cmd_studio(&["--host".to_string(), "0.0.0.0".to_string()]);
    assert_eq!(fail.exit_code, 1);
}

#[test]
fn studio_dead_upstream_child_helper() {
    let Ok(expected_raw) = std::env::var("CKX_TEST_EXPECT_DEAD_STATUS") else {
        return;
    };
    let expected: u16 = expected_raw.parse().unwrap();

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = probe.local_addr().unwrap().port();
    drop(probe);

    let mut cfg_dead = StudioBridgeConfig::default_from_web_dir(web_dir());
    cfg_dead.port = 0;
    cfg_dead.session_port_override = Some(dead_port);
    let srv_dead = StudioBridgeServer::start(cfg_dead).unwrap();
    let body = r#"{"query":"{version}"}"#;
    let req = format!(
        "POST /graphql HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nX-Ckodex-Studio: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (status, _, _) = raw_http(srv_dead.local_addr(), req.as_bytes());
    srv_dead.shutdown();
    assert_eq!(status, expected);
}
