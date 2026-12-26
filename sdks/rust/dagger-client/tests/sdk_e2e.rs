#[cfg(unix)]
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::thread;

use dagger_client::schema::{
    BuildArg, CacheSharingMode, ContainerWithExecOpts, ContainerWithMountedCacheOpts,
    DirectoryDockerBuildOpts,
};
use dagger_client::{CancelToken, CryptoProfile, DaggerClient, DaggerRuntime, QueryBuilder};

#[test]
fn sdk_runtime_fips_status_and_rejects_tcp() {
    assert_eq!(DaggerRuntime::abi_version(), (1 << 16) | (1 << 8));
    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();
    let fips = DaggerRuntime::fips_status().unwrap();
    if cfg!(feature = "fips") {
        assert!(fips.post_verified && fips.fips_version > 0);
        assert!(fips.module_name.starts_with("AWS-LC FIPS"));
    } else {
        assert!(!fips.post_verified && fips.fips_version == 0);
        assert!(fips.module_name.contains("non-FIPS debug build"));
    }
    assert!(fips.module_name.contains("AWS-LC"));

    assert!(DaggerClient::open("tcp://10.0.0.5:1234").is_err());
}

#[test]
fn sdk_executes_loopback_chunked_graphql_and_secrets_and_cancel() {
    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = sock.read(&mut buf).unwrap();
        let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1f\r\n{\"data\":{\"sdk\":\"rust-thin-ok\"}}\r\n0\r\n\r\n";
        sock.write_all(resp.as_bytes()).unwrap();
    });

    let client = DaggerClient::open(&format!("http://{addr}/query")).unwrap();
    let q = QueryBuilder::directory_with_new_file("a.txt", "ok").unwrap();
    assert!(q.contains("withNewFile"));

    let resp = client.execute_graphql(&q, None).unwrap();
    assert_eq!(resp, r#"{"data":{"sdk":"rust-thin-ok"}}"#);

    let _sec = client
        .set_secret(
            "vault://secret/ci/app.token",
            Some("stable-key"),
            b"top-secret",
        )
        .unwrap();
    assert!(client.set_secret("env:LEGACY", None, b"bad").is_err());

    let tok = CancelToken::new().unwrap();
    tok.cancel();
    assert!(client.execute_graphql("{version}", Some(&tok)).is_err());

    srv.join().unwrap();
}

#[cfg(unix)]
#[test]
fn sdk_executes_unix_socket_async_and_drains_events() {
    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();

    let sock_path = std::env::temp_dir().join(format!("sdk-rust-uds-{}.sock", std::process::id()));
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf).unwrap();
        let body = r#"{"data":{"sdk_uds":"unix-thin-ok"}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let client = DaggerClient::open(&format!("unix://{}", sock_path.display())).unwrap();
    assert!(client.poll_fd() >= 0);
    let (status, logs) = client.eval_async("{sdk_uds}", None).unwrap();
    assert_eq!(status, 0);
    assert!(!logs.is_empty());

    let events = client.drain_events(4).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].payload, r#"{"data":{"sdk_uds":"unix-thin-ok"}}"#);

    srv.join().unwrap();
    let _ = fs::remove_file(&sock_path);
}

#[test]
fn generated_full_schema_rust_sdk_builds_valid_graphql_across_container_cache_service_and_input() {
    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        for expected_idx in 0..4 {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]);
            let body = if expected_idx == 0 {
                assert!(raw.contains("cacheVolume"));
                r#"{"data":{"cacheVolume":{"id":"cache-vol-1"}}}"#
            } else if expected_idx == 1 {
                assert!(raw.contains("withExec"));
                assert!(raw.contains("disableDaggerInDagger:true"));
                assert!(raw.contains("withMountedCache"));
                assert!(raw.contains("sharing:LOCKED"));
                r#"{"data":{"container":{"from":{"withMountedCache":{"withExec":{"stdout":"gen-sdk-ok"}}}}}}"#
            } else if expected_idx == 2 {
                assert!(raw.contains("dockerBuild"));
                assert!(
                    raw.contains("buildArgs:[{name:\\\"ENV\\\",value:\\\"airgap\\\"}]")
                        || raw.contains("buildArgs:[{name:\"ENV\",value:\"airgap\"}]")
                );
                r#"{"data":{"directory":{"dockerBuild":{"id":"ctr-built-1"}}}}"#
            } else {
                assert!(raw.contains("{version}"));
                r#"{"data":{"version":"v1.0.0-beta.32"}}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).unwrap();
        }
    });

    let client = DaggerClient::open(&format!("http://{addr}/query")).unwrap();
    let q = dagger_client::schema::query(&client);

    let cache_id = q.cache_volume("cargo-registry-locked").id().unwrap();
    assert_eq!(cache_id, "cache-vol-1");

    let out = q
        .container()
        .from("registry.internal.corp/toolchains/rust-hardened@sha256:0000000000000000000000000000000000000000000000000000000000000000")
        .with_mounted_cache_opts(
            "/root/.cargo/registry",
            "cache-vol-1",
            ContainerWithMountedCacheOpts {
                sharing: Some(CacheSharingMode::LOCKED),
                ..Default::default()
            },
        )
        .with_exec_opts(
            ["cargo", "test", "--offline"],
            ContainerWithExecOpts {
                disable_dagger_in_dagger: Some(true),
                insecure_root_capabilities: Some(false),
                ..Default::default()
            },
        )
        .stdout()
        .unwrap();
    assert_eq!(out, "gen-sdk-ok");
    let built_id = q
        .directory()
        .docker_build_opts(DirectoryDockerBuildOpts {
            build_args: Some(vec![BuildArg {
                name: "ENV".to_string(),
                value: "airgap".to_string(),
            }]),
            ..Default::default()
        })
        .id()
        .unwrap();
    assert_eq!(built_id, "ctr-built-1");
    assert_eq!(q.version().unwrap(), "v1.0.0-beta.32");

    srv.join().unwrap();
}

#[test]
fn scoped_dagger_client_derives_cancels_emits_receipt_and_enforces_quarantine_gate() {
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use dagger_client::scope::{
        BootInputs, CacheTrustTier, CancelCause, CancelLevel, CapabilityLease, LeaseKind,
        LiveScope, MerkleFlightRecorder, MlDsa87Signer, ResetEvidence, ScopeAttenuation,
        ScopeBudget, ScopeError, ScopeLeaseConfig, ScopePhase, ScopedClientError, ShutdownPlan,
        SignedResetEvidence, TraceContext,
    };

    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = sock.read(&mut buf).unwrap();
        let body = r#"{"data":{"version":"v1.0.0-beta.32"}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock.write_all(resp.as_bytes()).unwrap();
    });

    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now_ms = now_s * 1_000;
    let signer = Arc::new(MlDsa87Signer::from_seed([0x33; 32]));
    let recorder = Arc::new(Mutex::new(MerkleFlightRecorder::new()));

    let mk_cfg = |id: &str| ScopeLeaseConfig {
        lease_id: id.to_string(),
        scope_urn: format!("urn:ckx:scope:{id}"),
        kind: LeaseKind::Context,
        authority: CapabilityLease {
            lease_id: format!("cap-{id}"),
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
        deadline_remaining_ms: 20_000,
        evidence_deadline_ms: 2_000,
        heartbeat_interval_ms: 200,
        revocable_by: vec!["spiffe://ckodex.internal/gate".to_string()],
        budget: ScopeBudget {
            steps: 20,
            wall_ms: 20_000,
            checkpoints: 10,
            branches: 2,
            output_bytes: 1_048_576,
            cpu_millicores: 2_000,
            memory_mib: 1_024,
        },
        trace: TraceContext::new_root(id),
        now_unix_ms: now_ms,
    };

    let (root_scope, ready) = LiveScope::boot(
        mk_cfg("sdk-root"),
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
    ready.verify().unwrap();

    let client = DaggerClient::open(&format!("http://{addr}/query")).unwrap();
    let scoped = client.scoped(root_scope.clone());
    let ok = scoped.execute_graphql("{version}").unwrap();
    assert!(ok.response.contains("v1.0.0-beta.32"));

    let child = scoped
        .derive_child(ScopeAttenuation {
            child_lease_id: "sdk-child".to_string(),
            child_scope_urn: "urn:ckx:scope:sdk-child".to_string(),
            kind: LeaseKind::Capability,
            authority: CapabilityLease {
                lease_id: "cap-sdk-child".to_string(),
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
            requested_deadline_ms: 5_000,
            budget: ScopeBudget {
                steps: 5,
                wall_ms: 5_000,
                checkpoints: 2,
                branches: 1,
                output_bytes: 65_536,
                cpu_millicores: 500,
                memory_mib: 256,
            },
            evidence_deadline_ms: 1_500,
            revocable_by: Vec::new(),
        })
        .unwrap();
    assert_ne!(child.scope().traceparent(), scoped.scope().traceparent());

    // Parent quarantine cascades to child; child execute still emits ML-DSA-87 receipt
    root_scope.cancel(
        CancelCause::Quarantine {
            trigger: "sdk-test-quarantine".to_string(),
        },
        CancelLevel::Hard,
    );
    let err = child.execute_graphql("{version}").unwrap_err();
    match err {
        ScopedClientError::Cancelled { record, receipt } => {
            assert!(record.is_quarantine());
            receipt.verify().unwrap();
        }
        other => panic!("expected Cancelled with receipt, got {other}"),
    }

    let sd = scoped
        .shutdown(ShutdownPlan::default_standard(), |_| {})
        .unwrap();
    sd.verify().unwrap();
    let sd_inner = sd.as_shutdown().unwrap().clone();

    // Verify observability tap_with_replay, snapshot, trace export, and OTLP JSON
    struct Recorder(Mutex<Vec<dagger_client::scope::ScopeObservabilityEvent>>);
    impl dagger_client::scope::ScopeObserver for Recorder {
        fn on_scope_event(&self, event: &dagger_client::scope::ScopeObservabilityEvent) {
            self.0.lock().unwrap().push(event.clone());
        }
    }
    let tap = Arc::new(Recorder(Mutex::new(Vec::new())));
    let _tap_guard =
        scoped.tap_with_replay(Arc::clone(&tap) as Arc<dyn dagger_client::scope::ScopeObserver>);
    let seen = tap.0.lock().unwrap();
    assert!(
        seen.iter()
            .any(|e| e.channel == dagger_client::scope::TruthChannel::Execution)
    );
    assert!(
        seen.iter()
            .any(|e| e.channel == dagger_client::scope::TruthChannel::Decision)
    );
    assert!(
        seen.iter()
            .any(|e| e.channel == dagger_client::scope::TruthChannel::Evidence)
    );
    assert!(seen.iter().any(|e| {
        matches!(
            e.event,
            dagger_client::scope::ScopeEventKind::ActionExecuted { .. }
        )
    }));
    drop(seen);
    assert_eq!(scoped.snapshot().phase, ScopePhase::Closed);
    let meta = dagger_client::scope::TraceExportMeta {
        run_id: "sdk-obs-run".to_string(),
        workspace: "dagger-stack".to_string(),
        policy_epoch: "epoch-2026-04".to_string(),
        trust_epoch: "trust-2026-04".to_string(),
    };
    let exported = scoped.export_trace_snapshot(&meta);
    assert!(!exported.spans.is_empty());
    assert!(
        scoped
            .export_otlp_json(&meta)
            .contains("ckx.scope.lease_id")
    );

    // Reboot refused without signed ResetEvidence (I9)
    let refused = LiveScope::boot(
        mk_cfg("sdk-root"),
        BootInputs {
            capability_lock_digest: "lock-1".to_string(),
            expected_capability_lock_digest: "lock-1".to_string(),
            policy_bundle_hash: "pol-1".to_string(),
            expected_policy_bundle_hash: "pol-1".to_string(),
            last_shutdown_receipt: Some(sd_inner.clone()),
            reset_evidence: None,
            init_deadline_ms: 5_000,
            dependencies: Vec::new(),
        },
        None,
        |_, _| Ok(()),
        |_| {},
        Arc::clone(&signer),
        Arc::clone(&recorder),
    );
    assert!(matches!(
        refused,
        Err(ref b) if matches!(b.as_ref(), (ScopeError::QuarantineResetRequired { .. }, _))
    ));

    // Reboot succeeds with valid ML-DSA-87 ResetEvidence
    let reset = ResetEvidence::new(
        "urn:ckx:scope:sdk-root",
        &sd_inner.receipt_sha384,
        "human:secops",
        "remediated",
        now_ms,
    )
    .unwrap();
    let signed_reset = SignedResetEvidence::sign(&signer, reset.clone()).unwrap();
    let (rebooted, ready2) = LiveScope::boot(
        mk_cfg("sdk-root"),
        BootInputs {
            capability_lock_digest: "lock-1".to_string(),
            expected_capability_lock_digest: "lock-1".to_string(),
            policy_bundle_hash: "pol-1".to_string(),
            expected_policy_bundle_hash: "pol-1".to_string(),
            last_shutdown_receipt: Some(sd_inner),
            reset_evidence: Some(reset),
            init_deadline_ms: 5_000,
            dependencies: Vec::new(),
        },
        Some(&signed_reset),
        |_, _| Ok(()),
        |_| {},
        signer,
        recorder,
    )
    .unwrap();
    ready2.verify().unwrap();
    assert_eq!(rebooted.phase(), ScopePhase::Serving);

    srv.join().unwrap();
}
