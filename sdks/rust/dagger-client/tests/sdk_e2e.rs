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

fn read_http_request(stream: &mut impl Read) -> Result<String, String> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading headers".to_string());
        }
        data.extend_from_slice(&chunk[..n]);
        if let Some(idx) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break idx + 4;
        }
    };
    let headers = String::from_utf8_lossy(&data[..header_end]);
    let content_len = headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while data.len().saturating_sub(header_end) < content_len {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("read body: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading body".to_string());
        }
        data.extend_from_slice(&chunk[..n]);
    }
    Ok(String::from_utf8_lossy(&data).into_owned())
}

#[test]
fn sdk_runtime_fips_status_and_rejects_tcp() {
    assert_eq!(DaggerRuntime::abi_version(), (1 << 16) | (2 << 8));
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
    let srv = thread::spawn(move || -> Result<(), String> {
        let (mut sock, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let _ = read_http_request(&mut sock)?;
        let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1f\r\n{\"data\":{\"sdk\":\"rust-thin-ok\"}}\r\n0\r\n\r\n";
        sock.write_all(resp.as_bytes())
            .map_err(|e| format!("write: {e}"))?;
        Ok(())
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

    srv.join().unwrap().unwrap();
}

#[cfg(unix)]
#[test]
fn sdk_executes_unix_socket_async_and_drains_events() {
    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();

    let sock_path = std::env::temp_dir().join(format!("sdk-rust-uds-{}.sock", std::process::id()));
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    let srv = thread::spawn(move || -> Result<(), String> {
        let (mut stream, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let _ = read_http_request(&mut stream)?;
        let body = r#"{"data":{"sdk_uds":"unix-thin-ok"}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream
            .write_all(resp.as_bytes())
            .map_err(|e| format!("write: {e}"))?;
        Ok(())
    });

    let client = DaggerClient::open(&format!("unix://{}", sock_path.display())).unwrap();
    assert!(client.poll_fd() >= 0);
    let detailed = client.eval_async_detailed("{sdk_uds}", None).unwrap();
    assert_eq!(detailed.status, 0);
    assert_eq!(
        detailed.payload.as_deref(),
        Some(r#"{"data":{"sdk_uds":"unix-thin-ok"}}"#)
    );
    assert!(!detailed.logs.is_empty());

    let events = client.drain_events(4).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].payload, r#"{"data":{"sdk_uds":"unix-thin-ok"}}"#);

    // Negative: eval_async with pre-cancelled token fails closed with ErrCancelled.
    let cancel = CancelToken::new().unwrap();
    cancel.cancel();
    let cancel_err = client.eval_async("{sdk_uds}", Some(&cancel)).unwrap_err();
    assert_eq!(
        cancel_err.code,
        libdagger_ffi::DaggerStatus::ErrCancelled as i32
    );

    // Negative: eval_async against closed socket returns ErrIo (no leak or hang).
    srv.join().unwrap().unwrap();
    let _ = fs::remove_file(&sock_path);
    let closed_err = client.eval_async("{sdk_uds}", None).unwrap_err();
    assert_eq!(closed_err.code, libdagger_ffi::DaggerStatus::ErrIo as i32);
}

#[test]
fn generated_full_schema_rust_sdk_builds_valid_graphql_across_container_cache_service_and_input() {
    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || -> Result<(), String> {
        for expected_idx in 0..4 {
            let (mut sock, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
            let raw = read_http_request(&mut sock)?;
            let body = if expected_idx == 0 {
                if !raw.contains("cacheVolume") {
                    return Err(format!("missing cacheVolume: {raw}"));
                }
                r#"{"data":{"cacheVolume":{"id":"cache-vol-1"}}}"#
            } else if expected_idx == 1 {
                if !raw.contains("withExec")
                    || !raw.contains("disableDaggerInDagger:true")
                    || !raw.contains("withMountedCache")
                    || !raw.contains("sharing:LOCKED")
                {
                    return Err(format!("missing expected container args: {raw}"));
                }
                r#"{"data":{"container":{"from":{"withMountedCache":{"withExec":{"stdout":"gen-sdk-ok"}}}}}}"#
            } else if expected_idx == 2 {
                if !raw.contains("dockerBuild")
                    || !(raw.contains("buildArgs:[{name:\\\"ENV\\\",value:\\\"airgap\\\"}]")
                        || raw.contains("buildArgs:[{name:\"ENV\",value:\"airgap\"}]"))
                {
                    return Err(format!("missing dockerBuild/buildArgs: {raw}"));
                }
                r#"{"data":{"directory":{"dockerBuild":{"id":"ctr-built-1"}}}}"#
            } else {
                if !raw.contains("{version}") {
                    return Err(format!("missing version: {raw}"));
                }
                r#"{"data":{"version":"v1.0.0"}}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes())
                .map_err(|e| format!("write: {e}"))?;
        }
        Ok(())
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
    assert_eq!(q.version().unwrap(), "v1.0.0");

    srv.join().unwrap().unwrap();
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
    let srv = thread::spawn(move || -> Result<(), String> {
        let (mut sock, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let _ = read_http_request(&mut sock)?;
        let body = r#"{"data":{"version":"v1.0.0"}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock.write_all(resp.as_bytes())
            .map_err(|e| format!("write: {e}"))?;
        Ok(())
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
    assert!(ok.response.contains("v1.0.0"));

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

    srv.join().unwrap().unwrap();
}

#[test]
fn sdk_eval_submit_and_wait_handle_deliver_event() {
    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || -> Result<(), String> {
        let (mut sock, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let _ = read_http_request(&mut sock)?;
        let body = r#"{"data":{"eval_submit":"ok"}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock.write_all(resp.as_bytes())
            .map_err(|e| format!("write: {e}"))?;
        Ok(())
    });

    let client = DaggerClient::open(&format!("http://{addr}/query")).unwrap();
    if cfg!(unix) {
        assert_eq!(client.wait_handle(), 0);
        assert!(client.poll_fd() >= 0);
    }

    let req_id = client.eval_submit("{eval_submit}", None).unwrap();
    assert!(req_id > 0);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut events = Vec::new();
    while events.is_empty() && std::time::Instant::now() < deadline {
        events = client.drain_events(4).unwrap();
        if events.is_empty() {
            thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].request_id, req_id);
    assert_eq!(events[0].status, 0);
    assert_eq!(events[0].payload, r#"{"data":{"eval_submit":"ok"}}"#);

    // Pre-cancelled eval_submit returns req_id and delivers ErrCancelled event.
    let cancel = CancelToken::new().unwrap();
    cancel.cancel();
    let cancel_req_id = client.eval_submit("{eval_submit}", Some(&cancel)).unwrap();
    assert!(cancel_req_id > req_id);
    let mut cancel_events = Vec::new();
    let cancel_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while cancel_events.is_empty() && std::time::Instant::now() < cancel_deadline {
        cancel_events = client.drain_events(4).unwrap();
        if cancel_events.is_empty() {
            thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    assert_eq!(cancel_events.len(), 1);
    assert_eq!(cancel_events[0].request_id, cancel_req_id);
    assert_eq!(
        cancel_events[0].status,
        libdagger_ffi::DaggerStatus::ErrCancelled as i32
    );

    srv.join().unwrap().unwrap();
}

#[test]
fn full_v1_0_1_schema_parity_covers_errors_convert_id_nullable_lists_into_id_and_interfaces() {
    use dagger_client::schema::{
        Container, Directory, Exportable, File, Node, Query, SelectionChain, SocketServer, Syncer,
        query,
    };
    use dagger_client::{GraphQlExtension, GraphQlPathSegment};

    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();

    let replies = [
        // 1. EXEC_ERROR structured parsing
        r#"{"data":null,"errors":[{"message":"exit code 1","locations":[{"line":1,"column":12}],"path":["container","from","withExec","stdout"],"extensions":{"_type":"EXEC_ERROR","cmd":["sh","-c","echo test; exit 1"],"exitCode":1,"stdout":"test","stderr":""}}]}"#,
        // 2. Container::sync() -> ConvertID returns Container
        r#"{"data":{"container":{"from":{"sync":"ctr-synced-1"}}}}"#,
        // 3. Chained stdout on synced Container (via node(id:) inline fragment)
        r#"{"data":{"node":{"stdout":"synced-ok"}}}"#,
        // 4. Container::stat() -> None (null)
        r#"{"data":{"container":{"from":{"stat":null}}}}"#,
        // 5. Container::stat() -> Some(Stat) -> size()
        r#"{"data":{"container":{"from":{"stat":{"id":"stat-1"}}}}}"#,
        r#"{"data":{"node":{"size":42}}}"#,
        // 6. Query::node() -> Some(NodeClient)
        r#"{"data":{"node":{"id":"ctr-9"}}}"#,
        // 7. Container::env_variables() -> Vec<EnvVariable> -> name()
        r#"{"data":{"container":{"from":{"envVariables":[{"id":"ev-1"},{"id":"ev-2"}]}}}}"#,
        r#"{"data":{"node":{"name":"PATH"}}}"#,
        r#"{"data":{"node":{"name":"FOO"}}}"#,
        // 8. Directory::entries() -> Vec<String>
        r#"{"data":{"directory":{"entries":["a.txt","b.txt"]}}}"#,
        // 9. IntoId mounts Directory directly (resolves dir.id() then mounts)
        r#"{"data":{"directory":{"withNewFile":{"id":"dir-42"}}}}"#,
        r#"{"data":{"container":{"from":{"withMountedDirectory":{"stdout":"mounted-ok"}}}}}"#,
        // 10. LLM::spawn() -> Agent
        r#"{"data":{"llm":{"spawn":"agent-7"}}}"#,
        // 11. Agent::send() -> AgentMessage
        r#"{"data":{"node":{"send":"msg-9"}}}"#,
        // 12. Query::socket_listener() -> SocketListener
        r#"{"data":{"socketListener":"sock-3"}}"#,
        // 13. IntoId error propagation (dir.id() fails with GraphQL error -> no panic)
        r#"{"data":null,"errors":[{"message":"cannot resolve id"}]}"#,
    ];

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || -> Result<Vec<String>, String> {
        let mut seen = Vec::new();
        for reply in replies {
            let (mut sock, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
            let raw = read_http_request(&mut sock)?;
            seen.push(raw);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.len(),
                reply
            );
            sock.write_all(resp.as_bytes())
                .map_err(|e| format!("write: {e}"))?;
        }
        Ok(seen)
    });

    let client = DaggerClient::open(&format!("http://{addr}/query")).unwrap();
    client.set_session_token("in-memory-token").unwrap();
    client
        .set_timeout(std::time::Duration::from_secs(15))
        .unwrap();
    let q = query(&client);

    // 1. EXEC_ERROR
    let err = q
        .container()
        .from("alpine")
        .with_exec(["sh", "-c", "echo test; exit 1"])
        .stdout()
        .unwrap_err();
    assert_eq!(err.message, "exit code 1");
    let exec_err = err.exec_error().expect("expected GraphQlExecError");
    assert_eq!(exec_err.exit_code, 1);
    assert_eq!(exec_err.stdout, "test");
    assert_eq!(exec_err.cmd, vec!["sh", "-c", "echo test; exit 1"]);
    assert_eq!(err.graphql_errors()[0].locations[0].line, 1);
    assert_eq!(
        err.graphql_errors()[0].path[0],
        GraphQlPathSegment::Field("container".to_string())
    );
    assert!(matches!(
        err.graphql_errors()[0].extensions,
        Some(GraphQlExtension::ExecError(_))
    ));

    // 2 & 3. ConvertID sync()
    let synced: Container<'_> = q.container().from("alpine").sync().unwrap();
    assert_eq!(synced.stdout().unwrap(), "synced-ok");

    // 4 & 5. Nullable object stat()
    assert!(
        q.container()
            .from("alpine")
            .stat("/missing")
            .unwrap()
            .is_none()
    );
    let st = q
        .container()
        .from("alpine")
        .stat("/exists")
        .unwrap()
        .expect("expected Some(Stat)");
    assert_eq!(st.size().unwrap(), 42);

    // 6. Query::node()
    let node_opt = q.node("ctr-9").unwrap();
    assert!(node_opt.is_some());

    // 7. List-of-objects env_variables()
    let envs = q.container().from("alpine").env_variables().unwrap();
    assert_eq!(envs.len(), 2);
    let names: Vec<String> = envs.iter().map(|e| e.name().unwrap()).collect();
    assert_eq!(names, vec!["PATH", "FOO"]);

    // 8. List-of-scalars entries()
    let entries: Vec<String> = q.directory().entries().unwrap();
    assert_eq!(entries, vec!["a.txt", "b.txt"]);

    // 9. IntoId mounts Directory directly
    let dir: Directory<'_> = q.directory().with_new_file("a.txt", "hello");
    let out = q
        .container()
        .from("alpine")
        .with_mounted_directory("/mnt", &dir)
        .stdout()
        .unwrap();
    assert_eq!(out, "mounted-ok");

    // 10, 11, 12. LLM::spawn, Agent::send, Query::socket_listener
    let agent = q.llm().spawn().unwrap();
    let _msg = agent.send("hi").unwrap();
    let _listener = q.socket_listener().unwrap();

    // 13. IntoId error propagates cleanly without panic
    let bad_dir = q.directory().with_new_file("bad", "x");
    let bad_err = q
        .container()
        .from("alpine")
        .with_mounted_directory("/mnt", &bad_dir)
        .stdout()
        .unwrap_err();
    assert_eq!(bad_err.message, "cannot resolve id");

    // Compile-time interface trait conformance checks
    fn assert_node<'a, T: Node<'a>>() {}
    fn assert_syncer<'a, T: Syncer<'a>>() {}
    fn assert_exportable<'a, T: Exportable<'a>>() {}
    fn assert_socket_server<'a, T: SocketServer<'a>>() {}
    assert_node::<Container<'_>>();
    assert_node::<Directory<'_>>();
    assert_node::<File<'_>>();
    assert_syncer::<Container<'_>>();
    assert_syncer::<Directory<'_>>();
    assert_exportable::<Container<'_>>();
    assert_exportable::<File<'_>>();
    assert_socket_server::<dagger_client::schema::SocketServerClient<'_>>();
    let _ = std::any::type_name::<Query<'_>>();

    // SelectionChain alias helper
    let aliased = SelectionChain::default().select_with_alias("foo", "file");
    let _ = aliased;

    let seen = srv.join().unwrap().unwrap();
    assert!(
        seen[2].contains(r#"node(id:\"ctr-synced-1\")"#)
            || seen[2].contains(r#"node(id:"ctr-synced-1")"#)
    );
    assert!(seen[12].contains("dir-42"), "{}", seen[12]);
}

#[test]
fn dagger_session_fails_closed_when_cli_missing_or_exits_early() {
    use dagger_client::{DaggerSession, SessionConfig};
    use std::path::PathBuf;

    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();

    // Missing explicit CLI fails closed with zero internet download
    let missing = SessionConfig {
        cli_path: Some(PathBuf::from("/tmp/definitely-missing-dagger-cli-bin")),
        ..SessionConfig::default()
    };
    let err = match DaggerSession::connect(&missing) {
        Ok(_) => panic!("expected missing CLI error"),
        Err(e) => e,
    };
    assert!(err.message.contains("not found"), "{}", err.message);

    // Exiting CLI stub does not hang
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script =
            std::env::temp_dir().join(format!("dagger-exit-stub-{}.sh", std::process::id()));
        fs::write(&script, "#!/bin/sh\nexit 1\n").unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&script, perms).unwrap();

        let cfg = SessionConfig {
            cli_path: Some(script.clone()),
            connect_timeout: std::time::Duration::from_secs(5),
            ..SessionConfig::default()
        };
        let err = match DaggerSession::connect(&cfg) {
            Ok(_) => panic!("expected early exit error"),
            Err(e) => e,
        };
        let _ = fs::remove_file(&script);
        assert!(
            err.message
                .contains("exited before emitting connection parameters"),
            "{}",
            err.message
        );
    }
}

#[test]
fn cache_helpers_resolve_volumes_and_mount_on_loopback_wire() {
    use dagger_client::cache::{CacheMountSpec, mount_cache_spec, mount_rust_workspace_caches};

    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();

    let replies = [
        // 1. mount_cache_spec -> cacheVolume.id
        r#"{"data":{"cacheVolume":{"id":"vol-single"}}}"#,
        // 2. mount_cache_spec -> container.stdout
        r#"{"data":{"container":{"from":{"withMountedCache":{"stdout":"single-ok"}}}}}"#,
        // 3-5. mount_rust_workspace_caches -> 3 cacheVolume.id lookups
        r#"{"data":{"cacheVolume":{"id":"vol-reg"}}}"#,
        r#"{"data":{"cacheVolume":{"id":"vol-git"}}}"#,
        r#"{"data":{"cacheVolume":{"id":"vol-tgt"}}}"#,
        // 6. mount_rust_workspace_caches -> container.stdout
        r#"{"data":{"container":{"from":{"withMountedCache":{"withMountedCache":{"withMountedCache":{"stdout":"rust-ws-ok"}}}}}}}"#,
    ];

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || -> Result<Vec<String>, String> {
        let mut seen = Vec::new();
        for reply in replies {
            let (mut sock, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
            let raw = read_http_request(&mut sock)?;
            seen.push(raw);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.len(),
                reply
            );
            sock.write_all(resp.as_bytes())
                .map_err(|e| format!("write: {e}"))?;
        }
        Ok(seen)
    });

    let client = DaggerClient::open(&format!("http://{addr}/query")).unwrap();
    client.set_session_token("loopback-fixture").unwrap();
    let q = dagger_client::schema::query(&client);
    let base = q.container().from("alpine");

    // Negative: invalid spec fails before touching the network.
    let bad = CacheMountSpec::new("bad key", "/mnt", CacheSharingMode::LOCKED);
    assert!(mount_cache_spec(&q, base.clone(), &bad).is_err());

    let single = CacheMountSpec::new(
        "ckx:test:single",
        "/var/cache/test",
        CacheSharingMode::LOCKED,
    );
    let single_out = mount_cache_spec(&q, base.clone(), &single)
        .unwrap()
        .stdout()
        .unwrap();
    assert_eq!(single_out, "single-ok");

    let ws_out = mount_rust_workspace_caches(
        &q,
        base,
        "ckx",
        "rust-1.100",
        "x86_64-unknown-linux-gnu",
        "/workspace",
    )
    .unwrap()
    .stdout()
    .unwrap();
    assert_eq!(ws_out, "rust-ws-ok");

    let seen = srv.join().unwrap().unwrap();
    assert!(seen[0].contains("ckx:test:single"), "{}", seen[0]);
    assert!(seen[0].contains("sharing:LOCKED"), "{}", seen[0]);
    assert!(seen[1].contains("vol-single"), "{}", seen[1]);
    assert!(seen[1].contains("/var/cache/test"), "{}", seen[1]);
    assert!(seen[2].contains("cargo-registry"), "{}", seen[2]);
    assert!(seen[3].contains("cargo-git"), "{}", seen[3]);
    assert!(seen[4].contains("cargo-target"), "{}", seen[4]);
    assert!(seen[5].contains("/root/.cargo/registry"), "{}", seen[5]);
    assert!(seen[5].contains("/root/.cargo/git"), "{}", seen[5]);
    assert!(seen[5].contains("/workspace/target"), "{}", seen[5]);
}
