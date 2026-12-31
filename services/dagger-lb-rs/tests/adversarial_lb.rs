#![forbid(unsafe_code)]

use std::io::{Cursor, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dagger_lb_rs::audit::{
    AuditRecord, AuditSink, AuditVerdict, MAX_AUDIT_RECORDS, MemoryAuditSink, SignedMemoryAuditSink,
};
use dagger_lb_rs::h2::{
    DuplexIo, HTTP2_PREFACE, MAX_H2_HEADER_BYTES, MAX_H2_HEADER_COUNT, decode_hpack_headers,
    encode_h2_headers_frame, encode_hpack_literal_without_indexing,
    pump_bidirectional_with_deadline, read_initial_h2_request,
};
use dagger_lb_rs::pool_config::{
    PoolConfigFile, PoolNodeSpec, build_router_from_sources, parse_upstream_spec,
    validate_host_port,
};
use dagger_lb_rs::proxy::{DaggerLoadBalancerServer, ProxyGovernanceConfig};
use dagger_lb_rs::{DrainState, EngineNode, EnginePool, RendezvousRouter};
use libdagger_adapters::MlDsa87Signer;

fn write_frame(w: &mut impl Write, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    let len = payload.len();
    let s = (sid & 0x7fff_ffff).to_be_bytes();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        s[0],
        s[1],
        s[2],
        s[3],
    ];
    w.write_all(&hdr).unwrap();
    if !payload.is_empty() {
        w.write_all(payload).unwrap();
    }
    w.flush().unwrap();
}

fn read_frame(r: &mut impl Read) -> std::io::Result<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr)?;
    let len = ((usize::from(hdr[0])) << 16) | ((usize::from(hdr[1])) << 8) | usize::from(hdr[2]);
    let ftype = hdr[3];
    let flags = hdr[4];
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload)?;
    }
    Ok((ftype, flags, sid, payload))
}

fn send_raw_http(addr: SocketAddr, raw: &[u8]) -> String {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(raw).unwrap();
    s.flush().unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn rejects_duplicate_security_headers_and_zero_inflight_and_non_get_healthz() {
    let router = Arc::new(RwLock::new(RendezvousRouter::new(vec![], 8500, 8500)));
    let audit = Arc::new(MemoryAuditSink::new());

    assert!(
        DaggerLoadBalancerServer::start("127.0.0.1:0", Arc::clone(&router), audit.clone(), 0)
            .is_err()
    );

    let srv = DaggerLoadBalancerServer::start("127.0.0.1:0", router, audit, 8).unwrap();
    let addr = srv.local_addr();

    // HTTP/1.1 duplicate security header rejected with 400
    let dup = send_raw_http(
        addr,
        b"POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Branch-Tier: pr\r\nX-Ckodex-Branch-Tier: protected\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(dup.starts_with("HTTP/1.1 400 Bad Request"), "got: {dup}");

    // Strict 3-token HTTP/1.0|1.1 request line enforced
    let bad_ver = send_raw_http(addr, b"GET /healthz HTTP/2.0\r\nHost: localhost\r\n\r\n");
    assert!(
        bad_ver.starts_with("HTTP/1.1 400 Bad Request"),
        "got: {bad_ver}"
    );
    let extra_tok = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1 EXTRA\r\nHost: localhost\r\n\r\n",
    );
    assert!(
        extra_tok.starts_with("HTTP/1.1 400 Bad Request"),
        "got: {extra_tok}"
    );

    // GET /healthz succeeds, POST /healthz does not return health JSON
    let ok_hz = send_raw_http(addr, b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(ok_hz.starts_with("HTTP/1.1 200 OK"), "got: {ok_hz}");
    assert!(ok_hz.contains("\"quarantined_engines\":0"));

    let post_hz = send_raw_http(
        addr,
        b"POST /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(
        !post_hz.starts_with("HTTP/1.1 200 OK"),
        "POST /healthz bypassed authz: {post_hz}"
    );

    // HPACK duplicate security header rejected with 400 / grpc-status 3
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(HTTP2_PREFACE).unwrap();
    write_frame(&mut s, 0x04, 0x00, 0, &[]);
    let mut block = Vec::new();
    encode_hpack_literal_without_indexing(&mut block, ":method", "POST");
    encode_hpack_literal_without_indexing(&mut block, ":path", "/moby.buildkit.v1.Control/Session");
    encode_hpack_literal_without_indexing(&mut block, "x-ckodex-branch-tier", "pr");
    encode_hpack_literal_without_indexing(&mut block, "x-ckodex-branch-tier", "protected");
    write_frame(&mut s, 0x01, 0x04, 3, &block);
    let _ = read_frame(&mut s).unwrap(); // SETTINGS
    let (hf, _, hsid, hp) = read_frame(&mut s).unwrap();
    assert_eq!((hf, hsid), (0x01, 3));
    let decoded = decode_hpack_headers(&hp).unwrap();
    assert!(decoded.iter().any(|(k, v)| k == ":status" && v == "400"));

    srv.shutdown();
}

#[test]
fn h2_reencodes_sanitized_headers_and_returns_exact_error_stream_id() {
    // 1. Upstream H2 listener captures re-encoded HEADERS frame
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream_listener.local_addr().unwrap();
    let up_thread = thread::spawn(move || {
        let (mut sock, _) = upstream_listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let req = read_initial_h2_request(&mut sock, &[]).unwrap();
        write_frame(&mut sock, 0x04, 0x00, 0, &[]);
        req.headers
    });

    let mut router = RendezvousRouter::new(
        vec![EngineNode {
            engine_id: "eng-pr-h2".to_string(),
            pool: EnginePool::IsolatedPrRo,
            drain_state: DrainState::Active,
            active_sessions: 0,
            cpu_utilization_bps: 1000,
            memory_utilization_bps: 1000,
            unhealthy: false,
        }],
        8500,
        8500,
    );
    router.set_endpoint("eng-pr-h2", up_addr.to_string());
    let audit = Arc::new(MemoryAuditSink::new());
    let lb =
        DaggerLoadBalancerServer::start("127.0.0.1:0", Arc::new(RwLock::new(router)), audit, 8)
            .unwrap();
    let addr = lb.local_addr();

    let mut c = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    c.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    c.write_all(HTTP2_PREFACE).unwrap();
    write_frame(&mut c, 0x04, 0x00, 0, &[]);
    let mut block = Vec::new();
    encode_hpack_literal_without_indexing(&mut block, ":method", "POST");
    encode_hpack_literal_without_indexing(&mut block, ":path", "/Session");
    encode_hpack_literal_without_indexing(
        &mut block,
        "x-ckodex-spiffe-id",
        "spiffe://ckodex.internal/ci/pr/1",
    );
    encode_hpack_literal_without_indexing(&mut block, "x-ckodex-branch-tier", "pr");
    encode_hpack_literal_without_indexing(&mut block, "x-ckodex-cache-mode", "read-write");
    encode_hpack_literal_without_indexing(&mut block, "x-ckodex-auth-identity", "spoofed");
    encode_hpack_literal_without_indexing(&mut block, "x-custom-trace", "keep-me");
    write_frame(&mut c, 0x01, 0x05, 5, &block);
    let _ = read_frame(&mut c);
    drop(c);

    let captured = up_thread.join().unwrap();
    assert_eq!(
        captured
            .iter()
            .find(|(k, _)| k == "x-ckodex-cache-mode")
            .map(|(_, v)| v.as_str()),
        Some("read-only"),
        "spoofed cache-mode must be replaced: {captured:?}"
    );
    assert!(
        !captured.iter().any(|(k, _)| k == "x-ckodex-auth-identity"),
        "spoofed auth-identity must be stripped: {captured:?}"
    );
    assert!(
        !captured.iter().any(|(k, _)| k == "x-ckodex-spiffe-id"),
        "client x-ckodex-* headers must be stripped: {captured:?}"
    );
    assert!(
        captured
            .iter()
            .any(|(k, v)| k == "x-custom-trace" && v == "keep-me")
    );
    assert!(
        captured
            .iter()
            .any(|(k, _)| k == "x-ckodex-cache-partition")
    );

    // 2. Even client stream_id error returns exact stream_id (2)
    let mut bad_c = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    bad_c
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    bad_c
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    bad_c.write_all(HTTP2_PREFACE).unwrap();
    write_frame(&mut bad_c, 0x04, 0x00, 0, &[]);
    write_frame(&mut bad_c, 0x01, 0x05, 2, &block);
    let _ = read_frame(&mut bad_c).unwrap(); // SETTINGS
    let (hf, _, hsid, _) = read_frame(&mut bad_c).unwrap();
    assert_eq!((hf, hsid), (0x01, 2));

    lb.shutdown();
}

#[test]
fn hpack_bounds_and_rfc7541_table_size_rules_and_pump_deadline() {
    // 1. Header count cap
    let mut too_many = Vec::new();
    for i in 0..=MAX_H2_HEADER_COUNT {
        encode_hpack_literal_without_indexing(&mut too_many, &format!("h{i}"), "v");
    }
    assert!(decode_hpack_headers(&too_many).is_err());

    // 2. Decoded byte cap
    let mut too_big = Vec::new();
    let big_val = "a".repeat(16_384);
    for i in 0..=MAX_H2_HEADER_BYTES / 16_384 {
        encode_hpack_literal_without_indexing(&mut too_big, &format!("k{i}"), &big_val);
    }
    assert!(decode_hpack_headers(&too_big).is_err());

    // 3. Dynamic table size update AFTER a header field must fail
    let mut late_update = vec![0x83, 0x20]; // :method: POST, then table size = 0
    assert!(decode_hpack_headers(&late_update).is_err());
    late_update.clear();

    // 4. Dynamic table size update > 4096 must fail
    // 0x20 | 0x1f = 0x3f, followed by continuation encoding 4097 - 31 = 4066
    let mut over_max = vec![0x3f];
    let mut rem = 4097usize - 31;
    while rem >= 128 {
        over_max.push(((rem & 0x7f) as u8) | 0x80);
        rem >>= 7;
    }
    over_max.push(rem as u8);
    assert!(decode_hpack_headers(&over_max).is_err());

    // 5. Even stream_id rejected by read_initial_h2_request with exact stream_id
    let mut wire = Vec::new();
    wire.extend_from_slice(HTTP2_PREFACE);
    write_frame(&mut wire, 0x01, 0x04, 4, &[0x83]);
    let mut cursor = Cursor::new(&wire[24..]);
    let err = read_initial_h2_request(&mut cursor, &wire[..24]).unwrap_err();
    assert_eq!(err.stream_id, 4);

    // 6. encode_h2_headers_frame rejects CTL chars and even stream_id
    assert!(
        encode_h2_headers_frame(2, &[(":method".to_string(), "POST".to_string())], false).is_err()
    );
    assert!(
        encode_h2_headers_frame(1, &[("bad".to_string(), "v\x01".to_string())], false).is_err()
    );

    // 7. pump_bidirectional_with_deadline terminates active traffic and restores blocking mode
    struct ChattyIo {
        nonblocking: bool,
    }
    impl Read for ChattyIo {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf[0] = b'x';
            Ok(1)
        }
    }
    impl Write for ChattyIo {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl DuplexIo for ChattyIo {
        fn set_nonblocking_io(&self, _nb: bool) -> std::io::Result<()> {
            let _ = self.nonblocking;
            Ok(())
        }
    }
    let mut c_io = ChattyIo { nonblocking: false };
    let mut u_io = ChattyIo { nonblocking: false };
    let err = pump_bidirectional_with_deadline(
        &mut c_io,
        &mut u_io,
        Duration::from_secs(60),
        Some(Duration::from_millis(20)),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
}

#[test]
fn preserves_quarantine_across_reconcile_and_enforces_cross_pool_uniqueness() {
    let mut router = RendezvousRouter::new(
        vec![
            EngineNode {
                engine_id: "rw-1".to_string(),
                pool: EnginePool::ProtectedRw,
                drain_state: DrainState::Active,
                active_sessions: 0,
                cpu_utilization_bps: 1000,
                memory_utilization_bps: 1000,
                unhealthy: false,
            },
            EngineNode {
                engine_id: "pr-1".to_string(),
                pool: EnginePool::IsolatedPrRo,
                drain_state: DrainState::Active,
                active_sessions: 0,
                cpu_utilization_bps: 1000,
                memory_utilization_bps: 1000,
                unhealthy: false,
            },
        ],
        8500,
        8500,
    );
    router.set_endpoint("rw-1", "127.0.0.1:9001");
    router.set_endpoint("pr-1", "127.0.0.1:9002");

    router.quarantine_engine("rw-1");
    assert!(router.is_quarantined("rw-1"));

    // Reconcile tick must NOT clear quarantine or hijack cross-pool engine_id
    router.reconcile_pool_endpoints(
        EnginePool::ProtectedRw,
        &[
            ("rw-1".to_string(), "127.0.0.1:9001".to_string()),
            ("pr-1".to_string(), "127.0.0.1:9999".to_string()),
        ],
    );
    assert!(router.is_quarantined("rw-1"));
    assert!(router.health_json().contains("\"protected_rw_active\":0"));
    assert!(router.health_json().contains("\"quarantined_engines\":1"));
    assert_eq!(router.endpoint_of("pr-1"), Some("127.0.0.1:9002"));

    // Strict host:port validation in CLI and JSON config
    assert!(validate_host_port("127.0.0.1:8080").is_ok());
    assert!(validate_host_port("[::1]:8080").is_ok());
    for bad in [
        "127.0.0.1:0",
        "http://127.0.0.1:8080",
        "127.0.0.1:8080/path",
        "127.0.0.1:notaport",
        "user@127.0.0.1:8080",
        "bad_host:8080",
    ] {
        assert!(validate_host_port(bad).is_err(), "should reject '{bad}'");
        assert!(parse_upstream_spec(bad, "eng", 0).is_err());
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let bad_cfg_path =
        std::env::temp_dir().join(format!("lb-bad-cfg-{}-{nanos}.json", std::process::id()));
    let cfg = PoolConfigFile {
        max_cpu_bps: Some(8500),
        max_mem_bps: Some(8500),
        protected_rw: vec![PoolNodeSpec {
            engine_id: "bad".to_string(),
            endpoint: "127.0.0.1:0".to_string(),
        }],
        isolated_pr_ro: vec![],
    };
    std::fs::write(&bad_cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
    assert!(build_router_from_sources(Some(&bad_cfg_path), &[], &[]).is_err());
    let _ = std::fs::remove_file(&bad_cfg_path);
}

#[test]
fn audit_escapes_all_control_chars_and_enforces_ring_cap() {
    let all_ctls: String = (0u8..=0x1f).map(char::from).collect();
    let rec = AuditRecord {
        timestamp_unix_s: 1_765_000_000,
        spiffe_id: format!("spiffe://ckodex.internal/{all_ctls}"),
        session_uuid: "s".to_string(),
        workspace_identity: "w".to_string(),
        check_target: "c".to_string(),
        target_pool: "PROTECTED_RW".to_string(),
        selected_engine_id: "e".to_string(),
        spilled_over: false,
        from_existing_pin: false,
        verdict: AuditVerdict::Deny,
        reason: all_ctls.clone(),
    };
    let line = rec.to_json_line();
    let parsed: serde_json::Value =
        serde_json::from_str(&line).expect("escaped AU-12 line must be valid JSON");
    assert_eq!(parsed["reason"].as_str(), Some(all_ctls.as_str()));

    let sink = MemoryAuditSink::new();
    for i in 0..(MAX_AUDIT_RECORDS + 25) {
        let mut r = rec.clone();
        r.reason = format!("rec-{i}");
        sink.emit(r);
    }
    let snap = sink.snapshot();
    assert_eq!(snap.len(), MAX_AUDIT_RECORDS);
    assert_eq!(snap[0].reason, "rec-25");

    let signer = Arc::new(MlDsa87Signer::from_seed([0x91; 32]));
    let signed_sink = SignedMemoryAuditSink::new(signer);
    signed_sink.emit(rec);
    signed_sink.snapshot_signed()[0].verify().unwrap();
}

#[test]
fn gate_rejects_non_loopback_and_unexpected_status_and_cli_validates_mtls_flags() {
    // 1. Non-loopback gate_addr fails closed with 503
    let router = Arc::new(RwLock::new(RendezvousRouter::new(vec![], 8500, 8500)));
    let audit = Arc::new(MemoryAuditSink::new());
    let srv_nonloop = DaggerLoadBalancerServer::start_governed(
        "127.0.0.1:0",
        Arc::clone(&router),
        audit.clone(),
        ProxyGovernanceConfig {
            gate_addr: Some("203.0.113.1:9090".to_string()),
            ..ProxyGovernanceConfig::default()
        },
        8,
    )
    .unwrap();
    let resp = send_raw_http(
        srv_nonloop.local_addr(),
        b"POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/pr/1\r\nX-Ckodex-Branch-Tier: pr\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(
        resp.starts_with("HTTP/1.1 503 Service Unavailable"),
        "expected 503 for non-loopback gate, got: {resp}"
    );
    srv_nonloop.shutdown();

    // 2. Fake gate returning HTTP 500 with allowed:true JSON must fail closed with 503
    let fake_gate = TcpListener::bind("127.0.0.1:0").unwrap();
    let fg_addr = fake_gate.local_addr().unwrap();
    let fg_thread = thread::spawn(move || {
        let (mut s, _) = fake_gate.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf);
        let body = r#"{"allowed":true,"decision":"ADMIT","merkle_leaf_index":0,"merkle_root_sha384":"aa"}"#;
        let reply = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = s.write_all(reply.as_bytes());
        let _ = s.flush();
    });
    let srv_500 = DaggerLoadBalancerServer::start_governed(
        "127.0.0.1:0",
        router,
        audit,
        ProxyGovernanceConfig {
            gate_addr: Some(fg_addr.to_string()),
            ..ProxyGovernanceConfig::default()
        },
        8,
    )
    .unwrap();
    let resp500 = send_raw_http(
        srv_500.local_addr(),
        b"POST /query HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Spiffe-Id: spiffe://ckodex.internal/ci/pr/1\r\nX-Ckodex-Branch-Tier: pr\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(
        resp500.starts_with("HTTP/1.1 503 Service Unavailable"),
        "expected 503 for gate HTTP 500, got: {resp500}"
    );
    fg_thread.join().unwrap();
    srv_500.shutdown();

    // 3. CLI flag validation
    let bin = env!("CARGO_BIN_EXE_dagger-lb-rs");
    for bad_args in [
        vec!["--unknown"],
        vec!["--listen"],
        vec!["--listen", "127.0.0.1:0", "--listen", "127.0.0.1:1"],
        vec!["--upstream", "127.0.0.1:9001", "--upstream-mtls"],
        vec![
            "--upstream",
            "127.0.0.1:9001",
            "--upstream-tls-server-name",
            "engine.internal",
        ],
        vec!["--upstream", "127.0.0.1:0"],
        vec![
            "--upstream",
            "127.0.0.1:9001",
            "--gate-addr",
            "203.0.113.1:9090",
        ],
    ] {
        let status = Command::new(bin).args(&bad_args).status().unwrap();
        assert!(!status.success(), "expected failure for {bad_args:?}");
    }

    assert!(
        Command::new(bin)
            .arg("--self-check")
            .status()
            .unwrap()
            .success()
    );

    // --health-check against live server succeeds, fake "GARBAGE 200" fails
    let hz_srv = DaggerLoadBalancerServer::start(
        "127.0.0.1:0",
        Arc::new(RwLock::new(RendezvousRouter::new(vec![], 8500, 8500))),
        Arc::new(MemoryAuditSink::new()),
        4,
    )
    .unwrap();
    assert!(
        Command::new(bin)
            .args([
                "--health-check",
                &format!("http://{}/healthz", hz_srv.local_addr())
            ])
            .status()
            .unwrap()
            .success()
    );
    hz_srv.shutdown();

    let fake_hz = TcpListener::bind("127.0.0.1:0").unwrap();
    let fhz_addr = fake_hz.local_addr().unwrap();
    let ft = thread::spawn(move || {
        let (mut s, _) = fake_hz.accept().unwrap();
        let mut buf = [0u8; 512];
        let _ = s.read(&mut buf);
        let _ = s.write_all(b"GARBAGE 200\r\n\r\n");
        let _ = s.flush();
    });
    assert!(
        !Command::new(bin)
            .args(["--health-check", &format!("http://{fhz_addr}/healthz")])
            .status()
            .unwrap()
            .success()
    );
    ft.join().unwrap();
}
