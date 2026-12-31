#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ckodex_gate::CkodexGateServer;
use dagger_lb_rs::audit::{AuditVerdict, SignedMemoryAuditSink};
use dagger_lb_rs::h2::{
    HTTP2_PREFACE, decode_hpack_headers, encode_hpack_literal_without_indexing,
};
use dagger_lb_rs::pool_config::{PoolConfigFile, PoolNodeSpec, build_router_from_sources};
use dagger_lb_rs::proxy::{
    DaggerLoadBalancerServer, ProxyGovernanceConfig, UpstreamTlsSpec, UpstreamTransport,
};
use dagger_lb_rs::{EnginePool, RendezvousRouter};
use libdagger_adapters::{
    Cnsa2TlsAcceptor, Cnsa2TlsProfile, MlDsa87Signer, TlsEngineConfig, TlsServerConfigSpec,
    TlsSessionClient,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};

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

struct H2EchoMtlsEngine {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl H2EchoMtlsEngine {
    fn start(ca_path: PathBuf, cert_path: PathBuf, key_path: PathBuf) -> Self {
        let acceptor = Arc::new(
            Cnsa2TlsAcceptor::from_spec(&TlsServerConfigSpec {
                ca_path,
                cert_path,
                key_path,
                profile: Cnsa2TlsProfile::TransitionalX509,
                require_client_auth: true,
            })
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let Ok(mut tls) = acceptor.accept(tcp) else {
                            continue;
                        };
                        if tls.alpn_protocol() != Some(b"h2") {
                            tls.close_gracefully();
                            continue;
                        }
                        let mut preface = [0u8; 24];
                        if tls.read_exact(&mut preface).is_err() || &preface != HTTP2_PREFACE {
                            continue;
                        }
                        hits_bg.fetch_add(1, Ordering::SeqCst);
                        // Send server SETTINGS
                        write_frame(&mut tls, 0x04, 0x00, 0, &[]);
                        // Read client SETTINGS + HEADERS
                        let mut seen_data = 0usize;
                        while let Ok((ftype, flags, sid, payload)) = read_frame(&mut tls) {
                            if ftype == 0x00 && sid == 1 {
                                seen_data += 1;
                                // Echo payload back as server DATA frame
                                let mut reply = b"echo:".to_vec();
                                reply.extend_from_slice(&payload);
                                write_frame(
                                    &mut tls,
                                    0x00,
                                    if (flags & 0x01) != 0 { 0x01 } else { 0x00 },
                                    1,
                                    &reply,
                                );
                                if (flags & 0x01) != 0 || seen_data >= 2 {
                                    break;
                                }
                            }
                        }
                        tls.close_gracefully();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            hits,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for H2EchoMtlsEngine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn issue_svid(
    dir: &std::path::Path,
    tag: &str,
    san_uri: &str,
    issuer: &Issuer<'static, KeyPair>,
) -> (PathBuf, PathBuf) {
    let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params
        .subject_alt_names
        .push(SanType::URI(san_uri.to_string().try_into().unwrap()));
    let cert = params.signed_by(&kp, issuer).unwrap();
    let cert_path = dir.join(format!("{tag}.pem"));
    let key_path = dir.join(format!("{tag}.key"));
    fs::write(&cert_path, cert.pem()).unwrap();
    fs::write(&key_path, kp.serialize_pem()).unwrap();
    (cert_path, key_path)
}

#[test]
fn h2_grpc_bidirectional_streaming_and_multi_pool_governance() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dagger-lb-h2-e2e-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let ca_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "CKODEX H2 Test CA");
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_path = dir.join("ca.pem");
    fs::write(&ca_path, ca_cert.pem()).unwrap();
    let issuer = Issuer::new(ca_params, ca_kp);

    let (lb_cert, lb_key) = issue_svid(
        &dir,
        "lb",
        "spiffe://ckodex.internal/services/dagger-lb",
        &issuer,
    );
    let (eng_cert, eng_key) = issue_svid(
        &dir,
        "eng",
        "spiffe://ckodex.internal/engines/protected-rw",
        &issuer,
    );
    let (prot_cert, prot_key) = issue_svid(
        &dir,
        "prot",
        "spiffe://ckodex.internal/ci/protected/main",
        &issuer,
    );
    let (pr_cert, pr_key) =
        issue_svid(&dir, "pr", "spiffe://ckodex.internal/ci/pr/runner", &issuer);

    let engine = H2EchoMtlsEngine::start(ca_path.clone(), eng_cert, eng_key);
    let gate_signer = Arc::new(MlDsa87Signer::from_seed([0x55; 32]));
    let gate = CkodexGateServer::start("127.0.0.1:0", gate_signer, 64).unwrap();

    let pool_cfg_path = dir.join("pools.json");
    let cfg = PoolConfigFile {
        max_cpu_bps: Some(8500),
        max_mem_bps: Some(8500),
        protected_rw: vec![PoolNodeSpec {
            engine_id: "engine-rw-01".to_string(),
            endpoint: engine.addr.to_string(),
        }],
        isolated_pr_ro: vec![PoolNodeSpec {
            engine_id: "engine-pr-01".to_string(),
            endpoint: engine.addr.to_string(),
        }],
    };
    fs::write(&pool_cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let router: Arc<RwLock<RendezvousRouter>> = Arc::new(RwLock::new(
        build_router_from_sources(Some(&pool_cfg_path), &[], &[]).unwrap(),
    ));
    router.write().unwrap().reconcile_pool_endpoints(
        EnginePool::ProtectedRw,
        &[("engine-rw-01".to_string(), engine.addr.to_string())],
    );

    let acceptor = Arc::new(
        Cnsa2TlsAcceptor::from_spec(&TlsServerConfigSpec {
            ca_path: ca_path.clone(),
            cert_path: lb_cert.clone(),
            key_path: lb_key.clone(),
            profile: Cnsa2TlsProfile::TransitionalX509,
            require_client_auth: true,
        })
        .unwrap(),
    );
    let audit = Arc::new(SignedMemoryAuditSink::new(Arc::new(
        MlDsa87Signer::from_seed([0x66; 32]),
    )));
    let lb = DaggerLoadBalancerServer::start_tls_governed(
        "127.0.0.1:0",
        acceptor,
        router,
        audit.clone(),
        ProxyGovernanceConfig {
            gate_addr: Some(gate.local_addr().to_string()),
            upstream: UpstreamTransport::Cnsa2Mtls(UpstreamTlsSpec {
                ca_path: ca_path.clone(),
                cert_path: lb_cert,
                key_path: lb_key,
                profile: Cnsa2TlsProfile::TransitionalX509,
                server_name_override: Some("localhost".to_string()),
            }),
            ..ProxyGovernanceConfig::default()
        },
        64,
    )
    .unwrap();

    // 1. Authorized protected workload streams two interleaved H2 DATA frames over double-hop CNSA2 mTLS (ALPN h2)
    let prot_client = TlsSessionClient {
        config: TlsEngineConfig {
            host_port: lb.local_addr().to_string(),
            server_name: "localhost".to_string(),
            path: "/moby.buildkit.v1.Control/Session".to_string(),
            ca_path: Some(ca_path.clone()),
            cert_path: Some(prot_cert),
            key_path: Some(prot_key),
        },
        profile: Cnsa2TlsProfile::TransitionalX509,
        session_token: String::new().into(),
        timeout: Duration::from_secs(5),
    };
    let (mut stream, _) = prot_client.connect_verified_with_alpn(&[b"h2"]).unwrap();
    assert_eq!(stream.conn.alpn_protocol(), Some(&b"h2"[..]));

    stream.write_all(HTTP2_PREFACE).unwrap();
    write_frame(&mut stream, 0x04, 0x00, 0, &[]);
    let mut hblock = Vec::new();
    encode_hpack_literal_without_indexing(&mut hblock, ":method", "POST");
    encode_hpack_literal_without_indexing(
        &mut hblock,
        ":path",
        "/moby.buildkit.v1.Control/Session",
    );
    encode_hpack_literal_without_indexing(&mut hblock, "content-type", "application/grpc");
    encode_hpack_literal_without_indexing(&mut hblock, "x-ckodex-branch-tier", "protected");
    encode_hpack_literal_without_indexing(&mut hblock, "x-docker-expose-session-uuid", "h2-sess-1");
    write_frame(&mut stream, 0x01, 0x04, 1, &hblock);
    stream.flush().unwrap();

    // Expect server SETTINGS
    let (ftype, _, _, _) = read_frame(&mut stream).unwrap();
    assert_eq!(ftype, 0x04);

    // Send frame 1 and receive echo 1 before sending frame 2 (proves full-duplex streaming!)
    write_frame(&mut stream, 0x00, 0x00, 1, b"chunk-1");
    let (f1, _, s1, p1) = read_frame(&mut stream).unwrap();
    assert_eq!((f1, s1), (0x00, 1));
    assert_eq!(p1, b"echo:chunk-1");

    write_frame(&mut stream, 0x00, 0x01, 1, b"chunk-2");
    let (f2, flags2, s2, p2) = read_frame(&mut stream).unwrap();
    assert_eq!((f2, s2, flags2), (0x00, 1, 0x01));
    assert_eq!(p2, b"echo:chunk-2");
    assert_eq!(engine.hits.load(Ordering::SeqCst), 1);
    drop(stream);

    // 2. Negative: PR workload requesting protected tier over H2 gets :status=403, grpc-status=7, GOAWAY, 0 extra upstream hits
    let pr_client = TlsSessionClient {
        config: TlsEngineConfig {
            host_port: lb.local_addr().to_string(),
            server_name: "localhost".to_string(),
            path: "/moby.buildkit.v1.Control/Session".to_string(),
            ca_path: Some(ca_path),
            cert_path: Some(pr_cert),
            key_path: Some(pr_key),
        },
        profile: Cnsa2TlsProfile::TransitionalX509,
        session_token: String::new().into(),
        timeout: Duration::from_secs(5),
    };
    let (mut bad_stream, _) = pr_client.connect_verified_with_alpn(&[b"h2"]).unwrap();
    bad_stream.write_all(HTTP2_PREFACE).unwrap();
    write_frame(&mut bad_stream, 0x04, 0x00, 0, &[]);
    write_frame(&mut bad_stream, 0x01, 0x04, 1, &hblock);
    bad_stream.flush().unwrap();

    let (sf, _, _, _) = read_frame(&mut bad_stream).unwrap();
    assert_eq!(sf, 0x04);
    let (hf, _, _, hpayload) = read_frame(&mut bad_stream).unwrap();
    assert_eq!(hf, 0x01);
    let resp_headers = decode_hpack_headers(&hpayload).unwrap();
    assert!(
        resp_headers
            .iter()
            .any(|(k, v)| k == ":status" && v == "403")
    );
    assert!(
        resp_headers
            .iter()
            .any(|(k, v)| k == "grpc-status" && v == "7")
    );
    let (gf, _, _, _) = read_frame(&mut bad_stream).unwrap();
    assert_eq!(gf, 0x07);
    assert_eq!(engine.hits.load(Ordering::SeqCst), 1);
    drop(bad_stream);

    let records = audit.snapshot_signed();
    assert!(records.iter().any(|r| r.record.verdict == AuditVerdict::Allow && r.record.reason == "routed-h2-grpc"));
    assert!(
        records
            .iter()
            .any(|r| r.record.verdict == AuditVerdict::Deny)
    );

    // Verify GET /healthz over mTLS reports both pool counts and POST /healthz is NOT bypassed
    let (mut hc_stream, _) = prot_client.connect_verified().unwrap();
    hc_stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    hc_stream.flush().unwrap();
    let mut hc_raw = String::new();
    let _ = hc_stream.read_to_string(&mut hc_raw);
    assert!(hc_raw.starts_with("HTTP/1.1 200 OK"), "healthz: {hc_raw}");
    assert!(
        hc_raw.contains("\"protected_rw_active\":1"),
        "healthz: {hc_raw}"
    );
    assert!(
        hc_raw.contains("\"isolated_pr_ro_active\":1"),
        "healthz: {hc_raw}"
    );

    let (mut hc_post, _) = prot_client.connect_verified().unwrap();
    hc_post
        .write_all(b"POST /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    hc_post.flush().unwrap();
    let mut hc_post_raw = String::new();
    let _ = hc_post.read_to_string(&mut hc_post_raw);
    assert!(
        !hc_post_raw.contains("\"protected_rw_active\""),
        "POST /healthz must not bypass route authz: {hc_post_raw}"
    );

    lb.shutdown();
    gate.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn h2_bidirectional_immediate_upstream_close_stress() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "dagger-lb-h2-stress-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let ca_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "CKODEX H2 Stress CA");
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_path = dir.join("ca.pem");
    fs::write(&ca_path, ca_cert.pem()).unwrap();
    let issuer = Issuer::new(ca_params, ca_kp);

    let (lb_cert, lb_key) = issue_svid(
        &dir,
        "lb",
        "spiffe://ckodex.internal/services/dagger-lb",
        &issuer,
    );
    let (eng_cert, eng_key) = issue_svid(
        &dir,
        "eng",
        "spiffe://ckodex.internal/engines/protected-rw",
        &issuer,
    );
    let (prot_cert, prot_key) = issue_svid(
        &dir,
        "prot",
        "spiffe://ckodex.internal/ci/protected/main",
        &issuer,
    );

    let engine = H2EchoMtlsEngine::start(ca_path.clone(), eng_cert, eng_key);
    let pool_cfg_path = dir.join("pools.json");
    let cfg = PoolConfigFile {
        max_cpu_bps: Some(8500),
        max_mem_bps: Some(8500),
        protected_rw: vec![PoolNodeSpec {
            engine_id: "engine-rw-01".to_string(),
            endpoint: engine.addr.to_string(),
        }],
        isolated_pr_ro: vec![],
    };
    fs::write(&pool_cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let router: Arc<RwLock<RendezvousRouter>> = Arc::new(RwLock::new(
        build_router_from_sources(Some(&pool_cfg_path), &[], &[]).unwrap(),
    ));
    router.write().unwrap().reconcile_pool_endpoints(
        EnginePool::ProtectedRw,
        &[("engine-rw-01".to_string(), engine.addr.to_string())],
    );

    let acceptor = Arc::new(
        Cnsa2TlsAcceptor::from_spec(&TlsServerConfigSpec {
            ca_path: ca_path.clone(),
            cert_path: lb_cert.clone(),
            key_path: lb_key.clone(),
            profile: Cnsa2TlsProfile::TransitionalX509,
            require_client_auth: true,
        })
        .unwrap(),
    );
    let audit = Arc::new(SignedMemoryAuditSink::new(Arc::new(
        MlDsa87Signer::from_seed([0x77; 32]),
    )));
    let lb = DaggerLoadBalancerServer::start_tls_governed(
        "127.0.0.1:0",
        acceptor,
        router,
        audit,
        ProxyGovernanceConfig {
            gate_addr: None,
            upstream: UpstreamTransport::Cnsa2Mtls(UpstreamTlsSpec {
                ca_path: ca_path.clone(),
                cert_path: lb_cert,
                key_path: lb_key,
                profile: Cnsa2TlsProfile::TransitionalX509,
                server_name_override: Some("localhost".to_string()),
            }),
            ..ProxyGovernanceConfig::default()
        },
        64,
    )
    .unwrap();

    let prot_client = TlsSessionClient {
        config: TlsEngineConfig {
            host_port: lb.local_addr().to_string(),
            server_name: "localhost".to_string(),
            path: "/moby.buildkit.v1.Control/Session".to_string(),
            ca_path: Some(ca_path),
            cert_path: Some(prot_cert),
            key_path: Some(prot_key),
        },
        profile: Cnsa2TlsProfile::TransitionalX509,
        session_token: String::new().into(),
        timeout: Duration::from_secs(5),
    };

    for i in 0..20usize {
        let (mut stream, _) = prot_client.connect_verified_with_alpn(&[b"h2"]).unwrap();
        stream.write_all(HTTP2_PREFACE).unwrap();
        write_frame(&mut stream, 0x04, 0x00, 0, &[]);
        let mut hblock = Vec::new();
        encode_hpack_literal_without_indexing(&mut hblock, ":method", "POST");
        encode_hpack_literal_without_indexing(
            &mut hblock,
            ":path",
            "/moby.buildkit.v1.Control/Session",
        );
        encode_hpack_literal_without_indexing(&mut hblock, "content-type", "application/grpc");
        encode_hpack_literal_without_indexing(&mut hblock, "x-ckodex-branch-tier", "protected");
        encode_hpack_literal_without_indexing(
            &mut hblock,
            "x-docker-expose-session-uuid",
            &format!("h2-stress-{i}"),
        );
        write_frame(&mut stream, 0x01, 0x04, 1, &hblock);
        stream.flush().unwrap();

        let (ftype, _, _, _) = read_frame(&mut stream).unwrap();
        assert_eq!(ftype, 0x04, "iter {i}");
        write_frame(&mut stream, 0x00, 0x00, 1, b"chunk-1");
        let (f1, _, s1, p1) = read_frame(&mut stream).unwrap();
        assert_eq!(
            (f1, s1, p1.as_slice()),
            (0x00, 1, b"echo:chunk-1".as_slice()),
            "iter {i}"
        );
        write_frame(&mut stream, 0x00, 0x01, 1, b"chunk-2");
        let (f2, flags2, s2, p2) = read_frame(&mut stream).unwrap();
        assert_eq!(
            (f2, s2, flags2, p2.as_slice()),
            (0x00, 1, 0x01, b"echo:chunk-2".as_slice()),
            "iter {i}"
        );
        drop(stream);
    }
    assert_eq!(engine.hits.load(Ordering::SeqCst), 20);
    lb.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
