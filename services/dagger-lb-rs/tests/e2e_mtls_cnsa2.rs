#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use dagger_lb_rs::audit::{AuditVerdict, SignedMemoryAuditSink};
use dagger_lb_rs::proxy::DaggerLoadBalancerServer;
use dagger_lb_rs::{DrainState, EngineNode, EnginePool, RendezvousRouter};
use libdagger_adapters::{
    Cnsa2TlsAcceptor, Cnsa2TlsProfile, MlDsa87Signer, TlsServerConfigSpec, TlsSessionClient,
    cnsa2_crypto_provider,
};
use libdagger_domain::verify_merkle_inclusion_proof;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore,
    StreamOwned,
};

fn read_full_http_request<R: Read>(stream: &mut R) -> String {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return String::from_utf8_lossy(&raw).into_owned(),
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end - 4]).into_owned();
    let content_len = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
        .and_then(|l| l.split_once(':'))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while raw.len().saturating_sub(head_end) < content_len {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

struct MockEngine {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockEngine {
    fn start(engine_id: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
                        let raw = read_full_http_request(&mut sock);
                        let cache_mode = raw
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("x-ckodex-cache-mode:"))
                            .and_then(|l| l.split_once(':'))
                            .map(|(_, v)| v.trim())
                            .unwrap_or("unknown");
                        let body = format!(
                            "{{\"engine\":\"{engine_id}\",\"cache_mode\":\"{cache_mode}\"}}"
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes());
                        let _ = sock.flush();
                        let _ = sock.shutdown(std::net::Shutdown::Write);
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
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockEngine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct TestPki {
    _dir: PathBuf,
    ca_path: PathBuf,
    ca_der: CertificateDer<'static>,
    srv_cert_path: PathBuf,
    srv_key_path: PathBuf,
    protected_cert_path: PathBuf,
    protected_key_path: PathBuf,
    pr_cert_path: PathBuf,
    pr_key_path: PathBuf,
    nosan_cert_path: PathBuf,
    nosan_key_path: PathBuf,
    p256_cert_der: CertificateDer<'static>,
    p256_key_der: Vec<u8>,
}

fn write_file(dir: &std::path::Path, name: &str, contents: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, contents).unwrap();
    p
}

fn issue_svid(
    dir: &std::path::Path,
    tag: &str,
    san_uri: Option<&str>,
    dns: Vec<String>,
    issuer: &Issuer<'static, KeyPair>,
    alg: &'static rcgen::SignatureAlgorithm,
) -> (PathBuf, PathBuf, CertificateDer<'static>, Vec<u8>) {
    let kp = KeyPair::generate_for(alg).unwrap();
    let mut params = CertificateParams::new(dns).unwrap();
    if let Some(uri) = san_uri {
        params.subject_alt_names.push(rcgen::SanType::URI(
            uri.try_into().expect("valid IA5String URI"),
        ));
    }
    let cert = params.signed_by(&kp, issuer).unwrap();
    let cert_p = write_file(dir, &format!("{tag}.pem"), &cert.pem());
    let key_p = write_file(dir, &format!("{tag}.key"), &kp.serialize_pem());
    (cert_p, key_p, cert.der().clone(), kp.serialize_der())
}

fn setup_pki() -> TestPki {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("dagger-lb-mtls-pki-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let sig = &rcgen::PKCS_ECDSA_P384_SHA384;
    let ca_kp = KeyPair::generate_for(sig).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "CKODEX Airgap Root CA");
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_issuer = Issuer::new(ca_params, ca_kp);
    let ca_path = write_file(&dir, "ca.pem", &ca_cert.pem());

    let (srv_cert_path, srv_key_path, _, _) = issue_svid(
        &dir,
        "lb-srv",
        Some("spiffe://ckodex.internal/service/dagger-lb"),
        vec!["localhost".to_string()],
        &ca_issuer,
        sig,
    );
    let (protected_cert_path, protected_key_path, _, _) = issue_svid(
        &dir,
        "protected-svid",
        Some("spiffe://ckodex.internal/ci/protected/main"),
        Vec::new(),
        &ca_issuer,
        sig,
    );
    let (pr_cert_path, pr_key_path, _, _) = issue_svid(
        &dir,
        "pr-svid",
        Some("spiffe://ckodex.internal/ci/pr/42"),
        Vec::new(),
        &ca_issuer,
        sig,
    );
    let (nosan_cert_path, nosan_key_path, _, _) = issue_svid(
        &dir,
        "nosan-svid",
        None,
        vec!["runner-nosan".to_string()],
        &ca_issuer,
        sig,
    );
    // Negative ECDSA P-256 leaf key signed by the CA (must be rejected by CNSA 2.0 verifier)
    let (_, _, p256_cert_der, p256_key_der) = issue_svid(
        &dir,
        "p256-neg",
        Some("spiffe://ckodex.internal/ci/pr/99"),
        Vec::new(),
        &ca_issuer,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    );

    TestPki {
        _dir: dir,
        ca_path,
        ca_der: ca_cert.der().clone(),
        srv_cert_path,
        srv_key_path,
        protected_cert_path,
        protected_key_path,
        pr_cert_path,
        pr_key_path,
        nosan_cert_path,
        nosan_key_path,
        p256_cert_der,
        p256_key_der,
    }
}

fn send_mtls_http(
    addr: SocketAddr,
    ca_path: &std::path::Path,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    path: &str,
    headers: &[(&str, &str)],
) -> (u16, String, libdagger_adapters::NegotiatedTlsInfo) {
    let uri = format!(
        "tls://{addr}?ca_path={}&cert_path={}&key_path={}&server_name=localhost",
        ca_path.display(),
        cert_path.display(),
        key_path.display()
    );
    let client =
        TlsSessionClient::from_uri(&uri, None, Cnsa2TlsProfile::TransitionalX509, "").unwrap();
    let (mut stream, info) = client.connect_verified().unwrap();

    let mut req = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Content-Length: 2\r\n\r\n{}");
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => resp.extend_from_slice(&buf[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::UnexpectedEof
                    && resp.windows(4).any(|w| w == b"\r\n\r\n") =>
            {
                break;
            }
            Err(e) => panic!("read mTLS response failed: {e}"),
        }
    }
    let resp_str = String::from_utf8(resp).unwrap();
    let status = resp_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_str, info)
}

#[test]
fn e2e_mtls_cnsa2_svid_anti_spoofing_signed_receipts_and_negative_rejections() {
    let pki = setup_pki();
    let rw1 = MockEngine::start("eng-rw-1");
    let pr1 = MockEngine::start("eng-pr-1");

    let mut router = RendezvousRouter::new(
        vec![
            EngineNode {
                engine_id: "eng-rw-1".to_string(),
                pool: EnginePool::ProtectedRw,
                drain_state: DrainState::Active,
                active_sessions: 0,
                cpu_utilization_bps: 1000,
                memory_utilization_bps: 1000,
                unhealthy: false,
            },
            EngineNode {
                engine_id: "eng-pr-1".to_string(),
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
    router.set_endpoint("eng-rw-1", rw1.addr.to_string());
    router.set_endpoint("eng-pr-1", pr1.addr.to_string());

    let acceptor = Arc::new(
        Cnsa2TlsAcceptor::from_spec(&TlsServerConfigSpec {
            ca_path: pki.ca_path.clone(),
            cert_path: pki.srv_cert_path.clone(),
            key_path: pki.srv_key_path.clone(),
            profile: Cnsa2TlsProfile::TransitionalX509,
            require_client_auth: true,
        })
        .unwrap(),
    );

    let signer = Arc::new(MlDsa87Signer::from_seed([0xA7; 32]));
    let audit = Arc::new(SignedMemoryAuditSink::new(signer));
    let lb = DaggerLoadBalancerServer::start_tls(
        "127.0.0.1:0",
        acceptor,
        Arc::new(RwLock::new(router)),
        audit.clone(),
        64,
    )
    .unwrap();
    let lb_addr = lb.local_addr();

    // 1. Protected SVID routes to ProtectedRw WITHOUT sending x-ckodex-spiffe-id header
    let (s1, b1, info1) = send_mtls_http(
        lb_addr,
        &pki.ca_path,
        &pki.protected_cert_path,
        &pki.protected_key_path,
        "/query",
        &[
            ("x-ckodex-branch-tier", "protected"),
            ("x-dagger-session-id", "sess-mtls-1"),
            ("x-ckodex-workspace", "repo/main"),
            ("x-ckodex-check-target", "build"),
            ("x-ckodex-policy-epoch", "epoch-v1"),
        ],
    );
    assert_eq!(s1, 200);
    assert_eq!(info1.protocol, ProtocolVersion::TLSv1_3);
    assert_eq!(info1.cipher_suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
    assert_eq!(info1.kx_group, NamedGroup::MLKEM1024);
    assert!(b1.contains("X-Ckodex-Pool: PROTECTED_RW"));
    assert!(b1.contains("X-Ckodex-Auth-Identity: spiffe://ckodex.internal/ci/protected/main"));
    let part_rw_v1 = b1
        .lines()
        .find(|l| l.starts_with("X-Ckodex-Cache-Partition:"))
        .expect("missing X-Ckodex-Cache-Partition header")
        .trim()
        .to_string();
    assert!(part_rw_v1.contains("-protected-rw-build-"));

    // 1b. PR SVID gets isolated-pr-ro partition & epoch rotation mutates key
    let (s1b, b1b, _) = send_mtls_http(
        lb_addr,
        &pki.ca_path,
        &pki.pr_cert_path,
        &pki.pr_key_path,
        "/query",
        &[
            ("x-ckodex-branch-tier", "pr"),
            ("x-dagger-session-id", "sess-mtls-pr"),
            ("x-ckodex-workspace", "repo/pr42"),
            ("x-ckodex-check-target", "build"),
            ("x-ckodex-policy-epoch", "epoch-v2"),
        ],
    );
    assert_eq!(s1b, 200);
    assert!(b1b.contains("X-Ckodex-Pool: ISOLATED_PR_RO"));
    let part_pr_v2 = b1b
        .lines()
        .find(|l| l.starts_with("X-Ckodex-Cache-Partition:"))
        .unwrap()
        .trim()
        .to_string();
    assert!(part_pr_v2.contains("-isolated-pr-ro-build-"));
    assert_ne!(part_rw_v1, part_pr_v2);

    // 1c. Path traversal check-target fails closed with 400 Bad Request
    let (s1c, b1c, _) = send_mtls_http(
        lb_addr,
        &pki.ca_path,
        &pki.pr_cert_path,
        &pki.pr_key_path,
        "/query",
        &[
            ("x-ckodex-branch-tier", "pr"),
            ("x-ckodex-check-target", "../escape"),
        ],
    );
    assert_eq!(s1c, 400);
    assert!(b1c.contains("invalid cache partition"));

    // 2. PR SVID requesting protected tier must be denied 403
    let (s2, b2, _) = send_mtls_http(
        lb_addr,
        &pki.ca_path,
        &pki.pr_cert_path,
        &pki.pr_key_path,
        "/query",
        &[("x-ckodex-branch-tier", "protected")],
    );
    assert_eq!(s2, 403);
    assert!(b2.contains("caller identity forbidden"));

    // 3. PR SVID spoofing protected x-ckodex-spiffe-id header must fail closed with 403
    let (s3, b3, _) = send_mtls_http(
        lb_addr,
        &pki.ca_path,
        &pki.pr_cert_path,
        &pki.pr_key_path,
        "/query",
        &[
            (
                "x-ckodex-spiffe-id",
                "spiffe://ckodex.internal/ci/protected/main",
            ),
            ("x-ckodex-branch-tier", "pr"),
        ],
    );
    assert_eq!(s3, 403);
    assert!(b3.contains("SPIFFE header mismatch"));

    // 4. Client cert with no spiffe:// SAN URI must be denied 403
    let (s4, b4, _) = send_mtls_http(
        lb_addr,
        &pki.ca_path,
        &pki.nosan_cert_path,
        &pki.nosan_key_path,
        "/query",
        &[("x-ckodex-branch-tier", "pr")],
    );
    assert_eq!(s4, 403);
    assert!(b4.contains("missing valid SPIFFE URI SAN"));

    // Verify all 6 ML-DSA-87 signed AU-12 audit records AND their RFC 9162 Merkle proofs!
    let records = audit.snapshot_signed();
    assert_eq!(records.len(), 6);
    assert_eq!(records[0].record.verdict, AuditVerdict::Allow);
    assert_eq!(
        records[0].record.spiffe_id,
        "spiffe://ckodex.internal/ci/protected/main"
    );
    assert_eq!(records[1].record.verdict, AuditVerdict::Allow);
    assert_eq!(records[2].record.verdict, AuditVerdict::Deny);
    assert_eq!(records[3].record.verdict, AuditVerdict::Deny);
    assert_eq!(records[4].record.verdict, AuditVerdict::Deny);
    assert_eq!(records[5].record.verdict, AuditVerdict::Deny);
    let current_root = audit.merkle_root_hex();
    for rec in &records {
        rec.verify().expect("ML-DSA-87 AU-12 signature must verify");
        let proof = audit.inclusion_proof(rec.merkle_index).unwrap();
        assert_eq!(proof.root_hex, current_root);
        verify_merkle_inclusion_proof(&rec.merkle_leaf_bytes(), &proof)
            .expect("RFC 9162 SHA-384 Merkle inclusion proof must verify");
    }

    // 5. Negative TLS rejections: TLS 1.2, X25519-only, P-256 leaf cert, and no-cert client
    let mut ca_store = RootCertStore::empty();
    ca_store.add(pki.ca_der.clone()).unwrap();

    // 5a. Raw TLS 1.2 ClientHello fails closed
    {
        let mut raw = TcpStream::connect(lb_addr).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let tls12_ch = [0x16u8, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x03];
        raw.write_all(&tls12_ch).unwrap();
        let mut buf = [0u8; 256];
        let n = raw.read(&mut buf).unwrap_or(0);
        // Either EOF or TLS Alert record (0x15), never ServerHello (0x16 .. 0x02)
        if n > 0 {
            assert_eq!(
                buf[0], 0x15,
                "TLS 1.2 ClientHello must trigger alert, not ServerHello"
            );
        }
    }

    // 5b. X25519-only client fails TLS 1.3 KEX negotiation
    {
        let x25519_provider = Arc::new(rustls::crypto::CryptoProvider {
            cipher_suites: vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
            ..rustls::crypto::aws_lc_rs::default_provider()
        });
        let cfg = ClientConfig::builder_with_provider(x25519_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(ca_store.clone())
            .with_no_client_auth();
        let sock = TcpStream::connect_timeout(&lb_addr, Duration::from_secs(2)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let conn = ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
            .unwrap();
        let mut ts = StreamOwned::new(conn, sock);
        assert!(ts.conn.complete_io(&mut ts.sock).is_err());
    }

    // 5c. P-256 client cert fails mTLS client-cert verification
    {
        let mut neg_provider = rustls::crypto::aws_lc_rs::default_provider();
        neg_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024];
        neg_provider.cipher_suites =
            vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
        let cfg = ClientConfig::builder_with_provider(Arc::new(neg_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(ca_store.clone())
            .with_client_auth_cert(
                vec![pki.p256_cert_der.clone()],
                PrivateKeyDer::Pkcs8(pki.p256_key_der.clone().into()),
            )
            .unwrap();
        let sock = TcpStream::connect_timeout(&lb_addr, Duration::from_secs(2)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let conn = ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
            .unwrap();
        let mut ts = StreamOwned::new(conn, sock);
        let _ = ts.conn.complete_io(&mut ts.sock);
        let _ = ts.write_all(b"POST /query HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let _ = ts.flush();
        let mut buf = [0u8; 64];
        assert!(ts.read(&mut buf).unwrap_or(0) == 0);
    }

    // 5d. Unauthenticated (no client cert) fails closed
    {
        let cfg = ClientConfig::builder_with_provider(Arc::new(cnsa2_crypto_provider(
            Cnsa2TlsProfile::TransitionalX509,
        )))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(ca_store)
        .with_no_client_auth();
        let sock = TcpStream::connect_timeout(&lb_addr, Duration::from_secs(2)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let conn = ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
            .unwrap();
        let mut ts = StreamOwned::new(conn, sock);
        let _ = ts.conn.complete_io(&mut ts.sock);
        let mut buf = [0u8; 64];
        assert!(ts.read(&mut buf).unwrap_or(0) == 0);
    }

    lb.shutdown();
}
