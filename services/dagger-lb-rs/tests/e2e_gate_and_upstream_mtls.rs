#![forbid(unsafe_code)]

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ckodex_gate::CkodexGateServer;
use dagger_lb_rs::audit::{AuditVerdict, SignedMemoryAuditSink};
use dagger_lb_rs::proxy::{
    DaggerLoadBalancerServer, ProxyGovernanceConfig, UpstreamTlsSpec, UpstreamTransport,
};
use dagger_lb_rs::{DrainState, EngineNode, EnginePool, RendezvousRouter};
use libdagger_adapters::{
    Cnsa2TlsAcceptor, Cnsa2TlsProfile, MlDsa87Signer, TlsEngineConfig, TlsServerConfigSpec,
    TlsSessionClient,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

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

struct MtlsMockEngine {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MtlsMockEngine {
    fn start(
        engine_id: &'static str,
        ca_path: PathBuf,
        cert_path: PathBuf,
        key_path: PathBuf,
    ) -> Self {
        let acceptor = Arc::new(
            Cnsa2TlsAcceptor::from_spec(&TlsServerConfigSpec {
                ca_path,
                cert_path,
                key_path,
                profile: Cnsa2TlsProfile::TransitionalX509,
                require_client_auth: true,
            })
            .expect("upstream mock engine TLS acceptor"),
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
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                        let Ok(mut tls_stream) = acceptor.accept(stream) else {
                            continue;
                        };
                        let peer_spiffe = tls_stream.peer_spiffe_id().unwrap_or("none").to_string();
                        let raw = read_full_http_request(&mut tls_stream);
                        let gate_root = raw
                            .lines()
                            .find(|l| {
                                l.to_ascii_lowercase()
                                    .starts_with("x-ckodex-gate-receipt-root:")
                            })
                            .and_then(|l| l.split_once(':'))
                            .map(|(_, v)| v.trim())
                            .unwrap_or("none");
                        hits_bg.fetch_add(1, Ordering::SeqCst);
                        let body = format!(
                            "{{\"engine\":\"{engine_id}\",\"lb_spiffe\":\"{peer_spiffe}\",\"gate_root\":\"{gate_root}\"}}"
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls_stream.write_all(resp.as_bytes());
                        let _ = tls_stream.flush();
                        tls_stream.close_gracefully();
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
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

impl Drop for MtlsMockEngine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn write_file(dir: &std::path::Path, name: &str, contents: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, contents).unwrap();
    p
}

fn issue_svid(
    dir: &std::path::Path,
    tag: &str,
    san_uri: &str,
    dns: Vec<String>,
    issuer: &Issuer<'static, KeyPair>,
) -> (PathBuf, PathBuf) {
    let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut params = CertificateParams::new(dns).unwrap();
    params
        .subject_alt_names
        .push(rcgen::SanType::URI(san_uri.try_into().unwrap()));
    let cert = params.signed_by(&kp, issuer).unwrap();
    (
        write_file(dir, &format!("{tag}.pem"), &cert.pem()),
        write_file(dir, &format!("{tag}.key"), &kp.serialize_pem()),
    )
}

struct GateMtlsPki {
    dir: PathBuf,
    ca_path: PathBuf,
    lb_cert_path: PathBuf,
    lb_key_path: PathBuf,
    client_cert_path: PathBuf,
    client_key_path: PathBuf,
    engine_cert_path: PathBuf,
    engine_key_path: PathBuf,
    rogue_cert_path: PathBuf,
    rogue_key_path: PathBuf,
}

impl Drop for GateMtlsPki {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn setup_pki() -> GateMtlsPki {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "dagger-lb-gate-mtls-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let sig = &rcgen::PKCS_ECDSA_P384_SHA384;
    let ca_kp = KeyPair::generate_for(sig).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "CKODEX Enclave CA");
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_issuer = Issuer::new(ca_params, ca_kp);
    let ca_path = write_file(&dir, "ca.pem", &ca_cert.pem());

    let (lb_cert_path, lb_key_path) = issue_svid(
        &dir,
        "lb",
        "spiffe://ckodex.internal/services/dagger-lb",
        vec!["localhost".to_string()],
        &ca_issuer,
    );
    let (client_cert_path, client_key_path) = issue_svid(
        &dir,
        "client",
        "spiffe://ckodex.internal/ci/protected/main",
        Vec::new(),
        &ca_issuer,
    );
    let (engine_cert_path, engine_key_path) = issue_svid(
        &dir,
        "engine",
        "spiffe://ckodex.internal/engines/protected-rw",
        vec!["dagger-engine.dagger-system.svc".to_string()],
        &ca_issuer,
    );

    // Separate untrusted CA for upstream negative test
    let rogue_kp = KeyPair::generate_for(sig).unwrap();
    let mut rogue_ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    rogue_ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let rogue_issuer = Issuer::new(rogue_ca, rogue_kp);
    let (rogue_cert_path, rogue_key_path) = issue_svid(
        &dir,
        "rogue-engine",
        "spiffe://ckodex.internal/engines/protected-rw",
        vec!["dagger-engine.dagger-system.svc".to_string()],
        &rogue_issuer,
    );

    GateMtlsPki {
        dir,
        ca_path,
        lb_cert_path,
        lb_key_path,
        client_cert_path,
        client_key_path,
        engine_cert_path,
        engine_key_path,
        rogue_cert_path,
        rogue_key_path,
    }
}

fn send_mtls_request(
    lb_addr: SocketAddr,
    ca_path: &std::path::Path,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    extra_headers: &[(&str, &str)],
) -> String {
    let client = TlsSessionClient {
        config: TlsEngineConfig {
            host_port: lb_addr.to_string(),
            server_name: "localhost".to_string(),
            path: "/query".to_string(),
            ca_path: Some(ca_path.to_path_buf()),
            cert_path: Some(cert_path.to_path_buf()),
            key_path: Some(key_path.to_path_buf()),
        },
        profile: Cnsa2TlsProfile::TransitionalX509,
        session_token: "tok".to_string().into(),
        timeout: Duration::from_secs(5),
    };
    let (mut stream, _) = client.connect_verified().unwrap();
    let body = r#"{"query":"{ version }"}"#;
    let mut req = format!(
        "POST /query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Docker-Expose-Session-Uuid: sess-double-hop\r\nX-Ckodex-Workspace: org/dagger-stack\r\nX-Ckodex-Check-Target: security-gate\r\nX-Ckodex-Branch-Tier: protected\r\nX-Ckodex-Policy-Epoch: epoch-2026-12\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("\r\n{body}"));
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out);
    String::from_utf8_lossy(&out).to_string()
}

fn gate_ledger_count(gate_addr: SocketAddr) -> usize {
    let mut s = TcpStream::connect_timeout(&gate_addr, Duration::from_secs(2)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(b"GET /v1/ledger/root HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    s.flush().unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (_, body) = raw.split_once("\r\n\r\n").unwrap();
    let val: serde_json::Value = serde_json::from_str(body).unwrap();
    val["receipt_count"].as_u64().unwrap() as usize
}

#[test]
fn double_hop_cnsa2_mtls_with_live_ckodex_gate_enforcement() {
    let pki = setup_pki();

    // Start live ckodex-gate sidecar
    let gate_signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", gate_signer, 64).unwrap();
    let gate_addr = gate.local_addr();

    // Start upstream mTLS Dagger Engine mock
    let engine = MtlsMockEngine::start(
        "engine-rw-01",
        pki.ca_path.clone(),
        pki.engine_cert_path.clone(),
        pki.engine_key_path.clone(),
    );

    let mut router = RendezvousRouter::new(
        vec![EngineNode {
            engine_id: "engine-rw-01".to_string(),
            pool: EnginePool::ProtectedRw,
            drain_state: DrainState::Active,
            active_sessions: 0,
            cpu_utilization_bps: 1000,
            memory_utilization_bps: 1000,
            unhealthy: false,
        }],
        8500,
        8500,
    );
    router.set_endpoint("engine-rw-01", engine.addr.to_string());
    let router = Arc::new(RwLock::new(router));

    let signer = Arc::new(MlDsa87Signer::from_seed([0x61; 32]));
    let audit = Arc::new(SignedMemoryAuditSink::new(signer));

    let acceptor = Arc::new(
        Cnsa2TlsAcceptor::from_spec(&TlsServerConfigSpec {
            ca_path: pki.ca_path.clone(),
            cert_path: pki.lb_cert_path.clone(),
            key_path: pki.lb_key_path.clone(),
            profile: Cnsa2TlsProfile::TransitionalX509,
            require_client_auth: true,
        })
        .unwrap(),
    );

    let lb = DaggerLoadBalancerServer::start_tls_governed(
        "127.0.0.1:0",
        acceptor,
        router.clone(),
        audit.clone(),
        ProxyGovernanceConfig {
            gate_addr: Some(gate_addr.to_string()),
            upstream: UpstreamTransport::Cnsa2Mtls(UpstreamTlsSpec {
                ca_path: pki.ca_path.clone(),
                cert_path: pki.lb_cert_path.clone(),
                key_path: pki.lb_key_path.clone(),
                profile: Cnsa2TlsProfile::TransitionalX509,
                server_name_override: Some("dagger-engine.dagger-system.svc".to_string()),
            }),
            ..ProxyGovernanceConfig::default()
        },
        64,
    )
    .unwrap();
    let lb_addr = lb.local_addr();

    // 1. Happy path: double-hop CNSA 2.0 mTLS + live gate admission with pinned @sha256: ref
    let ok_resp = send_mtls_request(
        lb_addr,
        &pki.ca_path,
        &pki.client_cert_path,
        &pki.client_key_path,
        &[(
            "X-Ckodex-Artifact-Ref",
            "registry.internal.corp/app@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6",
        )],
    );
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "resp: {ok_resp}");
    assert!(ok_resp.contains("X-Ckodex-Gate-Receipt-Root:"));
    assert!(ok_resp.contains("X-Ckodex-Selected-Engine: engine-rw-01"));
    assert!(ok_resp.contains("\"lb_spiffe\":\"spiffe://ckodex.internal/services/dagger-lb\""));
    assert_eq!(engine.hits.load(Ordering::SeqCst), 1);
    assert_eq!(gate_ledger_count(gate_addr), 1);

    // 2. Mutable tag denied 403 by ckodex-gate before touching upstream engine
    let mut_resp = send_mtls_request(
        lb_addr,
        &pki.ca_path,
        &pki.client_cert_path,
        &pki.client_key_path,
        &[("X-Ckodex-Artifact-Ref", "registry.internal.corp/app:latest")],
    );
    assert!(
        mut_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "resp: {mut_resp}"
    );
    assert_eq!(engine.hits.load(Ordering::SeqCst), 1);
    assert_eq!(gate_ledger_count(gate_addr), 2);

    // 3. Anti-invariant violation denied 403 by ckodex-gate before touching upstream engine
    let anti_resp = send_mtls_request(
        lb_addr,
        &pki.ca_path,
        &pki.client_cert_path,
        &pki.client_key_path,
        &[("X-Ckodex-Anti-Violations", "EXECUTING+LEASE_REVOKED")],
    );
    assert!(
        anti_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "resp: {anti_resp}"
    );
    assert_eq!(engine.hits.load(Ordering::SeqCst), 1);
    assert_eq!(gate_ledger_count(gate_addr), 3);

    // 4. Rogue upstream cert (signed by wrong CA) must fail closed with 502 Bad Gateway
    let rogue_engine = MtlsMockEngine::start(
        "engine-rogue",
        pki.ca_path.clone(),
        pki.rogue_cert_path.clone(),
        pki.rogue_key_path.clone(),
    );
    router
        .write()
        .unwrap()
        .set_endpoint("engine-rw-01", rogue_engine.addr.to_string());
    let rogue_resp = send_mtls_request(
        lb_addr,
        &pki.ca_path,
        &pki.client_cert_path,
        &pki.client_key_path,
        &[],
    );
    assert!(
        rogue_resp.starts_with("HTTP/1.1 502 Bad Gateway"),
        "resp: {rogue_resp}"
    );
    assert_eq!(rogue_engine.hits.load(Ordering::SeqCst), 0);

    // 5. Unreachable ckodex-gate fails closed with 503 Service Unavailable
    gate.shutdown();
    let nogate_resp = send_mtls_request(
        lb_addr,
        &pki.ca_path,
        &pki.client_cert_path,
        &pki.client_key_path,
        &[],
    );
    assert!(
        nogate_resp.starts_with("HTTP/1.1 503 Service Unavailable"),
        "resp: {nogate_resp}"
    );

    let recs = audit.snapshot_signed();
    assert!(recs.iter().any(|r| r.record.verdict == AuditVerdict::Allow));
    assert!(
        recs.iter()
            .filter(|r| r.record.verdict == AuditVerdict::Deny)
            .count()
            >= 4
    );

    lb.shutdown();
}
