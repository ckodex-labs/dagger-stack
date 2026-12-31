use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ckodex_gate::CkodexGateServer;
use ckx_cas_proxy::{CasProxyConfig, CkxCasProxyServer};
use libdagger_adapters::{
    Cnsa2TlsAcceptor, Cnsa2TlsProfile, MlDsa87Signer, TlsServerConfigSpec, cnsa2_crypto_provider,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    PKCS_ECDSA_P384_SHA384, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

struct MockOciRegistry {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    writes: Arc<AtomicUsize>,
}

impl MockOciRegistry {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let blobs: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let writes_bg = Arc::clone(&writes);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let blobs_c = Arc::clone(&blobs);
                        let writes_c = Arc::clone(&writes_bg);
                        thread::spawn(move || {
                            handle_mock_oci(&mut stream, &blobs_c, &writes_c);
                        });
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
            stop,
            handle: Some(handle),
            writes,
        }
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_mock_oci(
    stream: &mut TcpStream,
    blobs: &Mutex<BTreeMap<String, Vec<u8>>>,
    writes: &AtomicUsize,
) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end;
    loop {
        let Ok(n) = stream.read(&mut buf) else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&raw[..head_end - 4]);
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let mut cl = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            cl = v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    let mut body = raw[head_end..].to_vec();
    while body.len() < cl {
        let Ok(n) = stream.read(&mut buf) else {
            return;
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(cl);

    let path = target.split('?').next().unwrap_or(target);
    if method == "GET" && path == "/v2/" {
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nDocker-Distribution-Api-Version: registry/2.0\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        );
    } else if method == "POST" && path.ends_with("/blobs/uploads/") {
        writes.fetch_add(1, Ordering::SeqCst);
        let loc = format!("{}upload-1", path);
        let resp = format!(
            "HTTP/1.1 202 Accepted\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(resp.as_bytes());
    } else if method == "PUT" && path.contains("/blobs/uploads/") {
        writes.fetch_add(1, Ordering::SeqCst);
        let digest = target
            .split("digest=")
            .nth(1)
            .unwrap_or("sha256:0000")
            .split('&')
            .next()
            .unwrap_or("sha256:0000");
        let base = path.split("/blobs/uploads/").next().unwrap_or("");
        let key = format!("{base}/blobs/{digest}");
        blobs.lock().unwrap().insert(key.clone(), body);
        let resp = format!(
            "HTTP/1.1 201 Created\r\nLocation: {key}\r\nDocker-Content-Digest: {digest}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(resp.as_bytes());
    } else if method == "PUT" && path.contains("/manifests/") {
        writes.fetch_add(1, Ordering::SeqCst);
        blobs.lock().unwrap().insert(path.to_string(), body);
        let _ = stream
            .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    } else if method == "GET" && path.contains("/referrers/") {
        let idx = r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.index.v1+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{idx}",
            idx.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    } else if method == "HEAD" {
        if let Some(data) = blobs.lock().unwrap().get(path) {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                data.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        } else {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    } else if method == "DELETE" {
        blobs.lock().unwrap().remove(path);
        let _ = stream
            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    } else if method == "GET" {
        if let Some(data) = blobs.lock().unwrap().get(path).cloned() {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                data.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(&data);
        } else {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    } else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    let _ = stream.flush();
}

struct P384MtlsCerts {
    ca_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    rw_cert_pem: Vec<u8>,
    rw_key_pem: Vec<u8>,
    pr_cert_pem: Vec<u8>,
    pr_key_pem: Vec<u8>,
}

fn generate_p384_spiffe_certs() -> P384MtlsCerts {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "CKODEX Test Root P-384");
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let make_leaf = |spiffe: &str, dns: &str, server: bool| -> (Vec<u8>, Vec<u8>) {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, dns);
        p.subject_alt_names = vec![
            SanType::DnsName(dns.try_into().unwrap()),
            SanType::URI(spiffe.try_into().unwrap()),
        ];
        p.extended_key_usages = if server {
            vec![ExtendedKeyUsagePurpose::ServerAuth]
        } else {
            vec![ExtendedKeyUsagePurpose::ClientAuth]
        };
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let cert = p.signed_by(&key, &ca_issuer).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    };

    let (server_cert_pem, server_key_pem) = make_leaf(
        "spiffe://ckodex.internal/services/ckx-cas-proxy",
        "localhost",
        true,
    );
    let (rw_cert_pem, rw_key_pem) = make_leaf(
        "spiffe://ckodex.internal/engines/protected-rw",
        "protected-rw.local",
        false,
    );
    let (pr_cert_pem, pr_key_pem) = make_leaf(
        "spiffe://ckodex.internal/engines/isolated-pr-ro",
        "isolated-pr-ro.local",
        false,
    );
    P384MtlsCerts {
        ca_pem: ca_cert.pem().into_bytes(),
        server_cert_pem,
        server_key_pem,
        rw_cert_pem,
        rw_key_pem,
        pr_cert_pem,
        pr_key_pem,
    }
}

fn mtls_call(
    addr: SocketAddr,
    ca_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
    raw_http: &[u8],
) -> String {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(client_cert_pem)
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_slice(client_key_pem).unwrap();
    let provider = cnsa2_crypto_provider(Cnsa2TlsProfile::TransitionalX509);
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let conn = ClientConnection::new(Arc::new(cfg), server_name).unwrap();
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut stream = StreamOwned::new(conn, tcp);
    stream.write_all(raw_http).unwrap();
    stream.flush().unwrap();
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out);
    String::from_utf8_lossy(&out).to_string()
}

#[test]
fn two_tier_cas_proxy_enforces_mtls_warm_reads_and_quarantines_writes() {
    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 32).unwrap();
    let registry = MockOciRegistry::start();
    let certs = generate_p384_spiffe_certs();

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ckx-cas-proxy-e2e-{ts}"));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_path = dir.join("ca.pem");
    let srv_cert_path = dir.join("srv.pem");
    let srv_key_path = dir.join("srv.key");
    std::fs::write(&ca_path, &certs.ca_pem).unwrap();
    std::fs::write(&srv_cert_path, &certs.server_cert_pem).unwrap();
    std::fs::write(&srv_key_path, &certs.server_key_pem).unwrap();

    let acceptor = Arc::new(
        Cnsa2TlsAcceptor::from_spec(&TlsServerConfigSpec {
            ca_path,
            cert_path: srv_cert_path,
            key_path: srv_key_path,
            profile: Cnsa2TlsProfile::TransitionalX509,
            require_client_auth: true,
        })
        .unwrap(),
    );

    let cfg = CasProxyConfig::new(registry.addr.to_string(), gate.local_addr().to_string());
    let proxy = CkxCasProxyServer::start_tls("127.0.0.1:0", cfg, acceptor).unwrap();
    let addr = proxy.local_addr();

    // 1. protected-rw uploads blob via POST + PUT ?digest=
    let post_resp = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.rw_cert_pem,
        &certs.rw_key_pem,
        b"POST /v2/ckodex-test/cas/blobs/uploads/ HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(post_resp.contains("202 Accepted"), "post={post_resp}");
    assert!(post_resp.contains("X-Ckodex-Gate-Receipt-Root:"));

    let payload = b"sovereign-cas-layer-bytes-v1";
    let digest = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let put_req = format!(
        "PUT /v2/ckodex-test/cas/blobs/uploads/upload-1?digest={digest} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        std::str::from_utf8(payload).unwrap()
    );
    let put_resp = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.rw_cert_pem,
        &certs.rw_key_pem,
        put_req.as_bytes(),
    );
    assert!(put_resp.contains("201 Created"), "put={put_resp}");
    assert_eq!(registry.writes.load(Ordering::SeqCst), 2);

    // 2. isolated-pr-ro warm HEAD + GET of verified protected-rw blob
    let head_req = format!(
        "HEAD /v2/ckodex-test/cas/blobs/{digest} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let head_resp = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.pr_cert_pem,
        &certs.pr_key_pem,
        head_req.as_bytes(),
    );
    assert!(head_resp.contains("200 OK"), "head={head_resp}");
    assert!(head_resp.contains("X-Ckodex-Cas-Mode: read-only"));

    let get_req = format!(
        "GET /v2/ckodex-test/cas/blobs/{digest} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let get_resp = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.pr_cert_pem,
        &certs.pr_key_pem,
        get_req.as_bytes(),
    );
    assert!(get_resp.contains("200 OK"), "get={get_resp}");
    assert!(get_resp.ends_with("sovereign-cas-layer-bytes-v1"));

    // 3. isolated-pr-ro write attempt -> 403 Forbidden + QUARANTINED; upstream writes unchanged!
    let pr_write = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.pr_cert_pem,
        &certs.pr_key_pem,
        b"POST /v2/ckodex-test/cas/blobs/uploads/ HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(pr_write.contains("403 Forbidden"), "pr_write={pr_write}");
    assert!(pr_write.contains("QUARANTINED"), "pr_write={pr_write}");
    assert_eq!(registry.writes.load(Ordering::SeqCst), 2);

    // 4. Stale policy epoch on isolated-pr-ro read -> 403 Forbidden + SAFE_HOLD
    let stale_get = format!(
        "GET /v2/ckodex-test/cas/blobs/{digest} HTTP/1.1\r\nHost: localhost\r\nX-Ckodex-Policy-Epoch: epoch-stale\r\nConnection: close\r\n\r\n"
    );
    let stale_resp = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.pr_cert_pem,
        &certs.pr_key_pem,
        stale_get.as_bytes(),
    );
    assert!(stale_resp.contains("403 Forbidden"), "stale={stale_resp}");
    assert!(stale_resp.contains("SAFE_HOLD"), "stale={stale_resp}");

    // 5. protected-rw invalidation blocks subsequent isolated-pr-ro read and emits gate receipt
    let inv_req = format!(
        "POST /admin/invalidate?key=/v2/ckodex-test/cas/blobs/{digest} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let inv_resp = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.rw_cert_pem,
        &certs.rw_key_pem,
        inv_req.as_bytes(),
    );
    assert!(inv_resp.contains("200 OK"), "inv={inv_resp}");
    assert!(
        inv_resp.contains("X-Ckodex-Gate-Receipt-Root:"),
        "inv missing receipt root={inv_resp}"
    );
    let after_inv = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.pr_cert_pem,
        &certs.pr_key_pem,
        get_req.as_bytes(),
    );
    assert!(after_inv.contains("403 Forbidden"), "after_inv={after_inv}");

    // 6. Spoofed X-Spiffe-Id header over isolated-pr-ro mTLS -> 403 Forbidden
    let spoof_req = format!(
        "GET /v2/ckodex-test/cas/blobs/{digest} HTTP/1.1\r\nHost: localhost\r\nX-Spiffe-Id: spiffe://ckodex.internal/engines/protected-rw\r\nConnection: close\r\n\r\n"
    );
    let spoof_resp = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.pr_cert_pem,
        &certs.pr_key_pem,
        spoof_req.as_bytes(),
    );
    assert!(spoof_resp.contains("403 Forbidden"), "spoof={spoof_resp}");
    assert!(spoof_resp.contains("QUARANTINED"), "spoof={spoof_resp}");

    proxy.shutdown();
    registry.shutdown();
    gate.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cas_proxy_fails_closed_on_unregistered_blob_read() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let trunc_addr = listener.local_addr().unwrap();
    drop(listener);

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ckx-cas-eof-{}-{ts}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let certs = generate_p384_spiffe_certs();
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("srv.pem");
    let key_path = dir.join("srv.key");
    std::fs::write(&ca_path, &certs.ca_pem).unwrap();
    std::fs::write(&cert_path, &certs.server_cert_pem).unwrap();
    std::fs::write(&key_path, &certs.server_key_pem).unwrap();

    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 16).unwrap();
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
    let cfg = CasProxyConfig::new(trunc_addr.to_string(), gate.local_addr().to_string());
    let proxy = CkxCasProxyServer::start_tls("127.0.0.1:0", cfg, acceptor).unwrap();

    let req = "GET /v2/ckodex-test/cas/blobs/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let resp = mtls_call(
        proxy.local_addr(),
        &certs.ca_pem,
        &certs.rw_cert_pem,
        &certs.rw_key_pem,
        req.as_bytes(),
    );
    assert!(
        resp.contains("403 Forbidden") && resp.contains("CAS entry metadata missing"),
        "expected fail-closed 403 on unregistered blob read, got: {resp}"
    );

    proxy.shutdown();
    gate.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn e2e_oci11_referrers_read_allowed_for_pr_and_write_quarantined() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ckx-cas-referrers-{}-{ts}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let certs = generate_p384_spiffe_certs();
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("srv.pem");
    let key_path = dir.join("srv.key");
    std::fs::write(&ca_path, &certs.ca_pem).unwrap();
    std::fs::write(&cert_path, &certs.server_cert_pem).unwrap();
    std::fs::write(&key_path, &certs.server_key_pem).unwrap();

    let registry = MockOciRegistry::start();
    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 16).unwrap();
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
    let cfg = CasProxyConfig::new(registry.addr.to_string(), gate.local_addr().to_string());
    let proxy = CkxCasProxyServer::start_tls("127.0.0.1:0", cfg, acceptor).unwrap();
    let addr = proxy.local_addr();
    let digest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    // protected-rw can push referrer manifest
    let rw_put = format!(
        "PUT /v2/ckodex-test/cas/manifests/{digest} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let rw_resp = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.rw_cert_pem,
        &certs.rw_key_pem,
        rw_put.as_bytes(),
    );
    assert!(rw_resp.contains("201 Created"), "rw_put={rw_resp}");

    // isolated-pr-ro can read OCI 1.1 referrers index
    let pr_get = format!(
        "GET /v2/ckodex-test/cas/referrers/{digest}?artifactType=application%2Fvnd.cyclonedx%2Bjson HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let pr_get_resp = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.pr_cert_pem,
        &certs.pr_key_pem,
        pr_get.as_bytes(),
    );
    assert!(pr_get_resp.contains("200 OK"), "pr_get={pr_get_resp}");
    assert!(
        pr_get_resp.contains("application/vnd.oci.image.index.v1+json"),
        "pr_get={pr_get_resp}"
    );

    // isolated-pr-ro write to manifests/referrers is quarantined with 403
    let pr_put_resp = mtls_call(
        addr,
        &certs.ca_pem,
        &certs.pr_cert_pem,
        &certs.pr_key_pem,
        rw_put.as_bytes(),
    );
    assert!(
        pr_put_resp.contains("403 Forbidden"),
        "pr_put={pr_put_resp}"
    );
    assert!(
        pr_put_resp.contains("poisoning_attempt"),
        "pr_put={pr_put_resp}"
    );

    proxy.shutdown();
    registry.shutdown();
    gate.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cas_proxy_delete_invalidates_and_rejects_bad_framing_and_spoofed_gate() {
    let registry = MockOciRegistry::start();
    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 16).unwrap();
    let cfg = CasProxyConfig::new(registry.addr.to_string(), gate.local_addr().to_string());
    let proxy = CkxCasProxyServer::start_loopback("127.0.0.1:0", cfg).unwrap();
    let addr = proxy.local_addr();

    let send = |raw: &str| -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    };

    let digest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let rw = "spiffe://ckodex.internal/engines/protected-rw";
    let pr = "spiffe://ckodex.internal/engines/isolated-pr-ro";

    // Upload valid manifest as protected-rw
    let put = format!(
        "PUT /v2/repo/manifests/{digest} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Spiffe-Id: {rw}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    assert!(send(&put).starts_with("HTTP/1.1 201 Created"));

    // DELETE 2xx must mark entry invalidated (never valid)
    let del = format!(
        "DELETE /v2/repo/manifests/{digest} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Spiffe-Id: {rw}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    assert!(send(&del).starts_with("HTTP/1.1 202 Accepted"));

    let pr_get = format!(
        "GET /v2/repo/manifests/{digest} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Spiffe-Id: {pr}\r\nConnection: close\r\n\r\n"
    );
    let pr_resp = send(&pr_get);
    assert!(
        pr_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "got={pr_resp}"
    );
    assert!(
        pr_resp.contains("deleted"),
        "expected deleted reason, got={pr_resp}"
    );

    // Encoded traversal, invalid digest, duplicate security header, duplicate CL rejected with 400
    for bad in [
        format!(
            "GET /v2/repo/%2e%2e/blobs/{digest} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Spiffe-Id: {rw}\r\nConnection: close\r\n\r\n"
        ),
        format!(
            "GET /v2/repo/blobs/uploads/1?digest=sha256:short HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Spiffe-Id: {rw}\r\nConnection: close\r\n\r\n"
        ),
        format!(
            "POST /admin/invalidate?key=/v2/repo%2fblobs HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Spiffe-Id: {rw}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
        format!(
            "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Spiffe-Id: {rw}\r\nX-Spiffe-Id: {pr}\r\nConnection: close\r\n\r\n"
        ),
        format!(
            "POST /v2/repo/blobs/uploads/ HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Spiffe-Id: {rw}\r\nContent-Length: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    ] {
        let resp = send(&bad);
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for {bad:?}, got={resp}"
        );
    }

    proxy.shutdown();
    gate.shutdown();

    // Fake gate returning "HTTP/1.1 500 error 200" must fail closed with 503
    let fake_gate = TcpListener::bind("127.0.0.1:0").unwrap();
    let fake_gate_addr = fake_gate.local_addr().unwrap();
    let gt = thread::spawn(move || {
        if let Ok((mut s, _)) = fake_gate.accept() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let body = r#"{"allowed":true,"poisoning_attempt":false,"mode":"read-write","denial_reasons":[],"merkle_root_sha384":"aa"}"#;
            let resp = format!(
                "HTTP/1.1 500 error 200\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let bad_gate_cfg = CasProxyConfig::new(registry.addr.to_string(), fake_gate_addr.to_string());
    let proxy2 = CkxCasProxyServer::start_loopback("127.0.0.1:0", bad_gate_cfg).unwrap();
    let mut s = TcpStream::connect(proxy2.local_addr()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let inv = format!(
        "POST /admin/invalidate?key=/v2/repo/manifests/{digest} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Spiffe-Id: {rw}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    s.write_all(inv.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    assert!(
        out.starts_with("HTTP/1.1 503 Service Unavailable"),
        "got={out}"
    );
    proxy2.shutdown();
    let _ = gt.join();

    // Fake upstream returning duplicate Content-Length must fail closed with 502
    let fake_up = TcpListener::bind("127.0.0.1:0").unwrap();
    let fake_up_addr = fake_up.local_addr().unwrap();
    let ut = thread::spawn(move || {
        if let Ok((mut s, _)) = fake_up.accept() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
        }
    });
    let signer2 = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate2 = CkodexGateServer::start("127.0.0.1:0", signer2, 16).unwrap();
    let bad_up_cfg = CasProxyConfig::new(fake_up_addr.to_string(), gate2.local_addr().to_string());
    let proxy3 = CkxCasProxyServer::start_loopback("127.0.0.1:0", bad_up_cfg).unwrap();
    let mut s3 = TcpStream::connect(proxy3.local_addr()).unwrap();
    s3.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let put3 = format!(
        "PUT /v2/repo/manifests/{digest} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Spiffe-Id: {rw}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    s3.write_all(put3.as_bytes()).unwrap();
    let mut out3 = String::new();
    let _ = s3.read_to_string(&mut out3);
    assert!(out3.starts_with("HTTP/1.1 502 Bad Gateway"), "got={out3}");
    proxy3.shutdown();
    gate2.shutdown();
    let _ = ut.join();

    registry.shutdown();
}
