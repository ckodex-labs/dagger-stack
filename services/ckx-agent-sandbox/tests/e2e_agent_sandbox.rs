use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use ckodex_gate::{
    AttenuateLeaseHttpRequest, AttenuateLeaseHttpResponse, CkodexGateServer, server::LeaseSpecDto,
};
use ckx_agent_sandbox::{
    CkxAgentSandboxServer, DeterministicMockBackend, SandboxServerConfig,
    build_dagger_sandbox_graphql, parse_dagger_sandbox_response,
};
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

struct P384Certs {
    ca_pem: Vec<u8>,
    srv_cert: Vec<u8>,
    srv_key: Vec<u8>,
    agent_cert: Vec<u8>,
    agent_key: Vec<u8>,
}

fn generate_certs() -> P384Certs {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "CKODEX Sandbox Test Root P-384");
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let make = |spiffe: &str, dns: &str, server: bool| {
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
        let cert = p.signed_by(&key, &issuer).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    };

    let (srv_cert, srv_key) = make(
        "spiffe://ckodex.internal/services/ckx-agent-sandbox",
        "localhost",
        true,
    );
    let (agent_cert, agent_key) = make(
        "spiffe://ckodex.internal/agents/coder",
        "agent-coder.local",
        false,
    );
    P384Certs {
        ca_pem: ca_cert.pem().into_bytes(),
        srv_cert,
        srv_key,
        agent_cert,
        agent_key,
    }
}

fn gate_http(addr: SocketAddr, path: &str, body: &str) -> String {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tcp.write_all(req.as_bytes()).unwrap();
    tcp.flush().unwrap();
    let mut out = String::new();
    let _ = tcp.read_to_string(&mut out);
    out
}

fn mtls_json(
    addr: SocketAddr,
    certs: &P384Certs,
    method: &str,
    path: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&certs.ca_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&certs.agent_cert)
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_slice(&certs.agent_key).unwrap();
    let provider = cnsa2_crypto_provider(Cnsa2TlsProfile::TransitionalX509);
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .unwrap();
    let conn =
        ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut tls = StreamOwned::new(conn, tcp);

    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    tls.write_all(head.as_bytes()).unwrap();
    if !body.is_empty() {
        tls.write_all(body.as_bytes()).unwrap();
    }
    tls.flush().unwrap();

    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_part = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body_part)
}

#[test]
fn dagger_graphql_builder_and_parser_enforce_zero_dind_and_root_drop() {
    let q_init = build_dagger_sandbox_graphql(
        "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6",
        None,
        &["cargo".to_string(), "--version".to_string()],
        "/workspace",
    );
    assert!(q_init.contains("disableDaggerInDagger: true"));
    assert!(q_init.contains("insecureRootCapabilities: false"));
    assert!(q_init.contains("expect: ANY"));
    assert!(q_init.contains("container { from(address:"));

    let resp_init = r#"{"data":{"container":{"from":{"withWorkdir":{"withExec":{"id":"cid-abc","stdout":"cargo 1.98\n","stderr":"","exitCode":0}}}}}}"#;
    let parsed_init = parse_dagger_sandbox_response(resp_init, false, 1024).unwrap();
    assert_eq!(parsed_init.container_id, "cid-abc");
    assert_eq!(parsed_init.exit_code, 0);

    let q_next = build_dagger_sandbox_graphql(
        "unused",
        Some("cid-abc"),
        &["cargo".to_string(), "check".to_string()],
        "/workspace",
    );
    assert!(q_next.contains("node(id: \"cid-abc\")"));
    assert!(q_next.contains("... on Container"));

    let resp_next = r#"{"data":{"node":{"withWorkdir":{"withExec":{"id":"cid-def","stdout":"ok","stderr":"","exitCode":0}}}}}"#;
    let parsed_next = parse_dagger_sandbox_response(resp_next, true, 1024).unwrap();
    assert_eq!(parsed_next.container_id, "cid-def");

    // Output budget exceeded
    assert!(parse_dagger_sandbox_response(resp_init, false, 2).is_err());
}

#[test]
fn agent_sandbox_mtls_branch_rewind_and_breakout_quarantine() {
    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 32).unwrap();
    let backend = Arc::new(DeterministicMockBackend::new());
    let certs = generate_certs();

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ckx-agent-sandbox-e2e-{ts}"));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("srv.pem");
    let key_path = dir.join("srv.key");
    std::fs::write(&ca_path, &certs.ca_pem).unwrap();
    std::fs::write(&cert_path, &certs.srv_cert).unwrap();
    std::fs::write(&key_path, &certs.srv_key).unwrap();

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

    let cfg = SandboxServerConfig::new(gate.local_addr().to_string());
    let srv = CkxAgentSandboxServer::start_tls(
        "127.0.0.1:0",
        cfg,
        Arc::clone(&backend) as Arc<dyn ckx_agent_sandbox::SandboxExecBackend>,
        acceptor,
    )
    .unwrap();
    let addr = srv.local_addr();

    let mint = |pool: &str, subject: &str| -> serde_json::Value {
        let req = serde_json::to_string(&AttenuateLeaseHttpRequest {
            parent_lease: None,
            requested: LeaseSpecDto {
                lease_id: format!("l-{pool}"),
                issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
                subject_spiffe_id: subject.to_string(),
                allowed_pool: pool.to_string(),
                allowed_secret_schemes: vec![],
                allow_network: false,
                allowed_mounts: vec!["/workspace".to_string()],
                issued_at_unix_s: 100,
                expires_at_unix_s: 5000,
            },
            now_unix_s: 150,
        })
        .unwrap();
        let raw = gate_http(gate.local_addr(), "/v1/lease/attenuate", &req);
        let body = raw.split_once("\r\n\r\n").unwrap().1;
        let parsed: AttenuateLeaseHttpResponse = serde_json::from_str(body).unwrap();
        serde_json::to_value(parsed.lease.unwrap()).unwrap()
    };

    let sandbox_lease = mint("untrusted-sandbox", "spiffe://ckodex.internal/agents/coder");
    let rw_lease = mint(
        "protected-rw",
        "spiffe://ckodex.internal/engines/protected-rw",
    );
    let base_img = "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
    let policy = serde_json::json!({
        "allowed_base_images": [base_img],
        "allow_network": false,
        "forbid_dagger_in_dagger": true,
        "forbid_insecure_root_capabilities": true,
        "allowed_command_prefixes": ["cargo", "rustc"],
        "denied_command_patterns": ["curl", "sudo", "docker"],
        "writable_workspace_prefix": "/workspace",
        "budget": {
            "max_steps": 10,
            "max_wall_secs": 1800,
            "max_checkpoints": 32,
            "max_branches": 8,
            "max_output_bytes": 65536,
            "max_cpu_millicores": 2000,
            "max_memory_mib": 2048
        }
    });

    // 1. Reject protected-rw lease on agent session create
    let bad_sess = serde_json::json!({
        "session_id": "s-rw-denied",
        "base_image_ref": base_img,
        "lease": rw_lease,
        "policy": policy,
        "now_unix_s": 150
    })
    .to_string();
    let (st, _) = mtls_json(addr, &certs, "POST", "/v1/sessions", &bad_sess, &[]);
    assert_eq!(st, 403);

    // 2. Create valid sandbox session -> 201 Created
    let ok_sess = serde_json::json!({
        "session_id": "s-coder-1",
        "base_image_ref": base_img,
        "lease": sandbox_lease,
        "policy": policy,
        "now_unix_s": 150
    })
    .to_string();
    let (st, body) = mtls_json(addr, &certs, "POST", "/v1/sessions", &ok_sess, &[]);
    assert_eq!(st, 201, "create={body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let genesis = created["genesis_checkpoint_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Execute valid command -> 200 OK, exec_count = 1
    let exec_ok = serde_json::json!({
        "argv": ["cargo", "--version"],
        "working_dir": "/workspace",
        "now_unix_s": 200
    })
    .to_string();
    let (st, body) = mtls_json(
        addr,
        &certs,
        "POST",
        "/v1/sessions/s-coder-1/exec",
        &exec_ok,
        &[],
    );
    assert_eq!(st, 200, "exec={body}");
    assert_eq!(backend.exec_count(), 1);
    let e1: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(e1["gate_signature_hex"].as_str().unwrap().len() > 32);

    // 4. Fork speculative-a, exec (count = 2), rewind to genesis, fork speculative-b, exec (count = 3)
    let (st, _) = mtls_json(
        addr,
        &certs,
        "POST",
        "/v1/sessions/s-coder-1/branch",
        r#"{"branch_name":"speculative-a"}"#,
        &[],
    );
    assert_eq!(st, 200);
    let (st, _) = mtls_json(
        addr,
        &certs,
        "POST",
        "/v1/sessions/s-coder-1/exec",
        &exec_ok,
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(backend.exec_count(), 2);

    let rewind_body = serde_json::json!({ "checkpoint_id": genesis }).to_string();
    let (st, _) = mtls_json(
        addr,
        &certs,
        "POST",
        "/v1/sessions/s-coder-1/rewind",
        &rewind_body,
        &[],
    );
    assert_eq!(st, 200);

    let fork_b =
        serde_json::json!({ "branch_name": "speculative-b", "from_checkpoint_id": genesis })
            .to_string();
    let (st, _) = mtls_json(
        addr,
        &certs,
        "POST",
        "/v1/sessions/s-coder-1/branch",
        &fork_b,
        &[],
    );
    assert_eq!(st, 200);
    let exec_b = serde_json::json!({
        "argv": ["rustc", "--version"],
        "working_dir": "/workspace",
        "now_unix_s": 220
    })
    .to_string();
    let (st, _) = mtls_json(
        addr,
        &certs,
        "POST",
        "/v1/sessions/s-coder-1/exec",
        &exec_b,
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(backend.exec_count(), 3);

    // 5. Replay verifies full DAG integrity (4 checkpoints across 3 branches)
    let (st, replay_body) = mtls_json(
        addr,
        &certs,
        "GET",
        "/v1/sessions/s-coder-1/replay",
        "",
        &[],
    );
    assert_eq!(st, 200);
    let replay: serde_json::Value = serde_json::from_str(&replay_body).unwrap();
    assert_eq!(replay["dag_integrity_verified"], true);
    assert_eq!(replay["checkpoints"].as_array().unwrap().len(), 4);
    assert_eq!(replay["branches"].as_object().unwrap().len(), 3);

    // 6. Breakout attempt curl -> 403 QUARANTINED; backend NEVER invoked (count still 3!)
    let breakout = serde_json::json!({
        "argv": ["curl", "https://evil.example"],
        "working_dir": "/workspace",
        "now_unix_s": 230
    })
    .to_string();
    let (st, bbody) = mtls_json(
        addr,
        &certs,
        "POST",
        "/v1/sessions/s-coder-1/exec",
        &breakout,
        &[],
    );
    assert_eq!(st, 403, "breakout={bbody}");
    assert!(bbody.contains("QUARANTINED"));
    assert_eq!(backend.exec_count(), 3);

    // Subsequent benign step stays blocked while quarantined
    let (st, _) = mtls_json(
        addr,
        &certs,
        "POST",
        "/v1/sessions/s-coder-1/exec",
        &exec_ok,
        &[],
    );
    assert_eq!(st, 403);
    assert_eq!(backend.exec_count(), 3);

    // 7. Spoofed X-Spiffe-Id header over mTLS -> 403 QUARANTINED
    let (st, sbody) = mtls_json(
        addr,
        &certs,
        "GET",
        "/v1/sessions/s-coder-1/replay",
        "",
        &[(
            "X-Spiffe-Id",
            "spiffe://ckodex.internal/engines/protected-rw",
        )],
    );
    assert_eq!(st, 403, "spoof={sbody}");
    assert!(sbody.contains("QUARANTINED"));

    srv.shutdown();
    gate.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

fn plain_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    spiffe: &str,
) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(120)))
        .unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nX-Spiffe-Id: {spiffe}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tcp.write_all(head.as_bytes()).unwrap();
    if !body.is_empty() {
        tcp.write_all(body.as_bytes()).unwrap();
    }
    tcp.flush().unwrap();
    let mut raw = Vec::new();
    let _ = tcp.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_part = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body_part)
}

#[test]
#[ignore = "requires live Dagger v1.0.0 session (dagger api with-session)"]
fn live_dagger_sandbox_real_container_branch_rewind_and_quarantine() {
    let port = std::env::var("DAGGER_SESSION_PORT").expect("DAGGER_SESSION_PORT must be set");
    let token = std::env::var("DAGGER_SESSION_TOKEN").unwrap_or_default();
    let endpoint = format!("http://127.0.0.1:{port}");
    let base_img = std::env::var("LIVE_DAGGER_PINNED_IMAGE").unwrap_or_else(|_| {
        "debian@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747".to_string()
    });

    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 32).unwrap();
    let backend = Arc::new(ckx_agent_sandbox::DaggerGraphQlBackend::new(
        endpoint, token,
    ));
    let srv = CkxAgentSandboxServer::start_loopback(
        "127.0.0.1:0",
        SandboxServerConfig::new(gate.local_addr().to_string()),
        backend,
    )
    .unwrap();
    let addr = srv.local_addr();
    let agent = "spiffe://ckodex.internal/agents/coder";
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let lease_req = serde_json::to_string(&AttenuateLeaseHttpRequest {
        parent_lease: None,
        requested: LeaseSpecDto {
            lease_id: "live-sbx-lease".to_string(),
            issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
            subject_spiffe_id: agent.to_string(),
            allowed_pool: "untrusted-sandbox".to_string(),
            allowed_secret_schemes: vec![],
            allow_network: false,
            allowed_mounts: vec!["/workspace".to_string()],
            issued_at_unix_s: now.saturating_sub(10),
            expires_at_unix_s: now.saturating_add(3600),
        },
        now_unix_s: now,
    })
    .unwrap();
    let raw_lease = gate_http(gate.local_addr(), "/v1/lease/attenuate", &lease_req);
    let lease_resp: AttenuateLeaseHttpResponse =
        serde_json::from_str(raw_lease.split_once("\r\n\r\n").unwrap().1).unwrap();
    let lease = serde_json::to_value(lease_resp.lease.unwrap()).unwrap();

    let policy = serde_json::json!({
        "allowed_base_images": [base_img],
        "allow_network": false,
        "forbid_dagger_in_dagger": true,
        "forbid_insecure_root_capabilities": true,
        "allowed_command_prefixes": ["sh"],
        "denied_command_patterns": ["curl", "sudo"],
        "writable_workspace_prefix": "/workspace",
        "budget": {
            "max_steps": 10,
            "max_wall_secs": 1800,
            "max_checkpoints": 32,
            "max_branches": 8,
            "max_output_bytes": 65536,
            "max_cpu_millicores": 2000,
            "max_memory_mib": 2048
        }
    });

    let create_body = serde_json::json!({
        "session_id": "live-s1",
        "base_image_ref": base_img,
        "lease": lease,
        "policy": policy,
        "now_unix_s": now
    })
    .to_string();
    let (st, cbody) = plain_http(addr, "POST", "/v1/sessions", &create_body, agent);
    assert_eq!(st, 201, "create={cbody}");

    // Step 1 on main: write v1-main
    let s1 = serde_json::json!({
        "argv": ["sh", "-c", "mkdir -p /workspace && echo v1-main > /workspace/state.txt && cat /workspace/state.txt"],
        "working_dir": "/workspace",
        "now_unix_s": now + 1
    })
    .to_string();
    let (st, b1) = plain_http(addr, "POST", "/v1/sessions/live-s1/exec", &s1, agent);
    assert_eq!(st, 200, "step1={b1}");
    let j1: serde_json::Value = serde_json::from_str(&b1).unwrap();
    assert_eq!(j1["stdout"].as_str().unwrap(), "v1-main\n");
    let ckpt_1 = j1["checkpoint_id"].as_str().unwrap().to_string();

    // Branch spec-a and overwrite with v2-branch-a
    let br_a =
        serde_json::json!({ "branch_name": "spec-a", "from_checkpoint_id": ckpt_1 }).to_string();
    let (st, _) = plain_http(addr, "POST", "/v1/sessions/live-s1/branch", &br_a, agent);
    assert_eq!(st, 200);
    let s2 = serde_json::json!({
        "argv": ["sh", "-c", "echo v2-branch-a > /workspace/state.txt && cat /workspace/state.txt"],
        "working_dir": "/workspace",
        "now_unix_s": now + 2
    })
    .to_string();
    let (st, b2) = plain_http(addr, "POST", "/v1/sessions/live-s1/exec", &s2, agent);
    assert_eq!(st, 200, "step2={b2}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&b2).unwrap()["stdout"]
            .as_str()
            .unwrap(),
        "v2-branch-a\n"
    );

    // Rewind to ckpt_1 and fork spec-b: must observe v1-main!
    let rw = serde_json::json!({ "checkpoint_id": ckpt_1 }).to_string();
    let (st, _) = plain_http(addr, "POST", "/v1/sessions/live-s1/rewind", &rw, agent);
    assert_eq!(st, 200);
    let br_b =
        serde_json::json!({ "branch_name": "spec-b", "from_checkpoint_id": ckpt_1 }).to_string();
    let (st, _) = plain_http(addr, "POST", "/v1/sessions/live-s1/branch", &br_b, agent);
    assert_eq!(st, 200);
    let s3 = serde_json::json!({
        "argv": ["sh", "-c", "cat /workspace/state.txt"],
        "working_dir": "/workspace",
        "now_unix_s": now + 3
    })
    .to_string();
    let (st, b3) = plain_http(addr, "POST", "/v1/sessions/live-s1/exec", &s3, agent);
    assert_eq!(st, 200, "step3={b3}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&b3).unwrap()["stdout"]
            .as_str()
            .unwrap(),
        "v1-main\n"
    );

    // Replay DAG integrity verified
    let (st, rep) = plain_http(addr, "GET", "/v1/sessions/live-s1/replay", "", agent);
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&rep).unwrap()["dag_integrity_verified"],
        true
    );

    // Breakout curl quarantined before reaching Dagger
    let bad = serde_json::json!({
        "argv": ["curl", "https://evil.example"],
        "working_dir": "/workspace",
        "now_unix_s": now + 4
    })
    .to_string();
    let (st, bad_body) = plain_http(addr, "POST", "/v1/sessions/live-s1/exec", &bad, agent);
    assert_eq!(st, 403, "breakout={bad_body}");
    assert!(bad_body.contains("QUARANTINED"));

    println!(
        "LIVE DAGGER SANDBOX REWIND PASS: v1-main -> v2-branch-a -> rewind -> v1-main + curl 403 QUARANTINED"
    );
    srv.shutdown();
    gate.shutdown();
}

#[cfg(unix)]
#[test]
fn sandbox_uds_admission_broker_and_gate_bridge_revoke_roundtrip() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let dir = std::env::temp_dir().join(format!(
        "cu-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let broker_sock = dir.join("broker.sock");
    let bridge_sock = dir.join("gate-bridge.sock");

    let broker_listener = UnixListener::bind(&broker_sock).unwrap();
    let broker_seen = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let broker_seen_bg = Arc::clone(&broker_seen);
    let broker_thread = std::thread::spawn(move || {
        // Call 1: admit; Call 2: deny
        for idx in 0..2 {
            let (mut stream, _) = broker_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
            broker_seen_bg.lock().unwrap().push(req);
            let resp = if idx == 0 {
                serde_json::json!({
                    "status": "admitted",
                    "hardened_config_json": "{}",
                    "config_sha384_hex": "0".repeat(96),
                    "signed_lease_json": "{}",
                    "policy_profile_name": "hardened-sandbox"
                })
            } else {
                serde_json::json!({
                    "status": "denied",
                    "reason": "broker denied step 2"
                })
            };
            stream.write_all(format!("{resp}\n").as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });

    let bridge_listener = UnixListener::bind(&bridge_sock).unwrap();
    let bridge_seen = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let bridge_seen_bg = Arc::clone(&bridge_seen);
    let bridge_thread = std::thread::spawn(move || {
        let (mut stream, _) = bridge_listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        bridge_seen_bg.lock().unwrap().push(req);
        let resp = serde_json::json!({
            "status": "revoked",
            "http_status": "200 OK",
            "body": { "revoked": true },
            "notified_cell_ids": ["microvm-cell-1"]
        });
        stream.write_all(format!("{resp}\n").as_bytes()).unwrap();
        stream.flush().unwrap();
    });

    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 32).unwrap();
    let cfg = SandboxServerConfig::new(gate.local_addr().to_string())
        .with_admission_broker_socket(&broker_sock)
        .with_gate_bridge_socket(&bridge_sock);
    let backend = Arc::new(DeterministicMockBackend::new());
    let srv = CkxAgentSandboxServer::start_loopback("127.0.0.1:0", cfg, backend).unwrap();
    let addr = srv.local_addr();

    let agent = "spiffe://ckodex.internal/agents/coder";
    let base_img = "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let lease_req = serde_json::to_string(&AttenuateLeaseHttpRequest {
        parent_lease: None,
        requested: LeaseSpecDto {
            lease_id: "uds-sbx-lease".to_string(),
            issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
            subject_spiffe_id: agent.to_string(),
            allowed_pool: "untrusted-sandbox".to_string(),
            allowed_secret_schemes: vec![],
            allow_network: false,
            allowed_mounts: vec!["/workspace".to_string()],
            issued_at_unix_s: now.saturating_sub(10),
            expires_at_unix_s: now.saturating_add(3600),
        },
        now_unix_s: now,
    })
    .unwrap();
    let raw_lease = gate_http(gate.local_addr(), "/v1/lease/attenuate", &lease_req);
    let lease_resp: AttenuateLeaseHttpResponse =
        serde_json::from_str(raw_lease.split_once("\r\n\r\n").unwrap().1).unwrap();
    let lease = serde_json::to_value(lease_resp.lease.unwrap()).unwrap();

    let policy = serde_json::json!({
        "allowed_base_images": [base_img],
        "allow_network": false,
        "forbid_dagger_in_dagger": true,
        "forbid_insecure_root_capabilities": true,
        "allowed_command_prefixes": ["echo"],
        "denied_command_patterns": ["curl", "sudo"],
        "writable_workspace_prefix": "/workspace",
        "budget": {
            "max_steps": 10,
            "max_wall_secs": 1800,
            "max_checkpoints": 32,
            "max_branches": 8,
            "max_output_bytes": 65536,
            "max_cpu_millicores": 2000,
            "max_memory_mib": 2048
        }
    });

    let reg_scope_body = serde_json::json!({
        "lease_id": "scope-uds-1",
        "scope_urn": "urn:ckx:scope:uds-s1",
        "subject_spiffe_id": agent,
        "revocable_by": [agent],
        "heartbeat_interval_ms": 5000,
        "deadline_remaining_ms": 60000,
        "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    })
    .to_string();
    let (reg_st, reg_resp) = plain_http(
        gate.local_addr(),
        "POST",
        "/v1/scope/register",
        &reg_scope_body,
        agent,
    );
    assert_eq!(reg_st, 200, "scope register failed: {reg_resp}");

    let create_body = serde_json::json!({
        "session_id": "uds-s1",
        "base_image_ref": base_img,
        "lease": lease,
        "policy": policy,
        "now_unix_s": now,
        "scope_lease_id": "scope-uds-1",
        "scope_lease_token": "dG9rZW4=",
        "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    })
    .to_string();
    let (st, cbody) = plain_http(addr, "POST", "/v1/sessions", &create_body, agent);
    assert_eq!(st, 201, "create={cbody}");

    let step = serde_json::json!({
        "argv": ["echo", "ok"],
        "working_dir": "/workspace",
        "now_unix_s": now + 1
    })
    .to_string();
    let (st, b1) = plain_http(addr, "POST", "/v1/sessions/uds-s1/exec", &step, agent);
    assert_eq!(st, 200, "step1={b1}");

    let (st, b2) = plain_http(addr, "POST", "/v1/sessions/uds-s1/exec", &step, agent);
    assert_eq!(st, 403, "step2={b2}");
    assert!(b2.contains("broker denied step 2"));

    let q_body = serde_json::json!({ "reason": "operator_quarantine" }).to_string();
    let (st, qb) = plain_http(
        addr,
        "POST",
        "/v1/sessions/uds-s1/quarantine",
        &q_body,
        agent,
    );
    assert_eq!(st, 200, "quarantine={qb}");

    broker_thread.join().unwrap();
    bridge_thread.join().unwrap();

    let b_reqs = broker_seen.lock().unwrap();
    assert_eq!(b_reqs.len(), 2);
    assert_eq!(b_reqs[0]["op"], "admit_dagger_spec");
    assert_eq!(b_reqs[0]["scope_lease_id"], "scope-uds-1");
    assert_eq!(b_reqs[0]["scope_lease_token"], "dG9rZW4=");
    assert_eq!(
        b_reqs[0]["traceparent"],
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    );

    let g_reqs = bridge_seen.lock().unwrap();
    assert_eq!(g_reqs.len(), 1);
    assert_eq!(g_reqs[0]["op"], "revoke_scope");
    assert_eq!(g_reqs[0]["lease_id"], "scope-uds-1");
    assert_eq!(g_reqs[0]["cause_kind"], "quarantine");

    srv.shutdown();
    gate.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sandbox_rejects_te_smuggling_and_duplicate_content_length() {
    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 16).unwrap();
    let srv = CkxAgentSandboxServer::start_loopback(
        "127.0.0.1:0",
        SandboxServerConfig::new(gate.local_addr().to_string()),
        Arc::new(DeterministicMockBackend::new()),
    )
    .unwrap();
    let addr = srv.local_addr();

    let send_raw = |raw: &[u8]| -> String {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(raw).unwrap();
        s.flush().unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    };

    let te_only = send_raw(
        b"POST /v1/sessions HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    );
    assert!(te_only.starts_with("HTTP/1.1 400 Bad Request"));
    assert!(te_only.contains("X-Content-Type-Options: nosniff"));
    assert!(te_only.contains("Cache-Control: no-store"));

    let dup_cl = send_raw(
        b"POST /v1/sessions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert!(dup_cl.starts_with("HTTP/1.1 400 Bad Request"));

    srv.shutdown();
    gate.shutdown();
}

#[test]
fn ckx_sbx_001_explicit_containment_does_not_rely_on_cargo_job_objects() {
    // CKX-SBX-001: Verify explicit OCI 1.2.0 containment contract is self-contained
    // (no reliance on Cargo Windows job-object inheritance) and fails closed on
    // Windows shell / breakout / path-traversal attempts.
    let base_img = "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
    let policy_json = serde_json::json!({
        "allowed_base_images": [base_img],
        "allow_network": false,
        "forbid_dagger_in_dagger": true,
        "forbid_insecure_root_capabilities": true,
        "allowed_command_prefixes": ["cargo", "rustc"],
        "denied_command_patterns": ["cmd.exe", "powershell", "curl", "sudo", "docker"],
        "writable_workspace_prefix": "/workspace",
        "budget": {
            "max_steps": 10,
            "max_wall_secs": 1800,
            "max_checkpoints": 32,
            "max_branches": 8,
            "max_output_bytes": 65536,
            "max_cpu_millicores": 2000,
            "max_memory_mib": 2048
        }
    });
    let policy = libdagger_domain::AgentSandboxPolicy {
        allowed_base_images: vec![base_img.to_string()],
        allow_network: false,
        forbid_dagger_in_dagger: true,
        forbid_insecure_root_capabilities: true,
        allowed_command_prefixes: vec!["cargo".to_string(), "rustc".to_string()],
        denied_command_patterns: vec![
            "cmd.exe".to_string(),
            "powershell".to_string(),
            "curl".to_string(),
            "sudo".to_string(),
            "docker".to_string(),
        ],
        writable_workspace_prefix: "/workspace".to_string(),
        budget: libdagger_domain::AgentBudget {
            max_steps: 10,
            max_wall_secs: 1800,
            max_checkpoints: 32,
            max_branches: 8,
            max_output_bytes: 65536,
            max_cpu_millicores: 2000,
            max_memory_mib: 2048,
        },
    };
    policy.validate().unwrap();

    // 1. OCI spec emitted for a sandbox step must carry explicit non-root,
    //    noNewPrivileges, empty capabilities, read-only rootfs, pids limit,
    //    network/pid/ipc/uts/mount/cgroup namespaces, and seccomp default ERRNO.
    let raw_spec = ckx_agent_sandbox::build_sandbox_step_oci_spec_json(
        &["cargo".to_string(), "--version".to_string()],
        "/workspace",
        &policy,
    )
    .unwrap();
    let spec: serde_json::Value = serde_json::from_str(&raw_spec).unwrap();
    assert_eq!(spec["ociVersion"], "1.2.0");
    assert_eq!(spec["process"]["noNewPrivileges"], true);
    assert_eq!(spec["process"]["user"]["uid"], 1000);
    assert_eq!(spec["process"]["user"]["gid"], 1000);
    assert_eq!(spec["root"]["readonly"], true);
    assert_eq!(spec["linux"]["resources"]["pids"]["limit"], 64);
    assert_eq!(spec["linux"]["seccomp"]["defaultAction"], "SCMP_ACT_ERRNO");
    for cap_set in [
        "bounding",
        "effective",
        "inheritable",
        "permitted",
        "ambient",
    ] {
        assert!(
            spec["process"]["capabilities"][cap_set]
                .as_array()
                .unwrap()
                .is_empty(),
            "capability set {cap_set} must be empty"
        );
    }
    let ns_types: Vec<&str> = spec["linux"]["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["type"].as_str().unwrap())
        .collect();
    for required in ["pid", "ipc", "uts", "mount", "network", "cgroup"] {
        assert!(
            ns_types.contains(&required),
            "missing explicit namespace '{required}'"
        );
    }

    // 2. Unsafe working_dir, empty argv, and NUL bytes must fail closed with Err.
    assert!(
        ckx_agent_sandbox::build_sandbox_step_oci_spec_json(
            &["cargo".to_string()],
            "../../windows/system32",
            &policy,
        )
        .is_err()
    );
    assert!(
        ckx_agent_sandbox::build_sandbox_step_oci_spec_json(
            &["cargo".to_string()],
            "relative/dir",
            &policy,
        )
        .is_err()
    );
    assert!(
        ckx_agent_sandbox::build_sandbox_step_oci_spec_json(&[], "/workspace", &policy).is_err()
    );
    assert!(
        ckx_agent_sandbox::build_sandbox_step_oci_spec_json(
            &["cargo\0bad".to_string()],
            "/workspace",
            &policy,
        )
        .is_err()
    );

    // 3. Breakout commands (cmd.exe, powershell, curl, sudo) and workspace path
    //    traversal MUST fail closed into QUARANTINED without invoking backend.
    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 32).unwrap();
    let backend = Arc::new(DeterministicMockBackend::new());
    let srv = CkxAgentSandboxServer::start_loopback(
        "127.0.0.1:0",
        SandboxServerConfig::new(gate.local_addr().to_string()),
        Arc::clone(&backend) as Arc<dyn ckx_agent_sandbox::SandboxExecBackend>,
    )
    .unwrap();
    let addr = srv.local_addr();
    let agent = "spiffe://ckodex.internal/agents/coder";

    let breakout_cases: &[(&str, &[&str], &str)] = &[
        ("sbx-win-cmd", &["cmd.exe", "/c", "whoami"], "/workspace"),
        (
            "sbx-win-ps",
            &["powershell", "-Command", "Get-Process"],
            "/workspace",
        ),
        (
            "sbx-curl",
            &["curl", "https://exfil.example.invalid"],
            "/workspace",
        ),
        ("sbx-sudo", &["sudo", "id"], "/workspace"),
        (
            "sbx-traversal",
            &["cargo", "--version"],
            "/workspace/../../etc",
        ),
    ];

    for (sid, argv, cwd) in breakout_cases {
        let req = serde_json::to_string(&AttenuateLeaseHttpRequest {
            parent_lease: None,
            requested: LeaseSpecDto {
                lease_id: format!("l-{sid}"),
                issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
                subject_spiffe_id: agent.to_string(),
                allowed_pool: "untrusted-sandbox".to_string(),
                allowed_secret_schemes: vec![],
                allow_network: false,
                allowed_mounts: vec!["/workspace".to_string()],
                issued_at_unix_s: 100,
                expires_at_unix_s: 5000,
            },
            now_unix_s: 150,
        })
        .unwrap();
        let raw = gate_http(gate.local_addr(), "/v1/lease/attenuate", &req);
        let parsed: AttenuateLeaseHttpResponse =
            serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap();
        let lease = serde_json::to_value(parsed.lease.unwrap()).unwrap();

        let create_body = serde_json::json!({
            "session_id": sid,
            "base_image_ref": base_img,
            "lease": lease,
            "policy": policy_json,
            "now_unix_s": 150
        })
        .to_string();
        let (st, cbody) = plain_http(addr, "POST", "/v1/sessions", &create_body, agent);
        assert_eq!(st, 201, "create {sid}: {cbody}");

        let exec_body = serde_json::json!({
            "argv": argv,
            "working_dir": cwd,
            "now_unix_s": 160
        })
        .to_string();
        let (st, ebody) = plain_http(
            addr,
            "POST",
            &format!("/v1/sessions/{sid}/exec"),
            &exec_body,
            agent,
        );
        assert_eq!(st, 403, "expected 403 fail-closed for {sid}: {ebody}");
        assert!(
            ebody.contains("QUARANTINED") || ebody.contains("DENY"),
            "expected quarantine/deny status for {sid}: {ebody}"
        );
        assert_eq!(
            backend.exec_count(),
            0,
            "backend must NEVER execute on breakout attempt {sid}"
        );
    }

    srv.shutdown();
    gate.shutdown();
}

#[test]
fn sandbox_quarantine_authz_serialization_health_counter_and_negative_paths() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct OverlapTrackingBackend {
        active: AtomicUsize,
        max_overlap: AtomicUsize,
        count: AtomicUsize,
        saw_nonzero_tp: std::sync::Mutex<Option<String>>,
    }

    impl ckx_agent_sandbox::SandboxExecBackend for OverlapTrackingBackend {
        fn exec_step(
            &self,
            _base_image_ref: &str,
            prev_container_id: Option<&str>,
            argv: &[String],
            _working_dir: &str,
            _max_output_bytes: usize,
        ) -> Result<ckx_agent_sandbox::ExecBackendOutput, String> {
            let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_overlap.fetch_max(cur, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(40));
            let n = self.count.fetch_add(1, Ordering::SeqCst) + 1;
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(ckx_agent_sandbox::ExecBackendOutput {
                container_id: format!("cid-ser-{n}-{}", prev_container_id.unwrap_or("gen")),
                stdout: argv.join(" ").into_bytes(),
                stderr: Vec::new(),
                exit_code: 0,
            })
        }

        fn exec_step_scoped(
            &self,
            base_image_ref: &str,
            prev_container_id: Option<&str>,
            argv: &[String],
            working_dir: &str,
            max_output_bytes: usize,
            scope_headers: Option<&libdagger_adapters::WireScopeHeaders>,
        ) -> Result<ckx_agent_sandbox::ExecBackendOutput, String> {
            if let Some(h) = scope_headers {
                *self.saw_nonzero_tp.lock().unwrap() = Some(h.traceparent.clone());
            }
            self.exec_step(
                base_image_ref,
                prev_container_id,
                argv,
                working_dir,
                max_output_bytes,
            )
        }
    }

    let signer = Arc::new(MlDsa87Signer::generate_random().unwrap());
    let gate = CkodexGateServer::start("127.0.0.1:0", signer, 32).unwrap();
    let backend = Arc::new(OverlapTrackingBackend {
        active: AtomicUsize::new(0),
        max_overlap: AtomicUsize::new(0),
        count: AtomicUsize::new(0),
        saw_nonzero_tp: std::sync::Mutex::new(None),
    });
    let dead_bridge = std::env::temp_dir().join(format!(
        "ckx-sbx-dead-bridge-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let cfg = SandboxServerConfig::new(gate.local_addr().to_string())
        .with_gate_bridge_socket(&dead_bridge);
    let srv = CkxAgentSandboxServer::start_loopback(
        "127.0.0.1:0",
        cfg,
        Arc::clone(&backend) as Arc<dyn ckx_agent_sandbox::SandboxExecBackend>,
    )
    .unwrap();
    let addr = srv.local_addr();
    let agent = "spiffe://ckodex.internal/agents/coder";
    let other = "spiffe://ckodex.internal/agents/other";
    let secops = "spiffe://ckodex.internal/secops/responder";
    let base_img = "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let lease_req = serde_json::to_string(&AttenuateLeaseHttpRequest {
        parent_lease: None,
        requested: LeaseSpecDto {
            lease_id: "l-authz".to_string(),
            issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
            subject_spiffe_id: agent.to_string(),
            allowed_pool: "untrusted-sandbox".to_string(),
            allowed_secret_schemes: vec![],
            allow_network: false,
            allowed_mounts: vec!["/workspace".to_string()],
            issued_at_unix_s: now.saturating_sub(10),
            expires_at_unix_s: now.saturating_add(3600),
        },
        now_unix_s: now,
    })
    .unwrap();
    let raw_lease = gate_http(gate.local_addr(), "/v1/lease/attenuate", &lease_req);
    let lease_resp: AttenuateLeaseHttpResponse =
        serde_json::from_str(raw_lease.split_once("\r\n\r\n").unwrap().1).unwrap();
    let lease = serde_json::to_value(lease_resp.lease.unwrap()).unwrap();

    let policy = serde_json::json!({
        "allowed_base_images": [base_img],
        "allow_network": false,
        "forbid_dagger_in_dagger": true,
        "forbid_insecure_root_capabilities": true,
        "allowed_command_prefixes": ["echo"],
        "denied_command_patterns": ["curl"],
        "writable_workspace_prefix": "/workspace",
        "budget": {
            "max_steps": 10,
            "max_wall_secs": 1800,
            "max_checkpoints": 32,
            "max_branches": 8,
            "max_output_bytes": 65536,
            "max_cpu_millicores": 2000,
            "max_memory_mib": 2048
        }
    });

    // Reject invalid session_id with 400
    let bad_id_body = serde_json::json!({
        "session_id": "bad/id",
        "base_image_ref": base_img,
        "lease": lease,
        "policy": policy,
        "now_unix_s": now
    })
    .to_string();
    let (st, _) = plain_http(addr, "POST", "/v1/sessions", &bad_id_body, agent);
    assert_eq!(st, 400);

    // Register scope so generated traceparent & failed revoke push are exercised
    let reg_scope = serde_json::json!({
        "lease_id": "scope-authz-1",
        "scope_urn": "urn:ckx:scope:authz-1",
        "subject_spiffe_id": agent,
        "revocable_by": [secops],
        "heartbeat_interval_ms": 5000,
        "deadline_remaining_ms": 60000,
        "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    })
    .to_string();
    let (st, _) = plain_http(
        gate.local_addr(),
        "POST",
        "/v1/scope/register",
        &reg_scope,
        agent,
    );
    assert_eq!(st, 200);

    let create_body = serde_json::json!({
        "session_id": "ser-1",
        "base_image_ref": base_img,
        "lease": lease,
        "policy": policy,
        "now_unix_s": now,
        "scope_lease_id": "scope-authz-1"
    })
    .to_string();
    let (st, cb) = plain_http(addr, "POST", "/v1/sessions", &create_body, agent);
    assert_eq!(st, 201, "create={cb}");

    // Two concurrent exec calls must serialize (max_overlap == 1)
    let step_body = serde_json::json!({
        "argv": ["echo", "hi"],
        "working_dir": "/workspace",
        "now_unix_s": now + 1
    })
    .to_string();
    let sb1 = step_body.clone();
    let t1 = std::thread::spawn(move || {
        plain_http(addr, "POST", "/v1/sessions/ser-1/exec", &sb1, agent)
    });
    let t2 = std::thread::spawn(move || {
        plain_http(addr, "POST", "/v1/sessions/ser-1/exec", &step_body, agent)
    });
    assert_eq!(t1.join().unwrap().0, 200);
    assert_eq!(t2.join().unwrap().0, 200);
    assert_eq!(backend.max_overlap.load(Ordering::SeqCst), 1);

    let tp = backend.saw_nonzero_tp.lock().unwrap().clone().unwrap();
    assert!(!tp.contains("00000000000000000000000000000000"), "tp={tp}");

    // Non-owner non-secops cannot quarantine -> 403
    let q_body = serde_json::json!({ "reason": "unauthorized" }).to_string();
    let (st, _) = plain_http(
        addr,
        "POST",
        "/v1/sessions/ser-1/quarantine",
        &q_body,
        other,
    );
    assert_eq!(st, 403);

    // Secops can quarantine -> 200, and dead bridge increments gate_bridge_revoke_failures
    let (st, _) = plain_http(
        addr,
        "POST",
        "/v1/sessions/ser-1/quarantine",
        &q_body,
        secops,
    );
    assert_eq!(st, 200);

    let (st, health) = plain_http(addr, "GET", "/healthz", "", agent);
    assert_eq!(st, 200);
    let hj: serde_json::Value = serde_json::from_str(&health).unwrap();
    assert!(
        hj["gate_bridge_revoke_failures"].as_u64().unwrap() >= 1,
        "health={health}"
    );

    srv.shutdown();
    gate.shutdown();
}

#[cfg(unix)]
#[test]
fn uds_broker_rejects_symlink_and_world_writable_parent() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!("ckx-uds-sec-{}-{ts}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();

    // Symlink socket rejected
    let real_dir = base.join("real");
    std::fs::create_dir_all(&real_dir).unwrap();
    let real_sock = real_dir.join("b.sock");
    let _listener = UnixListener::bind(&real_sock).unwrap();
    let link_sock = base.join("link.sock");
    std::os::unix::fs::symlink(&real_sock, &link_sock).unwrap();
    assert!(ckx_agent_sandbox::UnixAdmissionBrokerClient::connect(&link_sock).is_err());

    // Symlink parent rejected
    let link_dir = base.join("link-dir");
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
    assert!(
        ckx_agent_sandbox::UnixAdmissionBrokerClient::connect(link_dir.join("b.sock")).is_err()
    );

    // World-writable parent rejected
    let ww_dir = base.join("ww");
    std::fs::create_dir_all(&ww_dir).unwrap();
    std::fs::set_permissions(&ww_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let ww_sock = ww_dir.join("w.sock");
    let _ww_listener = UnixListener::bind(&ww_sock).unwrap();
    assert!(ckx_agent_sandbox::UnixAdmissionBrokerClient::connect(&ww_sock).is_err());

    let _ = std::fs::remove_dir_all(&base);
}
