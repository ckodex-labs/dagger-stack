#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use dagger_lb_rs::audit::{AuditVerdict, MemoryAuditSink};
use dagger_lb_rs::proxy::DaggerLoadBalancerServer;
use dagger_lb_rs::{DrainState, EngineNode, EnginePool, RendezvousRouter};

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

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    let resp_str = String::from_utf8(resp).unwrap();
    let status = resp_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_str)
}

#[test]
fn e2e_session_pinning_spillover_pr_isolation_drain_and_au12_audit() {
    let rw04 = MockEngine::start("engine-rw-04");
    let rw02 = MockEngine::start("engine-rw-02");
    let pr01 = MockEngine::start("engine-pr-01");

    let mut r = RendezvousRouter::new(
        vec![
            EngineNode {
                engine_id: "engine-rw-04".to_string(),
                pool: EnginePool::ProtectedRw,
                drain_state: DrainState::Active,
                active_sessions: 10,
                cpu_utilization_bps: 9200, // saturated
                memory_utilization_bps: 4000,
                unhealthy: false,
            },
            EngineNode {
                engine_id: "engine-rw-02".to_string(),
                pool: EnginePool::ProtectedRw,
                drain_state: DrainState::Active,
                active_sessions: 1,
                cpu_utilization_bps: 2000,
                memory_utilization_bps: 2000,
                unhealthy: false,
            },
            EngineNode {
                engine_id: "engine-pr-01".to_string(),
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
    r.set_endpoint("engine-rw-04", rw04.addr.to_string());
    r.set_endpoint("engine-rw-02", rw02.addr.to_string());
    r.set_endpoint("engine-pr-01", pr01.addr.to_string());

    let router = Arc::new(RwLock::new(r));
    let audit = Arc::new(MemoryAuditSink::new());
    let server =
        DaggerLoadBalancerServer::start("127.0.0.1:0", Arc::clone(&router), audit.clone(), 64)
            .unwrap();
    let lb_addr = server.local_addr();

    // 1. Protected branch spills from saturated rw-04 -> rw-02 and gets read-write cache
    let (st1, resp1) = send_http(
        lb_addr,
        "POST",
        "/query",
        &[
            (
                "x-ckodex-spiffe-id",
                "spiffe://ckodex.internal/ci/protected/runner",
            ),
            ("x-ckodex-branch-tier", "protected"),
            ("x-docker-expose-session-uuid", "sess-nat-001"),
            ("x-ckodex-workspace", "git.internal.corp/platform/rust-ci"),
            ("x-ckodex-check-target", "security-gate"),
        ],
    );
    assert_eq!(st1, 200);
    assert!(resp1.contains("\"engine\":\"engine-rw-02\""));
    assert!(resp1.contains("\"cache_mode\":\"read-write\""));

    // 2. Drain rw-02; second connection from same NAT IP with same session UUID remains pinned
    router.write().unwrap().start_drain("engine-rw-02");
    assert_eq!(router.read().unwrap().remaining_pins("engine-rw-02"), 1);

    let (st2, resp2) = send_http(
        lb_addr,
        "POST",
        "/query",
        &[
            (
                "x-ckodex-spiffe-id",
                "spiffe://ckodex.internal/ci/protected/runner",
            ),
            ("x-ckodex-branch-tier", "protected"),
            ("x-docker-expose-session-uuid", "sess-nat-001"),
            ("x-ckodex-workspace", "git.internal.corp/platform/rust-ci"),
            ("x-ckodex-check-target", "security-gate"),
        ],
    );
    assert_eq!(st2, 200);
    assert!(resp2.contains("\"engine\":\"engine-rw-02\""));

    // 3. /shutdown finishes on draining engine and releases session pin
    let (st3, _) = send_http(
        lb_addr,
        "POST",
        "/shutdown",
        &[
            (
                "x-ckodex-spiffe-id",
                "spiffe://ckodex.internal/ci/protected/runner",
            ),
            ("x-ckodex-branch-tier", "protected"),
            ("x-docker-expose-session-uuid", "sess-nat-001"),
            ("x-ckodex-workspace", "git.internal.corp/platform/rust-ci"),
            ("x-ckodex-check-target", "security-gate"),
        ],
    );
    assert_eq!(st3, 200);
    assert_eq!(router.read().unwrap().remaining_pins("engine-rw-02"), 0);

    // 4. PR session routes strictly to IsolatedPrRo with read-only cache
    let (st4, resp4) = send_http(
        lb_addr,
        "POST",
        "/query",
        &[
            (
                "x-ckodex-spiffe-id",
                "spiffe://ckodex.internal/ci/pr/runner",
            ),
            ("x-ckodex-branch-tier", "pr"),
            ("x-docker-expose-session-uuid", "sess-pr-001"),
            ("x-ckodex-workspace", "git.internal.corp/platform/rust-ci"),
            ("x-ckodex-check-target", "security-gate"),
        ],
    );
    assert_eq!(st4, 200);
    assert!(resp4.contains("\"engine\":\"engine-pr-01\""));
    assert!(resp4.contains("\"cache_mode\":\"read-only\""));

    // 5. Missing SPIFFE ID & PR-to-Protected escalation both fail closed (403)
    let (st5, resp5) = send_http(lb_addr, "POST", "/query", &[]);
    assert_eq!(st5, 403);
    assert!(
        resp5
            .to_ascii_lowercase()
            .contains("x-content-type-options: nosniff")
    );
    assert!(
        resp5
            .to_ascii_lowercase()
            .contains("cache-control: no-store")
    );

    let (st6, _) = send_http(
        lb_addr,
        "POST",
        "/query",
        &[
            (
                "x-ckodex-spiffe-id",
                "spiffe://ckodex.internal/ci/pr/runner",
            ),
            ("x-ckodex-branch-tier", "protected"),
        ],
    );
    assert_eq!(st6, 403);

    let logs = audit.snapshot();
    assert_eq!(logs.len(), 6);
    assert_eq!(logs[0].verdict, AuditVerdict::Allow);
    assert!(logs[0].spilled_over);
    assert_eq!(logs[1].verdict, AuditVerdict::Allow);
    assert!(logs[1].from_existing_pin);
    assert_eq!(logs[4].verdict, AuditVerdict::Deny);
    assert_eq!(logs[5].verdict, AuditVerdict::Deny);
    assert!(logs[5].to_json_line().contains("\"control\":\"AU-12\""));

    server.shutdown();
}

#[test]
fn e2e_upstream_immediate_close_returns_502_and_denies_audit() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let drop_addr = listener.local_addr().unwrap();
    let drop_thread = thread::spawn(move || {
        if let Ok((sock, _)) = listener.accept() {
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
            drop(sock);
        }
    });

    let mut router = RendezvousRouter::new(
        vec![EngineNode {
            engine_id: "engine-rw-drop".to_string(),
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
    router.set_endpoint("engine-rw-drop", drop_addr.to_string());

    let audit = Arc::new(MemoryAuditSink::default());
    let server = DaggerLoadBalancerServer::start(
        "127.0.0.1:0",
        Arc::new(RwLock::new(router)),
        audit.clone(),
        16,
    )
    .unwrap();
    let (status, body) = send_http(
        server.local_addr(),
        "POST",
        "/query",
        &[
            (
                "x-ckodex-spiffe-id",
                "spiffe://ckodex.internal/ci/protected/runner",
            ),
            ("x-ckodex-branch-tier", "protected"),
            ("x-docker-expose-session-uuid", "sess-drop-001"),
        ],
    );
    assert_eq!(status, 502);
    assert!(body.contains("upstream engine exchange failed"));
    assert!(
        body.to_ascii_lowercase()
            .contains("x-content-type-options: nosniff")
    );
    assert!(
        body.to_ascii_lowercase()
            .contains("cache-control: no-store")
    );

    let logs = audit.snapshot();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].verdict, AuditVerdict::Deny);
    assert!(logs[0].reason.contains("upstream exchange failed"));

    server.shutdown();
    let _ = drop_thread.join();
}
