#![forbid(unsafe_code)]
//! Multi-pool configuration loader and headless DNS discovery watcher for `dagger-lb-rs`.

use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{DrainState, EngineNode, EnginePool, RendezvousRouter};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolNodeSpec {
    pub engine_id: String,
    pub endpoint: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PoolConfigFile {
    pub max_cpu_bps: Option<u32>,
    pub max_mem_bps: Option<u32>,
    #[serde(default)]
    pub protected_rw: Vec<PoolNodeSpec>,
    #[serde(default)]
    pub isolated_pr_ro: Vec<PoolNodeSpec>,
}

/// Strictly validates a `host:port` or `[ipv6]:port` endpoint string (port in `1..=65535`).
pub fn validate_host_port(endpoint: &str) -> Result<(), String> {
    if endpoint.is_empty()
        || endpoint
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return Err(format!(
            "invalid upstream endpoint '{endpoint}': expected host:port"
        ));
    }
    let (host, port_str) = if let Some(rest) = endpoint.strip_prefix('[') {
        let Some((ipv6_str, after)) = rest.split_once(']') else {
            return Err(format!(
                "invalid IPv6 upstream endpoint '{endpoint}': missing closing ']'"
            ));
        };
        let Some(port_s) = after.strip_prefix(':') else {
            return Err(format!(
                "invalid IPv6 upstream endpoint '{endpoint}': expected [ipv6]:port"
            ));
        };
        if ipv6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 literal in endpoint '{endpoint}'"));
        }
        (ipv6_str, port_s)
    } else {
        let Some((h, port_s)) = endpoint.rsplit_once(':') else {
            return Err(format!(
                "invalid upstream endpoint '{endpoint}': expected host:port"
            ));
        };
        if h.is_empty() || h.contains([':', '[', ']']) {
            return Err(format!(
                "invalid host in upstream endpoint '{endpoint}': expected host:port"
            ));
        }
        let is_ip = h.parse::<IpAddr>().is_ok();
        let is_hostname = h.len() <= 253
            && h.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        if !is_ip && !is_hostname {
            return Err(format!(
                "invalid hostname or IP in upstream endpoint '{endpoint}'"
            ));
        }
        (h, port_s)
    };
    let _ = host;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid port in upstream endpoint '{endpoint}': expected 1..=65535"
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("port out of range in upstream endpoint '{endpoint}'"))?;
    if port == 0 {
        return Err(format!(
            "port 0 forbidden in upstream endpoint '{endpoint}'"
        ));
    }
    Ok(())
}

/// Parses an upstream spec formatted as either `engine-id=host:port` or `host:port`.
pub fn parse_upstream_spec(
    raw: &str,
    default_prefix: &str,
    idx: usize,
) -> Result<PoolNodeSpec, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("upstream spec must not be empty".to_string());
    }
    let (engine_id, endpoint) = if let Some((id, ep)) = trimmed.split_once('=') {
        let id = id.trim();
        let ep = ep.trim();
        if id.is_empty() || ep.is_empty() {
            return Err(format!(
                "invalid upstream spec '{raw}': expected id=host:port"
            ));
        }
        (id.to_string(), ep.to_string())
    } else {
        (
            format!("{default_prefix}-{:02}", idx + 1),
            trimmed.to_string(),
        )
    };
    validate_host_port(&endpoint)?;
    Ok(PoolNodeSpec {
        engine_id,
        endpoint,
    })
}

/// Builds a multi-pool [`RendezvousRouter`] from an optional JSON pool config file plus CLI specs.
pub fn build_router_from_sources(
    config_path: Option<&Path>,
    rw_specs: &[PoolNodeSpec],
    pr_specs: &[PoolNodeSpec],
) -> Result<RendezvousRouter, String> {
    let cfg: PoolConfigFile = if let Some(path) = config_path {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read pool config '{}': {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("invalid pool config JSON '{}': {e}", path.display()))?
    } else {
        PoolConfigFile::default()
    };

    let max_cpu = cfg.max_cpu_bps.unwrap_or(8500);
    let max_mem = cfg.max_mem_bps.unwrap_or(8500);

    let mut nodes: Vec<EngineNode> = Vec::new();
    let mut endpoints: Vec<(String, String)> = Vec::new();
    let mut seen = HashSet::new();

    for spec in cfg.protected_rw.iter().chain(rw_specs.iter()) {
        if spec.engine_id.trim().is_empty() {
            return Err("engine_id must not be empty".to_string());
        }
        validate_host_port(&spec.endpoint)?;
        if !seen.insert(spec.engine_id.clone()) {
            return Err(format!("duplicate engine_id '{}'", spec.engine_id));
        }
        nodes.push(EngineNode {
            engine_id: spec.engine_id.clone(),
            pool: EnginePool::ProtectedRw,
            drain_state: DrainState::Active,
            active_sessions: 0,
            cpu_utilization_bps: 1000,
            memory_utilization_bps: 1000,
            unhealthy: false,
        });
        endpoints.push((spec.engine_id.clone(), spec.endpoint.clone()));
    }

    for spec in cfg.isolated_pr_ro.iter().chain(pr_specs.iter()) {
        if spec.engine_id.trim().is_empty() {
            return Err("engine_id must not be empty".to_string());
        }
        validate_host_port(&spec.endpoint)?;
        if !seen.insert(spec.engine_id.clone()) {
            return Err(format!("duplicate engine_id '{}'", spec.engine_id));
        }
        nodes.push(EngineNode {
            engine_id: spec.engine_id.clone(),
            pool: EnginePool::IsolatedPrRo,
            drain_state: DrainState::Active,
            active_sessions: 0,
            cpu_utilization_bps: 1000,
            memory_utilization_bps: 1000,
            unhealthy: false,
        });
        endpoints.push((spec.engine_id.clone(), spec.endpoint.clone()));
    }

    let mut router = RendezvousRouter::try_new(nodes, max_cpu, max_mem)?;
    for (id, ep) in endpoints {
        router.set_endpoint(id, ep);
    }
    Ok(router)
}

/// Resolves a Kubernetes headless service DNS name (`host:port`) into deterministically
/// sorted `(engine_id, ip:port)` pairs.
pub fn resolve_headless_dns(
    host_port: &str,
    id_prefix: &str,
) -> Result<Vec<(String, String)>, String> {
    validate_host_port(host_port)?;
    let addrs = host_port
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{host_port}': {e}"))?;
    let mut uniq: Vec<String> = addrs.map(|a| a.to_string()).collect();
    uniq.sort();
    uniq.dedup();
    if uniq.is_empty() {
        return Err(format!(
            "DNS resolution returned zero addresses for '{host_port}'"
        ));
    }
    Ok(uniq
        .into_iter()
        .map(|ep| {
            let safe = ep.replace(['.', ':', '[', ']'], "-");
            (format!("{id_prefix}-{safe}"), ep)
        })
        .collect())
}

/// Background watcher reconciling headless DNS endpoints into `ProtectedRw` and `IsolatedPrRo`.
pub struct DnsPoolWatcher {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl DnsPoolWatcher {
    pub fn start(
        router: Arc<RwLock<RendezvousRouter>>,
        rw_dns: Option<String>,
        pr_dns: Option<String>,
        interval: Duration,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let period = interval.max(Duration::from_secs(1));

        let handle = thread::spawn(move || {
            let mut first = true;
            while !stop_bg.load(Ordering::SeqCst) {
                if !first {
                    let step = Duration::from_millis(200);
                    let mut waited = Duration::ZERO;
                    while waited < period && !stop_bg.load(Ordering::SeqCst) {
                        thread::sleep(step);
                        waited += step;
                    }
                    if stop_bg.load(Ordering::SeqCst) {
                        break;
                    }
                }
                first = false;

                if let Some(ref dns) = rw_dns
                    && let Ok(specs) = resolve_headless_dns(dns, "engine-rw")
                {
                    match router.write() {
                        Ok(mut r) => r.reconcile_pool_endpoints(EnginePool::ProtectedRw, &specs),
                        Err(_) => {
                            eprintln!(
                                "dagger-lb-rs: router lock poisoned in DnsPoolWatcher; stopping watcher"
                            );
                            break;
                        }
                    }
                }
                if let Some(ref dns) = pr_dns
                    && let Ok(specs) = resolve_headless_dns(dns, "engine-pr")
                {
                    match router.write() {
                        Ok(mut r) => r.reconcile_pool_endpoints(EnginePool::IsolatedPrRo, &specs),
                        Err(_) => {
                            eprintln!(
                                "dagger-lb-rs: router lock poisoned in DnsPoolWatcher; stopping watcher"
                            );
                            break;
                        }
                    }
                }
            }
        });

        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for DnsPoolWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_specs_and_loads_pool_config_json() {
        let s1 = parse_upstream_spec("rw-a=127.0.0.1:1234", "engine-rw", 0).unwrap();
        assert_eq!(s1.engine_id, "rw-a");
        assert_eq!(s1.endpoint, "127.0.0.1:1234");

        let s2 = parse_upstream_spec("127.0.0.1:5678", "engine-pr", 1).unwrap();
        assert_eq!(s2.engine_id, "engine-pr-02");
        assert_eq!(s2.endpoint, "127.0.0.1:5678");

        assert!(parse_upstream_spec("missing-port", "engine-rw", 0).is_err());

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("ckx-lb-pools-{}-{nanos}.json", std::process::id()));
        let cfg = PoolConfigFile {
            max_cpu_bps: Some(9000),
            max_mem_bps: Some(8800),
            protected_rw: vec![PoolNodeSpec {
                engine_id: "rw-01".to_string(),
                endpoint: "127.0.0.1:1234".to_string(),
            }],
            isolated_pr_ro: vec![PoolNodeSpec {
                engine_id: "pr-01".to_string(),
                endpoint: "127.0.0.1:2234".to_string(),
            }],
        };
        fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let router = build_router_from_sources(Some(&path), &[], &[]).unwrap();
        let _ = fs::remove_file(&path);
        assert_eq!(router.endpoint_of("rw-01"), Some("127.0.0.1:1234"));
        assert_eq!(router.endpoint_of("pr-01"), Some("127.0.0.1:2234"));
        let health = router.health_json();
        assert!(health.contains("\"protected_rw_active\":1"));
        assert!(health.contains("\"isolated_pr_ro_active\":1"));
    }

    #[test]
    fn resolves_loopback_headless_dns() {
        let eps = resolve_headless_dns("127.0.0.1:1234", "engine-rw").unwrap();
        assert_eq!(eps.len(), 1);
        assert_eq!(eps[0].1, "127.0.0.1:1234");
    }
}
