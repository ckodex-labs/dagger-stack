#![forbid(unsafe_code)]

use std::env;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use dagger_lb_rs::audit::StderrAuditSink;
use dagger_lb_rs::pool_config::{
    DnsPoolWatcher, PoolNodeSpec, build_router_from_sources, parse_upstream_spec,
    validate_host_port,
};
use dagger_lb_rs::proxy::{
    DaggerLoadBalancerServer, ProxyGovernanceConfig, UpstreamTlsSpec, UpstreamTransport,
};
use libdagger_adapters::{
    Cnsa2TlsProfile, DeterministicAirgapAdapter, RotatingSvidSource, SvidWatcherHandle,
    TlsServerConfigSpec,
};
use libdagger_domain::CryptoFipsPort;

#[derive(Default)]
struct CliConfig {
    self_check: bool,
    health_check: Option<String>,
    listen: Option<String>,
    pool_config: Option<String>,
    rw_dns: Option<String>,
    pr_dns: Option<String>,
    dns_reload_secs: Option<String>,
    rw_upstreams: Vec<String>,
    pr_upstreams: Vec<String>,
    upstream: Option<String>,
    tls_ca: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    tls_profile: Option<String>,
    gate_addr: Option<String>,
    upstream_mtls: bool,
    upstream_tls_ca: Option<String>,
    upstream_tls_cert: Option<String>,
    upstream_tls_key: Option<String>,
    upstream_tls_server_name: Option<String>,
    upstream_timeout_secs: Option<String>,
    h2_idle_timeout_secs: Option<String>,
    svid_reload_secs: Option<String>,
}

fn next_flag_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    slot: &mut Option<String>,
) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate flag '{flag}'"));
    }
    let val = args
        .get(*idx + 1)
        .ok_or_else(|| format!("missing value for '{flag}'"))?;
    if val.is_empty() || val.starts_with("--") {
        return Err(format!("missing value for '{flag}'"));
    }
    *slot = Some(val.clone());
    *idx += 2;
    Ok(())
}

fn push_flag_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    out: &mut Vec<String>,
) -> Result<(), String> {
    let val = args
        .get(*idx + 1)
        .ok_or_else(|| format!("missing value for '{flag}'"))?;
    if val.is_empty() || val.starts_with("--") {
        return Err(format!("missing value for '{flag}'"));
    }
    out.push(val.clone());
    *idx += 2;
    Ok(())
}

fn parse_cli(args: &[String]) -> Result<CliConfig, String> {
    let mut cfg = CliConfig::default();
    let mut idx = 1usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--self-check" => {
                if cfg.self_check {
                    return Err("duplicate flag '--self-check'".to_string());
                }
                cfg.self_check = true;
                idx += 1;
            }
            "--upstream-mtls" => {
                if cfg.upstream_mtls {
                    return Err("duplicate flag '--upstream-mtls'".to_string());
                }
                cfg.upstream_mtls = true;
                idx += 1;
            }
            "--health-check" => {
                next_flag_value(args, &mut idx, "--health-check", &mut cfg.health_check)?;
            }
            "--listen" => {
                next_flag_value(args, &mut idx, "--listen", &mut cfg.listen)?;
            }
            "--pool-config" => {
                next_flag_value(args, &mut idx, "--pool-config", &mut cfg.pool_config)?;
            }
            "--rw-dns" => {
                next_flag_value(args, &mut idx, "--rw-dns", &mut cfg.rw_dns)?;
            }
            "--pr-dns" => {
                next_flag_value(args, &mut idx, "--pr-dns", &mut cfg.pr_dns)?;
            }
            "--dns-reload-secs" => {
                next_flag_value(
                    args,
                    &mut idx,
                    "--dns-reload-secs",
                    &mut cfg.dns_reload_secs,
                )?;
            }
            "--rw-upstream" => {
                push_flag_value(args, &mut idx, "--rw-upstream", &mut cfg.rw_upstreams)?;
            }
            "--pr-upstream" => {
                push_flag_value(args, &mut idx, "--pr-upstream", &mut cfg.pr_upstreams)?;
            }
            "--upstream" => {
                next_flag_value(args, &mut idx, "--upstream", &mut cfg.upstream)?;
            }
            "--tls-ca" => {
                next_flag_value(args, &mut idx, "--tls-ca", &mut cfg.tls_ca)?;
            }
            "--tls-cert" => {
                next_flag_value(args, &mut idx, "--tls-cert", &mut cfg.tls_cert)?;
            }
            "--tls-key" => {
                next_flag_value(args, &mut idx, "--tls-key", &mut cfg.tls_key)?;
            }
            "--tls-profile" => {
                next_flag_value(args, &mut idx, "--tls-profile", &mut cfg.tls_profile)?;
            }
            "--gate-addr" => {
                next_flag_value(args, &mut idx, "--gate-addr", &mut cfg.gate_addr)?;
            }
            "--upstream-tls-ca" => {
                next_flag_value(
                    args,
                    &mut idx,
                    "--upstream-tls-ca",
                    &mut cfg.upstream_tls_ca,
                )?;
            }
            "--upstream-tls-cert" => {
                next_flag_value(
                    args,
                    &mut idx,
                    "--upstream-tls-cert",
                    &mut cfg.upstream_tls_cert,
                )?;
            }
            "--upstream-tls-key" => {
                next_flag_value(
                    args,
                    &mut idx,
                    "--upstream-tls-key",
                    &mut cfg.upstream_tls_key,
                )?;
            }
            "--upstream-tls-server-name" => {
                next_flag_value(
                    args,
                    &mut idx,
                    "--upstream-tls-server-name",
                    &mut cfg.upstream_tls_server_name,
                )?;
            }
            "--upstream-timeout-secs" => {
                next_flag_value(
                    args,
                    &mut idx,
                    "--upstream-timeout-secs",
                    &mut cfg.upstream_timeout_secs,
                )?;
            }
            "--h2-idle-timeout-secs" => {
                next_flag_value(
                    args,
                    &mut idx,
                    "--h2-idle-timeout-secs",
                    &mut cfg.h2_idle_timeout_secs,
                )?;
            }
            "--svid-reload-secs" => {
                next_flag_value(
                    args,
                    &mut idx,
                    "--svid-reload-secs",
                    &mut cfg.svid_reload_secs,
                )?;
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    if cfg.health_check.is_some() && cfg.self_check {
        return Err("--health-check and --self-check are mutually exclusive".to_string());
    }
    Ok(cfg)
}

fn parse_pos_u64(raw: Option<&str>, flag: &str, default: u64) -> Result<u64, String> {
    match raw {
        Some(s) => {
            let v = s
                .parse::<u64>()
                .map_err(|e| format!("invalid {flag} '{s}': {e}"))?;
            if v == 0 {
                return Err(format!("{flag} must be >= 1"));
            }
            Ok(v)
        }
        None => Ok(default),
    }
}

fn is_http1_200_status_line(line: &str) -> bool {
    let Some(rest) = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))
    else {
        return false;
    };
    rest == "200" || rest.starts_with("200 ")
}

fn run_health_check(raw_url: &str) -> Result<(), String> {
    let stripped = raw_url
        .strip_prefix("http://")
        .ok_or_else(|| format!("--health-check requires loopback http:// URL, got '{raw_url}'"))?;
    let (host_port, path) = match stripped.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (stripped, "/healthz".to_string()),
    };
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("invalid --health-check path '{path}'"));
    }
    let addr: SocketAddr = host_port
        .parse()
        .map_err(|e| format!("invalid --health-check address '{host_port}': {e}"))?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "--health-check refuses non-loopback target '{addr}'"
        ));
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("health-check connect '{addr}' failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| format!("health-check set read timeout failed: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| format!("health-check set write timeout failed: {e}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("health-check write failed: {e}"))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 256];
    let line_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => break raw.len(),
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
                    break pos;
                }
                if raw.len() >= 4096 {
                    return Err("health-check status line exceeded 4 KiB bound".to_string());
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("health-check read failed: {e}")),
        }
    };
    let status_line = std::str::from_utf8(&raw[..line_end])
        .map_err(|_| "health-check response status line is not valid UTF-8".to_string())?;
    if is_http1_200_status_line(status_line) {
        Ok(())
    } else {
        Err(format!("health-check failed: '{status_line}'"))
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let cfg = parse_cli(&args)?;

    if let Some(url) = cfg.health_check.as_deref() {
        return run_health_check(url);
    }

    let adapter = DeterministicAirgapAdapter {
        spiffe_id: "spiffe://ckodex.internal/service/dagger-lb-rs".to_string(),
        simulate_post_failure: false,
    };
    let fips = adapter
        .verify_fips_post()
        .map_err(|e| format!("FIPS 140-3 POST attestation failed: {e}"))?;
    #[cfg(any(feature = "fips", not(debug_assertions)))]
    if !fips.post_verified || fips.fips_version == 0 {
        return Err("FIPS 140-3 POST must be verified".to_string());
    }

    if cfg.self_check {
        println!(
            "dagger-lb-rs: {} (CMVP #{}) CNSA 2.0 (TLSv1.3 + TLS_AES_256_GCM_SHA384 + MLKEM1024/SecP384r1MLKEM1024) L7 HTTP/1.1+H2 gRPC proxy ready",
            fips.module_name, fips.cmvp_certificate
        );
        return Ok(());
    }

    let listen = cfg.listen.unwrap_or_else(|| "127.0.0.1:8443".to_string());
    validate_host_port(&listen).map_err(|e| format!("invalid --listen '{listen}': {e}"))?;
    let pool_config_path = cfg.pool_config.map(PathBuf::from);
    if let Some(ref dns) = cfg.rw_dns {
        validate_host_port(dns).map_err(|e| format!("invalid --rw-dns '{dns}': {e}"))?;
    }
    if let Some(ref dns) = cfg.pr_dns {
        validate_host_port(dns).map_err(|e| format!("invalid --pr-dns '{dns}': {e}"))?;
    }
    let dns_reload_secs = parse_pos_u64(cfg.dns_reload_secs.as_deref(), "--dns-reload-secs", 15)?;

    let mut rw_specs: Vec<PoolNodeSpec> = Vec::new();
    for (idx, raw) in cfg.rw_upstreams.into_iter().enumerate() {
        rw_specs.push(
            parse_upstream_spec(&raw, "engine-rw", idx)
                .map_err(|e| format!("invalid --rw-upstream '{raw}': {e}"))?,
        );
    }
    if let Some(ep) = cfg.upstream {
        rw_specs.push(
            parse_upstream_spec(&ep, "engine-rw", rw_specs.len())
                .map_err(|e| format!("invalid --upstream '{ep}': {e}"))?,
        );
    }
    let mut pr_specs: Vec<PoolNodeSpec> = Vec::new();
    for (idx, raw) in cfg.pr_upstreams.into_iter().enumerate() {
        pr_specs.push(
            parse_upstream_spec(&raw, "engine-pr", idx)
                .map_err(|e| format!("invalid --pr-upstream '{raw}': {e}"))?,
        );
    }

    if pool_config_path.is_none()
        && rw_specs.is_empty()
        && pr_specs.is_empty()
        && cfg.rw_dns.is_none()
        && cfg.pr_dns.is_none()
    {
        return Err(
            "dagger-lb-rs requires at least one upstream source (--pool-config, --rw-upstream, --pr-upstream, --upstream, --rw-dns, or --pr-dns)"
                .to_string(),
        );
    }

    let r = build_router_from_sources(pool_config_path.as_deref(), &rw_specs, &pr_specs)
        .map_err(|e| format!("failed to build multi-pool router: {e}"))?;
    let router = Arc::new(RwLock::new(r));
    let _dns_watcher = if cfg.rw_dns.is_some() || cfg.pr_dns.is_some() {
        Some(DnsPoolWatcher::start(
            Arc::clone(&router),
            cfg.rw_dns,
            cfg.pr_dns,
            Duration::from_secs(dns_reload_secs),
        ))
    } else {
        None
    };

    let tls_profile = match cfg.tls_profile.as_deref() {
        Some("strict") | None => Cnsa2TlsProfile::Strict,
        Some("transitional") => Cnsa2TlsProfile::TransitionalX509,
        Some(other) => {
            return Err(format!(
                "invalid --tls-profile '{other}': expected strict|transitional"
            ));
        }
    };

    if let Some(ref gate_addr) = cfg.gate_addr {
        validate_host_port(gate_addr)
            .map_err(|e| format!("invalid --gate-addr '{gate_addr}': {e}"))?;
        let addrs: Vec<SocketAddr> = gate_addr
            .to_socket_addrs()
            .map_err(|e| format!("invalid --gate-addr '{gate_addr}': {e}"))?
            .collect();
        if addrs.is_empty() || addrs.iter().any(|a| !a.ip().is_loopback()) {
            return Err(format!(
                "--gate-addr '{gate_addr}' must resolve strictly to loopback addresses"
            ));
        }
    }

    let audit = Arc::new(StderrAuditSink);
    let up_ca = cfg.upstream_tls_ca.or_else(|| {
        if cfg.upstream_mtls {
            cfg.tls_ca.clone()
        } else {
            None
        }
    });
    let up_cert = cfg.upstream_tls_cert.or_else(|| {
        if cfg.upstream_mtls {
            cfg.tls_cert.clone()
        } else {
            None
        }
    });
    let up_key = cfg.upstream_tls_key.or_else(|| {
        if cfg.upstream_mtls {
            cfg.tls_key.clone()
        } else {
            None
        }
    });
    let upstream_transport = match (up_ca, up_cert, up_key) {
        (Some(ca), Some(cert), Some(key)) => UpstreamTransport::Cnsa2Mtls(UpstreamTlsSpec {
            ca_path: PathBuf::from(ca),
            cert_path: PathBuf::from(cert),
            key_path: PathBuf::from(key),
            profile: tls_profile,
            server_name_override: cfg.upstream_tls_server_name,
        }),
        (None, None, None) => {
            if cfg.upstream_mtls || cfg.upstream_tls_server_name.is_some() {
                return Err(
                    "--upstream-mtls and --upstream-tls-server-name require CA, cert, and key paths"
                        .to_string(),
                );
            }
            UpstreamTransport::Plaintext
        }
        _ => return Err("upstream mTLS requires CA, cert, and key paths".to_string()),
    };
    let upstream_timeout_secs = parse_pos_u64(
        cfg.upstream_timeout_secs.as_deref(),
        "--upstream-timeout-secs",
        3600,
    )?;
    let h2_idle_timeout_secs = parse_pos_u64(
        cfg.h2_idle_timeout_secs.as_deref(),
        "--h2-idle-timeout-secs",
        3600,
    )?;
    let governance = ProxyGovernanceConfig {
        gate_addr: cfg.gate_addr,
        upstream: upstream_transport,
        upstream_timeout: Duration::from_secs(upstream_timeout_secs),
        h2_idle_timeout: Duration::from_secs(h2_idle_timeout_secs),
    };

    let svid_reload_secs =
        parse_pos_u64(cfg.svid_reload_secs.as_deref(), "--svid-reload-secs", 30)?;

    let mut _svid_watcher: Option<SvidWatcherHandle> = None;
    let server = match (cfg.tls_ca, cfg.tls_cert, cfg.tls_key) {
        (Some(ca), Some(cert), Some(key)) => {
            let svid_source = Arc::new(
                RotatingSvidSource::from_spec(TlsServerConfigSpec {
                    ca_path: PathBuf::from(ca),
                    cert_path: PathBuf::from(cert),
                    key_path: PathBuf::from(key),
                    profile: tls_profile,
                    require_client_auth: true,
                })
                .map_err(|e| {
                    format!("failed to initialize CNSA 2.0 SPIFFE RotatingSvidSource: {e}")
                })?,
            );
            _svid_watcher = Some(svid_source.start_watcher(Duration::from_secs(svid_reload_secs)));
            let acceptor = Arc::new(svid_source.acceptor());
            DaggerLoadBalancerServer::start_tls_governed(
                &listen, acceptor, router, audit, governance, 256,
            )
            .map_err(|e| format!("failed to bind dagger-lb-rs CNSA 2.0 mTLS listener: {e}"))?
        }
        (None, None, None) => {
            let parsed_listen: SocketAddr = listen
                .parse()
                .map_err(|e| format!("invalid --listen address '{listen}': {e}"))?;
            if !parsed_listen.ip().is_loopback() {
                return Err(format!(
                    "plaintext mode forbidden on non-loopback address '{listen}'; provide --tls-ca, --tls-cert, and --tls-key"
                ));
            }
            DaggerLoadBalancerServer::start_governed(&listen, router, audit, governance, 256)
                .map_err(|e| format!("failed to bind dagger-lb-rs listener: {e}"))?
        }
        _ => {
            return Err(
                "--tls-ca, --tls-cert, and --tls-key must all be specified together".to_string(),
            );
        }
    };
    println!("dagger-lb-rs listening on {}", server.local_addr());

    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("dagger-lb-rs: {msg}");
            ExitCode::FAILURE
        }
    }
}
