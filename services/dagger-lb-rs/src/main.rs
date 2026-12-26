#![forbid(unsafe_code)]

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use dagger_lb_rs::audit::StderrAuditSink;
use dagger_lb_rs::pool_config::{
    DnsPoolWatcher, PoolNodeSpec, build_router_from_sources, parse_upstream_spec,
};
use dagger_lb_rs::proxy::{
    DaggerLoadBalancerServer, ProxyGovernanceConfig, UpstreamTlsSpec, UpstreamTransport,
};
use libdagger_adapters::{
    Cnsa2TlsProfile, DeterministicAirgapAdapter, RotatingSvidSource, SvidWatcherHandle,
    TlsServerConfigSpec,
};
use libdagger_domain::CryptoFipsPort;

fn flag_value(args: &[String], key: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == key).map(|w| w[1].clone())
}

fn flag_values(args: &[String], key: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == key)
        .map(|w| w[1].clone())
        .collect()
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();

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

    if args.iter().any(|a| a == "--self-check") {
        println!(
            "dagger-lb-rs: {} (CMVP #{}) CNSA 2.0 (TLSv1.3 + TLS_AES_256_GCM_SHA384 + MLKEM1024/SecP384r1MLKEM1024) L7 HTTP/1.1+H2 gRPC proxy ready",
            fips.module_name, fips.cmvp_certificate
        );
        return Ok(());
    }

    let listen = flag_value(&args, "--listen").unwrap_or_else(|| "127.0.0.1:8443".to_string());
    let pool_config_path = flag_value(&args, "--pool-config").map(PathBuf::from);
    let rw_dns = flag_value(&args, "--rw-dns");
    let pr_dns = flag_value(&args, "--pr-dns");
    let dns_reload_secs: u64 = match flag_value(&args, "--dns-reload-secs").as_deref() {
        Some(s) => s
            .parse::<u64>()
            .map_err(|e| format!("invalid --dns-reload-secs '{s}': {e}"))?,
        None => 15,
    }
    .max(1);

    let mut rw_specs: Vec<PoolNodeSpec> = Vec::new();
    for (idx, raw) in flag_values(&args, "--rw-upstream").into_iter().enumerate() {
        rw_specs.push(
            parse_upstream_spec(&raw, "engine-rw", idx)
                .map_err(|e| format!("invalid --rw-upstream '{raw}': {e}"))?,
        );
    }
    if let Some(ep) = flag_value(&args, "--upstream") {
        rw_specs.push(
            parse_upstream_spec(&ep, "engine-rw", rw_specs.len())
                .map_err(|e| format!("invalid --upstream '{ep}': {e}"))?,
        );
    }
    let mut pr_specs: Vec<PoolNodeSpec> = Vec::new();
    for (idx, raw) in flag_values(&args, "--pr-upstream").into_iter().enumerate() {
        pr_specs.push(
            parse_upstream_spec(&raw, "engine-pr", idx)
                .map_err(|e| format!("invalid --pr-upstream '{raw}': {e}"))?,
        );
    }

    if pool_config_path.is_none()
        && rw_specs.is_empty()
        && pr_specs.is_empty()
        && rw_dns.is_none()
        && pr_dns.is_none()
    {
        return Err(
            "dagger-lb-rs requires at least one upstream source (--pool-config, --rw-upstream, --pr-upstream, --upstream, --rw-dns, or --pr-dns)"
                .to_string(),
        );
    }

    let r = build_router_from_sources(pool_config_path.as_deref(), &rw_specs, &pr_specs)
        .map_err(|e| format!("failed to build multi-pool router: {e}"))?;
    let router = Arc::new(RwLock::new(r));
    let _dns_watcher = if rw_dns.is_some() || pr_dns.is_some() {
        Some(DnsPoolWatcher::start(
            Arc::clone(&router),
            rw_dns,
            pr_dns,
            Duration::from_secs(dns_reload_secs),
        ))
    } else {
        None
    };

    let tls_ca = flag_value(&args, "--tls-ca");
    let tls_cert = flag_value(&args, "--tls-cert");
    let tls_key = flag_value(&args, "--tls-key");
    let tls_profile = match flag_value(&args, "--tls-profile").as_deref() {
        Some("strict") | None => Cnsa2TlsProfile::Strict,
        Some("transitional") => Cnsa2TlsProfile::TransitionalX509,
        Some(other) => {
            return Err(format!(
                "invalid --tls-profile '{other}': expected strict|transitional"
            ));
        }
    };

    let audit = Arc::new(StderrAuditSink);
    let gate_addr = flag_value(&args, "--gate-addr");
    let upstream_mtls_flag = args.iter().any(|a| a == "--upstream-mtls");
    let up_ca = flag_value(&args, "--upstream-tls-ca").or_else(|| {
        if upstream_mtls_flag {
            tls_ca.clone()
        } else {
            None
        }
    });
    let up_cert = flag_value(&args, "--upstream-tls-cert").or_else(|| {
        if upstream_mtls_flag {
            tls_cert.clone()
        } else {
            None
        }
    });
    let up_key = flag_value(&args, "--upstream-tls-key").or_else(|| {
        if upstream_mtls_flag {
            tls_key.clone()
        } else {
            None
        }
    });
    let up_server_name = flag_value(&args, "--upstream-tls-server-name");
    let upstream_transport = match (up_ca, up_cert, up_key) {
        (Some(ca), Some(cert), Some(key)) => UpstreamTransport::Cnsa2Mtls(UpstreamTlsSpec {
            ca_path: PathBuf::from(ca),
            cert_path: PathBuf::from(cert),
            key_path: PathBuf::from(key),
            profile: tls_profile,
            server_name_override: up_server_name,
        }),
        (None, None, None) => UpstreamTransport::Plaintext,
        _ => return Err("upstream mTLS requires CA, cert, and key paths".to_string()),
    };
    let upstream_timeout_secs: u64 =
        match flag_value(&args, "--upstream-timeout-secs").as_deref() {
            Some(s) => s
                .parse::<u64>()
                .map_err(|e| format!("invalid --upstream-timeout-secs '{s}': {e}"))?,
            None => 3600,
        }
        .max(1);
    let h2_idle_timeout_secs: u64 = match flag_value(&args, "--h2-idle-timeout-secs").as_deref() {
        Some(s) => s
            .parse::<u64>()
            .map_err(|e| format!("invalid --h2-idle-timeout-secs '{s}': {e}"))?,
        None => 3600,
    }
    .max(1);
    let governance = ProxyGovernanceConfig {
        gate_addr,
        upstream: upstream_transport,
        upstream_timeout: Duration::from_secs(upstream_timeout_secs),
        h2_idle_timeout: Duration::from_secs(h2_idle_timeout_secs),
    };

    let svid_reload_secs: u64 = match flag_value(&args, "--svid-reload-secs").as_deref() {
        Some(s) => s
            .parse::<u64>()
            .map_err(|e| format!("invalid --svid-reload-secs '{s}': {e}"))?,
        None => 30,
    }
    .max(1);

    let mut _svid_watcher: Option<SvidWatcherHandle> = None;
    let server = match (tls_ca, tls_cert, tls_key) {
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
