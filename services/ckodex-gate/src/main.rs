#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ckodex_gate::CkodexGateServer;
use libdagger_adapters::{DeterministicAirgapAdapter, MlDsa87Signer, TrustStoreGuard};
use libdagger_domain::CryptoFipsPort;

#[derive(Default)]
struct CliConfig {
    health_check: Option<String>,
    ca_bundle: Option<String>,
    listen: Option<String>,
    gate_bridge_socket: Option<String>,
    trusted_root: Option<String>,
    self_check: bool,
    allow_non_loopback: bool,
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

fn parse_cli(args: &[String]) -> Result<CliConfig, String> {
    let mut cfg = CliConfig::default();
    let mut idx = 1usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--health-check" => {
                next_flag_value(args, &mut idx, "--health-check", &mut cfg.health_check)?;
            }
            "--ca-bundle" => {
                next_flag_value(args, &mut idx, "--ca-bundle", &mut cfg.ca_bundle)?;
            }
            "--listen" => {
                next_flag_value(args, &mut idx, "--listen", &mut cfg.listen)?;
            }
            "--gate-bridge-socket" => {
                next_flag_value(
                    args,
                    &mut idx,
                    "--gate-bridge-socket",
                    &mut cfg.gate_bridge_socket,
                )?;
            }
            "--trusted-root" => {
                next_flag_value(args, &mut idx, "--trusted-root", &mut cfg.trusted_root)?;
            }
            "--self-check" => {
                if cfg.self_check {
                    return Err("duplicate flag '--self-check'".to_string());
                }
                cfg.self_check = true;
                idx += 1;
            }
            "--allow-non-loopback" => {
                if cfg.allow_non_loopback {
                    return Err("duplicate flag '--allow-non-loopback'".to_string());
                }
                cfg.allow_non_loopback = true;
                idx += 1;
            }
            other => {
                return Err(format!("unknown argument '{other}'"));
            }
        }
    }
    if cfg.health_check.is_some() && cfg.self_check {
        return Err("--health-check and --self-check are mutually exclusive".to_string());
    }
    Ok(cfg)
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
        spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
        simulate_post_failure: false,
    };
    let fips = adapter
        .verify_fips_post()
        .map_err(|e| format!("FIPS 140-3 POST attestation failed: {e}"))?;
    #[cfg(any(feature = "fips", not(debug_assertions)))]
    if !fips.post_verified || fips.fips_version == 0 {
        return Err("FIPS 140-3 POST must be verified".to_string());
    }

    if let Some(ca_path) = cfg.ca_bundle.as_deref() {
        let pem = fs::read(ca_path)
            .map_err(|e| format!("failed to read --ca-bundle '{ca_path}': {e}"))?;
        let report = TrustStoreGuard::audit_pem_bundle(&pem)
            .map_err(|e| format!("Stage 5.2 PKI trust-store audit failed: {e}"))?;
        if !report.clean {
            return Err(format!(
                "compromised CA detected in --ca-bundle '{ca_path}'; refusing startup"
            ));
        }
    }

    let signer = Arc::new(
        MlDsa87Signer::generate_random()
            .map_err(|e| format!("failed to initialize ML-DSA-87 gate signer: {e}"))?,
    );

    if cfg.self_check {
        ckodex_gate::self_check_time_guard(&signer)?;
        println!(
            "ckodex-gate: {} (CMVP #{}) + ML-DSA-87 sidecar gate ready (vk={}..., time_guard=ok)",
            fips.module_name,
            fips.cmvp_certificate,
            &signer.verifying_key_hex()[..16]
        );
        return Ok(());
    }

    let listen = cfg.listen.unwrap_or_else(|| "127.0.0.1:9090".to_string());
    let parsed: SocketAddr = listen
        .parse()
        .map_err(|e| format!("invalid --listen address '{listen}': {e}"))?;
    if !cfg.allow_non_loopback && !parsed.ip().is_loopback() {
        return Err(format!(
            "ckodex-gate sidecar refuses non-loopback bind '{listen}' without --allow-non-loopback"
        ));
    }

    let gate_bridge_socket = cfg
        .gate_bridge_socket
        .or_else(|| {
            env::var("CKX_GATE_BRIDGE_SOCKET")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .map(PathBuf::from);
    let trusted_root_bytes = if let Some(tr_path) = cfg.trusted_root.or_else(|| {
        env::var("CKX_TRUSTED_ROOT_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
    }) {
        let bytes = fs::read(&tr_path)
            .map_err(|e| format!("failed to read --trusted-root '{tr_path}': {e}"))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| format!("--trusted-root '{tr_path}' must be valid UTF-8 JSON"))?;
        libdagger_adapters::validate_trusted_root_structured(text)
            .map_err(|e| format!("invalid --trusted-root '{tr_path}': {e}"))?;
        Some(bytes)
    } else {
        None
    };

    let server = CkodexGateServer::start_with_config(
        &listen,
        signer,
        256,
        gate_bridge_socket,
        trusted_root_bytes,
    )
    .map_err(|e| format!("failed to bind ckodex-gate sidecar listener: {e}"))?;
    println!("ckodex-gate listening on {}", server.local_addr());

    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ckodex-gate: {msg}");
            ExitCode::FAILURE
        }
    }
}
