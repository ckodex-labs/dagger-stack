#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ckodex_gate::CkodexGateServer;
use libdagger_adapters::{DeterministicAirgapAdapter, MlDsa87Signer, TrustStoreGuard};
use libdagger_domain::CryptoFipsPort;

fn flag_value(args: &[String], key: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == key).map(|w| w[1].clone())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();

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

    if let Some(ca_path) = flag_value(&args, "--ca-bundle") {
        let pem = fs::read(&ca_path)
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

    if args.iter().any(|a| a == "--self-check") {
        ckodex_gate::self_check_time_guard(&signer)?;
        println!(
            "ckodex-gate: {} (CMVP #{}) + ML-DSA-87 sidecar gate ready (vk={}..., time_guard=ok)",
            fips.module_name,
            fips.cmvp_certificate,
            &signer.verifying_key_hex()[..16]
        );
        return Ok(());
    }

    let listen = flag_value(&args, "--listen").unwrap_or_else(|| "127.0.0.1:9090".to_string());
    let allow_non_loopback = args.iter().any(|a| a == "--allow-non-loopback");
    let parsed: SocketAddr = listen
        .parse()
        .map_err(|e| format!("invalid --listen address '{listen}': {e}"))?;
    if !allow_non_loopback && !parsed.ip().is_loopback() {
        return Err(format!(
            "ckodex-gate sidecar refuses non-loopback bind '{listen}' without --allow-non-loopback"
        ));
    }

    let gate_bridge_socket = flag_value(&args, "--gate-bridge-socket")
        .or_else(|| {
            env::var("CKX_GATE_BRIDGE_SOCKET")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .map(PathBuf::from);
    let trusted_root_bytes = if let Some(tr_path) =
        flag_value(&args, "--trusted-root").or_else(|| {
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
