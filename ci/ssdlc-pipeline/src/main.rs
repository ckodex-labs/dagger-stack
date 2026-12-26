#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process;

use ckx_release::lifecycle_ci::{LifecycleCiConfig, run_dogfood_lifecycle_ci};
use ckx_release::{PipelineConfig, run_ssdlc_release_pipeline};

fn run_lifecycle(args: &[String]) {
    let mut cfg = LifecycleCiConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" if i + 1 < args.len() => {
                cfg.repo_root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--out-dir" if i + 1 < args.len() => {
                cfg.out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--engine-uri" if i + 1 < args.len() => {
                cfg.engine_uri = Some(args[i + 1].clone());
                cfg.offline_loopback = false;
                i += 2;
            }
            "--offline-loopback" => {
                cfg.offline_loopback = true;
                i += 1;
            }
            "--mode" if i + 1 < args.len() => {
                cfg.release_mode = args[i + 1].clone();
                i += 2;
            }
            other => {
                eprintln!("unknown lifecycle argument: {other}");
                process::exit(2);
            }
        }
    }
    match run_dogfood_lifecycle_ci(&cfg) {
        Ok(rep) => {
            println!(
                "DOGFOOD LIFECYCLE CI PASSED: waves={} nodes={} fan_in_complete={} auth={} recovery={} retirement={} merkle={}...",
                rep.waves.len(),
                rep.nodes.len(),
                rep.fan_in_complete,
                rep.release_authorization,
                rep.recovery_decision,
                rep.retirement_decision,
                &rep.merkle_root_sha384[..16]
            );
            println!(
                "  Report      : {}",
                cfg.out_dir
                    .join("lifecycle-assurance-report.json")
                    .display()
            );
            println!("  Receipt     : {}", rep.receipt_file);
            println!("  OCI Layout  : {}", rep.oci_layout_dir);
        }
        Err(e) => {
            eprintln!("DOGFOOD LIFECYCLE CI FAILED: {e}");
            process::exit(1);
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("lifecycle") {
        run_lifecycle(&args[2..]);
        return;
    }
    let mut cfg = PipelineConfig::default();

    if let Ok(port) = env::var("DAGGER_SESSION_PORT") {
        let trimmed = port.trim();
        if !trimmed.is_empty() {
            match trimmed.parse::<u16>() {
                Ok(p) if p > 0 => cfg.engine_uri = format!("http://127.0.0.1:{p}/query"),
                _ => {
                    eprintln!(
                        "invalid DAGGER_SESSION_PORT '{trimmed}': expected integer 1..=65535"
                    );
                    process::exit(2);
                }
            }
        }
    }

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" if i + 1 < args.len() => {
                cfg.repo_root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--out-dir" if i + 1 < args.len() => {
                cfg.out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--version" if i + 1 < args.len() => {
                cfg.release_version = args[i + 1].clone();
                i += 2;
            }
            "--engine-uri" if i + 1 < args.len() => {
                cfg.engine_uri = args[i + 1].clone();
                i += 2;
            }
            "--mode" if i + 1 < args.len() => {
                cfg.release_mode = args[i + 1].clone();
                i += 2;
            }
            "--signing-key-seed-file" if i + 1 < args.len() => {
                cfg.signing_key_seed_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--artifact" if i + 1 < args.len() => {
                cfg.extra_artifacts.push(args[i + 1].clone());
                i += 2;
            }
            other => {
                eprintln!("unknown argument: {other}");
                process::exit(2);
            }
        }
    }

    match run_ssdlc_release_pipeline(&cfg) {
        Ok(report) => {
            println!(
                "RELEASE PROMOTED ({}): engine={} fips={} v{} regorus_denies={} stages={} merkle_root={}... ref={}",
                report.release_version,
                report.dagger_engine_version,
                report.fips_module_name,
                report.fips_version,
                report.regorus_policy_denies,
                report.stage_receipts.len(),
                &report.merkle_root_sha384[..16],
                report.artifact_digest_ref
            );
            println!("  CycloneDX 1.7 : {}", report.files.cyclonedx_1_7);
            println!("  SPDX 2.3      : {}", report.files.spdx_2_3);
            println!("  SLSA v1.0     : {}", report.files.slsa_provenance_v1);
            println!("  DSSE SLSA L3  : {}", report.files.dsse_provenance_intoto);
            println!("  DSSE VSA v1.0 : {}", report.files.dsse_vsa_intoto);
            println!("  ML-DSA-87     : {}", report.files.mldsa87_bundle);
            println!("  Trusted Root  : {}", report.files.trusted_root);
            println!("  Manifest      : {}", report.files.release_manifest);
        }
        Err(e) => {
            eprintln!("SSDLC RELEASE GATE FAILED: {e}");
            process::exit(1);
        }
    }
}
