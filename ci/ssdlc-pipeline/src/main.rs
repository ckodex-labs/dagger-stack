#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::PathBuf;
use std::process;

use ckx_release::lifecycle_ci::{LifecycleCiConfig, run_dogfood_lifecycle_ci};
use ckx_release::{PipelineConfig, run_ssdlc_release_pipeline};

struct CliArgs {
    flags: BTreeSet<String>,
    values: BTreeMap<String, String>,
    artifacts: Vec<String>,
}

impl CliArgs {
    fn parse(
        args: &[String],
        allowed_flags: &[&str],
        allowed_values: &[&str],
        allow_multi_artifact: bool,
    ) -> Result<Self, String> {
        let mut flags = BTreeSet::new();
        let mut values = BTreeMap::new();
        let mut artifacts = Vec::new();
        let mut i = 0usize;
        while i < args.len() {
            let tok = args[i].as_str();
            if allowed_flags.contains(&tok) {
                flags.insert(tok.to_string());
                i += 1;
            } else if allow_multi_artifact && tok == "--artifact" {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for flag '--artifact'".to_string())?;
                artifacts.push(val.clone());
                i += 2;
            } else if allowed_values.contains(&tok) {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for flag '{tok}'"))?;
                if values.insert(tok.to_string(), val.clone()).is_some() {
                    return Err(format!("duplicate flag '{tok}'"));
                }
                i += 2;
            } else {
                return Err(format!("unknown argument '{tok}'"));
            }
        }
        Ok(Self {
            flags,
            values,
            artifacts,
        })
    }

    fn val(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    fn has(&self, key: &str) -> bool {
        self.flags.contains(key)
    }
}

fn run_lifecycle(args: &[String]) {
    let parsed = match CliArgs::parse(
        args,
        &["--offline-loopback"],
        &["--repo-root", "--out-dir", "--engine-uri", "--mode"],
        false,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("lifecycle argument error: {e}");
            process::exit(2);
        }
    };
    let mut cfg = LifecycleCiConfig::default();
    if let Some(r) = parsed.val("--repo-root") {
        cfg.repo_root = PathBuf::from(r);
    }
    if let Some(o) = parsed.val("--out-dir") {
        cfg.out_dir = PathBuf::from(o);
    }
    if let Some(u) = parsed.val("--engine-uri") {
        cfg.engine_uri = Some(u.to_string());
        cfg.offline_loopback = false;
    }
    if parsed.has("--offline-loopback") {
        if parsed.val("--engine-uri").is_some() {
            eprintln!("lifecycle argument error: --offline-loopback conflicts with --engine-uri");
            process::exit(2);
        }
        cfg.offline_loopback = true;
    }
    if let Some(m) = parsed.val("--mode") {
        cfg.release_mode = m.to_string();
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
    let parsed = match CliArgs::parse(
        &args[1..],
        &[],
        &[
            "--repo-root",
            "--out-dir",
            "--version",
            "--engine-uri",
            "--mode",
            "--signing-key-seed-file",
        ],
        true,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("argument error: {e}");
            process::exit(2);
        }
    };

    let repo_root = parsed
        .val("--repo-root")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let mut cfg = match PipelineConfig::for_repo(&repo_root) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("SSDLC RELEASE CONFIG ERROR: {e}");
            process::exit(2);
        }
    };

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

    if let Some(o) = parsed.val("--out-dir") {
        cfg.out_dir = PathBuf::from(o);
    }
    if let Some(v) = parsed.val("--version") {
        if v.trim().is_empty() {
            eprintln!("invalid --version: must be non-empty");
            process::exit(2);
        }
        cfg.release_version = v.to_string();
    }
    if let Some(u) = parsed.val("--engine-uri") {
        cfg.engine_uri = u.to_string();
    }
    if let Some(m) = parsed.val("--mode") {
        cfg.release_mode = m.to_string();
    }
    if let Some(s) = parsed.val("--signing-key-seed-file") {
        cfg.signing_key_seed_file = Some(PathBuf::from(s));
    }
    cfg.extra_artifacts = parsed.artifacts;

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
