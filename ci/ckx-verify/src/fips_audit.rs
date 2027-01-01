//! FIPS 140-3 (AWS-LC FIPS 4.3.0; NIST CMVP #5596 static, OE applicability under audit via POAM-2026-06) Feature Wiring & Release Fail-Closed Audit Gate.

use std::fs;
use std::path::Path;

use serde_json::Value;

const FIPS_CARGO_MANIFESTS: &[(&str, &str)] = &[
    (
        "client-core/rust/libdagger-adapters/Cargo.toml",
        "client-core/rust/Cargo.lock",
    ),
    (
        "client-core/rust/libdagger-ffi/Cargo.toml",
        "client-core/rust/Cargo.lock",
    ),
    (
        "sdks/rust/dagger-client/Cargo.toml",
        "sdks/rust/dagger-client/Cargo.lock",
    ),
    (
        "services/ckodex-gate/Cargo.toml",
        "services/ckodex-gate/Cargo.lock",
    ),
    (
        "services/dagger-lb-rs/Cargo.toml",
        "services/dagger-lb-rs/Cargo.lock",
    ),
    (
        "services/ckx-cas-proxy/Cargo.toml",
        "services/ckx-cas-proxy/Cargo.lock",
    ),
    (
        "services/ckx-agent-sandbox/Cargo.toml",
        "services/ckx-agent-sandbox/Cargo.lock",
    ),
    (
        "services/ckx-dagger/Cargo.toml",
        "services/ckx-dagger/Cargo.lock",
    ),
    (
        "ci/ssdlc-pipeline/Cargo.toml",
        "ci/ssdlc-pipeline/Cargo.lock",
    ),
];

fn is_hex96(s: &str) -> bool {
    s.len() == 96 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn run(root: &Path) -> Result<(), String> {
    for (manifest_rel, lock_rel) in FIPS_CARGO_MANIFESTS {
        let mtxt = fs::read_to_string(root.join(manifest_rel))
            .map_err(|e| format!("read {manifest_rel}: {e}"))?;
        if !mtxt.contains("fips = [") {
            return Err(format!("missing `fips = [...]` feature in {manifest_rel}"));
        }
        let ltxt =
            fs::read_to_string(root.join(lock_rel)).map_err(|e| format!("read {lock_rel}: {e}"))?;
        if !ltxt.contains("name = \"aws-lc-fips-sys\"") {
            return Err(format!("missing locked aws-lc-fips-sys in {lock_rel}"));
        }
    }

    let aws_manifest: Value = serde_json::from_str(
        &fs::read_to_string(root.join("third_party/aws-lc-fips/MANIFEST.json"))
            .map_err(|e| format!("read third_party/aws-lc-fips/MANIFEST.json: {e}"))?,
    )
    .map_err(|e| format!("parse third_party/aws-lc-fips/MANIFEST.json: {e}"))?;
    if aws_manifest["module"].as_str() != Some("AWS-LC FIPS 4") {
        return Err("aws-lc-fips MANIFEST.json module must be 'AWS-LC FIPS 4'".to_string());
    }
    if aws_manifest["cmvp_certificate"].as_str() != Some("5596") {
        return Err("aws-lc-fips MANIFEST.json cmvp_certificate must be '5596'".to_string());
    }
    if aws_manifest["cmvp_applicability_status"].as_str() != Some("UNDER_AUDIT_POAM_2026_06") {
        return Err(
            "aws-lc-fips MANIFEST.json cmvp_applicability_status must be 'UNDER_AUDIT_POAM_2026_06'"
                .to_string(),
        );
    }
    if aws_manifest["staging_state"].as_str() != Some("VERIFIED_DMZ_TARBALL") {
        return Err(
            "aws-lc-fips MANIFEST.json staging_state must be 'VERIFIED_DMZ_TARBALL'".to_string(),
        );
    }
    let sha384 = aws_manifest["tarball_sha384"].as_str().unwrap_or("");
    if !is_hex96(sha384) {
        return Err(format!(
            "aws-lc-fips MANIFEST.json invalid tarball_sha384: '{sha384}'"
        ));
    }

    let df_svc = fs::read_to_string(root.join("deploy/Dockerfile.ckx-services"))
        .map_err(|e| format!("read Dockerfile.ckx-services: {e}"))?;
    if !df_svc.contains("ARG CARGO_FEATURES=fips") {
        return Err("deploy/Dockerfile.ckx-services must default ARG CARGO_FEATURES=fips".into());
    }

    let ossl_cnf = fs::read_to_string(root.join("deploy/openssl-fips/openssl-fips.cnf"))
        .map_err(|e| format!("read deploy/openssl-fips/openssl-fips.cnf: {e}"))?;
    for req in [
        "fips = fips_sect",
        "default_properties = fips=yes",
        "activate = 1",
    ] {
        if !ossl_cnf.contains(req) {
            return Err(format!(
                "deploy/openssl-fips/openssl-fips.cnf missing '{req}'"
            ));
        }
    }
    if ossl_cnf.contains("legacy_sect") {
        return Err("deploy/openssl-fips/openssl-fips.cnf must not enable legacy provider".into());
    }

    let df_zig = fs::read_to_string(root.join("deploy/Dockerfile.ckx-zig-fips"))
        .map_err(|e| format!("read deploy/Dockerfile.ckx-zig-fips: {e}"))?;
    for req in ["enable-fips", "fipsinstall", "-Dfips=true", "OPENSSL_CONF="] {
        if !df_zig.contains(req) {
            return Err(format!("deploy/Dockerfile.ckx-zig-fips missing '{req}'"));
        }
    }

    let pipe_rs = fs::read_to_string(root.join("ci/ssdlc-pipeline/src/lib.rs"))
        .map_err(|e| format!("read ci/ssdlc-pipeline/src/lib.rs: {e}"))?;
    for req in ["GOFIPS140", "fips140=only", "--features", "-Dfips=true"] {
        if !pipe_rs.contains(req) {
            return Err(format!("ci/ssdlc-pipeline/src/lib.rs missing '{req}'"));
        }
    }

    let adapters_raw =
        fs::read_to_string(root.join("client-core/rust/libdagger-adapters/src/lib.rs"))
            .map_err(|e| format!("read libdagger-adapters/src/lib.rs: {e}"))?;
    let adapters = crate::strip_rust_cfg_test_blocks(&adapters_raw);
    if !adapters.contains("not(feature = \"fips\"), not(debug_assertions)")
        || !adapters.contains("aws_lc_rs::try_fips_mode()")
    {
        return Err(
            "libdagger-adapters must fail closed in release builds without --features fips".into(),
        );
    }
    if adapters.contains("5314") {
        return Err(
            "libdagger-adapters must not reference legacy CMVP #5314 for AWS-LC FIPS 4.3.0".into(),
        );
    }
    if adapters.contains("cmvp_certificate: \"5596\".to_string()") {
        return Err(
            "libdagger-adapters must not emit unqualified CMVP #5596 validation while POAM-2026-06 is open (use 5596-UNVERIFIED-OE)".into(),
        );
    }
    if adapters.contains("module_name: \"AWS-LC FIPS\"") {
        return Err(
            "libdagger-adapters must not label non-FIPS debug builds as 'AWS-LC FIPS'".into(),
        );
    }
    if let Some(idx) = adapters.find("cfg(all(not(feature = \"fips\"), debug_assertions))") {
        let debug_block: String = adapters[idx..]
            .lines()
            .take(12)
            .collect::<Vec<_>>()
            .join("\n");
        if debug_block.contains("post_verified: true") {
            return Err(
                "libdagger-adapters non-FIPS debug build must not return post_verified: true"
                    .into(),
            );
        }
    }

    let ffi_raw = fs::read_to_string(root.join("client-core/rust/libdagger-ffi/src/lib.rs"))
        .map_err(|e| format!("read libdagger-ffi/src/lib.rs: {e}"))?;
    let ffi = crate::strip_rust_cfg_test_blocks(&ffi_raw);
    if ffi.contains("b\"AWS-LC FIPS\\0\"") {
        return Err(
            "libdagger-ffi must not hardcode static AWS-LC FIPS module name across non-FIPS builds"
                .into(),
        );
    }

    let gate_srv_raw = fs::read_to_string(root.join("services/ckodex-gate/src/server.rs"))
        .map_err(|e| format!("read services/ckodex-gate/src/server.rs: {e}"))?;
    let gate_srv = crate::strip_rust_cfg_test_blocks(&gate_srv_raw);
    if gate_srv.contains("fips_module: \"AWS-LC FIPS\"") {
        return Err("ckodex-gate server.rs must not hardcode fips_module: \"AWS-LC FIPS\"".into());
    }

    for sts in [
        "deploy/kata-cloud-hypervisor/statefulset-template.yaml",
        "deploy/kata-cloud-hypervisor/statefulset-isolated-pr-ro.yaml",
        "deploy/kata-cloud-hypervisor/statefulset-untrusted-sandbox.yaml",
    ] {
        let txt = fs::read_to_string(root.join(sts)).map_err(|e| format!("read {sts}: {e}"))?;
        if !txt.contains("fips140=only") {
            return Err(format!("{sts} missing GODEBUG=fips140=only"));
        }
    }

    println!(
        "FIPS 140-3 AUDIT PASSED: rust_crates={}, module=AWS-LC-FIPS-4.3.0, cmvp_ref=5596 (UNDER_AUDIT_POAM_2026_06), release_fail_closed=true, truthful_debug_label=true, kata_fips140_only=3/3",
        FIPS_CARGO_MANIFESTS.len()
    );
    Ok(())
}
