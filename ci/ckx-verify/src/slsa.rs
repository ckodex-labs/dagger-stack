//! SLSA Build Level 3 Compliance Gate (DSSE v1, SLSA v1.0, Immutable Digests, Offline Fixtures).

use std::fs;
use std::path::Path;

use regex::Regex;
use serde_json::Value;

use crate::dmz_stage::{is_synthetic_digest, is_valid_digest};

fn load_slsa_source_enforced_level(root: &Path) -> Result<String, String> {
    let policy_path = root.join("compliance/slsa-source-policy.json");
    let raw = fs::read_to_string(&policy_path)
        .map_err(|e| format!("read compliance/slsa-source-policy.json: {e}"))?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse slsa-source-policy.json: {e}"))?;
    match val["current_enforced_level"].as_str() {
        Some(lvl @ ("SLSA_SOURCE_LEVEL_2_BOOTSTRAP" | "SLSA_SOURCE_LEVEL_3")) => {
            Ok(lvl.to_string())
        }
        other => Err(format!(
            "slsa-source-policy.json invalid current_enforced_level: {other:?}"
        )),
    }
}

pub fn run(root: &Path) -> Result<(), String> {
    let lock: Value = serde_json::from_str(
        &fs::read_to_string(root.join("deploy/image-digests.lock.json"))
            .map_err(|e| format!("read image-digests.lock.json: {e}"))?,
    )
    .map_err(|e| format!("parse image-digests.lock.json: {e}"))?;
    let images = lock["images"]
        .as_object()
        .ok_or_else(|| "missing images in image-digests.lock.json".to_string())?;
    for (name, entry) in images {
        let digest = entry["digest"].as_str().unwrap_or("");
        if !is_valid_digest(digest) || is_synthetic_digest(digest) {
            return Err(format!(
                "SLSA violation: image '{name}' has invalid/synthetic digest '{digest}'"
            ));
        }
    }

    let img_re = Regex::new(r"@(sha256:[0-9a-f]{64})\b").map_err(|e| e.to_string())?;
    for df in [
        "deploy/Dockerfile.ckx-services",
        "deploy/Dockerfile.ckx-runtime",
        "ci/Dockerfile.verify-toolchain",
    ] {
        let txt = fs::read_to_string(root.join(df)).map_err(|e| format!("read {df}: {e}"))?;
        for (idx, line) in txt.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("ARG ") && t.contains("_IMAGE=") {
                let Some(cap) = img_re.captures(t) else {
                    return Err(format!(
                        "SLSA violation: unpinned base image in {df}:{}: {t}",
                        idx + 1
                    ));
                };
                if is_synthetic_digest(&cap[1]) {
                    return Err(format!(
                        "SLSA violation: synthetic base image in {df}:{}: {t}",
                        idx + 1
                    ));
                }
            }
        }
    }

    let bundle_path = root.join("specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json");
    let root_path = root.join("specs/conformance/airgap-fixtures/trusted-root.json");
    let bundle_bytes =
        fs::read(&bundle_path).map_err(|e| format!("read signed-bundle-mldsa87.json: {e}"))?;
    let root_bytes = fs::read(&root_path).map_err(|e| format!("read trusted-root.json: {e}"))?;
    let bundle: Value = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| format!("parse signed-bundle-mldsa87.json: {e}"))?;
    if bundle["algorithm"].as_str() != Some("ML-DSA-87") {
        return Err("SLSA offline fixture must use ML-DSA-87".to_string());
    }
    let expected_ref = bundle["artifact_digest_ref"].as_str().unwrap_or("");
    libdagger_adapters::verify_offline_bundle_and_root(expected_ref, &bundle_bytes, &root_bytes)
        .map_err(|e| {
            format!("SLSA airgap fixture ML-DSA-87 cryptographic verification failed: {e}")
        })?;

    // Inline negative test 1: zeroed signature MUST fail closed
    let mut zero_sig = bundle.clone();
    zero_sig["signature_hex"] = Value::String("0".repeat(9254));
    let zero_bytes =
        serde_json::to_vec(&zero_sig).map_err(|e| format!("serialize zero_sig: {e}"))?;
    if libdagger_adapters::verify_offline_bundle_and_root(expected_ref, &zero_bytes, &root_bytes)
        .is_ok()
    {
        return Err("SLSA negative check failed: zeroed signature was accepted!".to_string());
    }

    // Inline negative test 2: unpinned rogue ML-DSA-87 signer MUST fail closed
    let rogue = libdagger_adapters::MlDsa87Signer::from_seed([0xA7; 32]);
    let p_sha = bundle["payload_sha384"].as_str().unwrap_or("");
    let msg = format!("{expected_ref}|{p_sha}");
    let rogue_sig = rogue
        .sign_with_context(msg.as_bytes(), libdagger_adapters::OFFLINE_BUNDLE_CONTEXT)
        .map_err(|e| format!("rogue sign: {e}"))?;
    let mut rogue_bundle = bundle.clone();
    rogue_bundle["verifying_key_hex"] = Value::String(rogue.verifying_key_hex());
    rogue_bundle["signature_hex"] = Value::String(hex::encode(rogue_sig));
    let rogue_bytes =
        serde_json::to_vec(&rogue_bundle).map_err(|e| format!("serialize rogue: {e}"))?;
    if libdagger_adapters::verify_offline_bundle_and_root(expected_ref, &rogue_bytes, &root_bytes)
        .is_ok()
    {
        return Err(
            "SLSA negative check failed: unpinned rogue ML-DSA-87 key was accepted!".to_string(),
        );
    }

    let troot: Value =
        serde_json::from_slice(&root_bytes).map_err(|e| format!("parse trusted-root.json: {e}"))?;
    if troot["offlineOnly"].as_bool() != Some(true) || troot["tufRequired"].as_bool() != Some(false)
    {
        return Err("trusted-root.json must enforce offlineOnly=true, tufRequired=false".into());
    }
    if troot["derogation"]["authority"]
        .as_str()
        .unwrap_or("")
        .is_empty()
    {
        return Err("trusted-root.json missing derogation authority".into());
    }
    let exp_raw = troot["derogation"]["expiry"].as_str().unwrap_or("");
    let exp_ts = libdagger_adapters::receipt::parse_rfc3339_utc_seconds(exp_raw)
        .map_err(|e| format!("trusted-root.json invalid derogation expiry '{exp_raw}': {e}"))?;
    if exp_ts <= crate::now_unix_s() as i64 {
        return Err(format!(
            "trusted-root.json derogation expiry '{exp_raw}' has expired"
        ));
    }

    let rb_go = fs::read_to_string(root.join("ci/modules/release-bundle/main.go"))
        .map_err(|e| format!("read release-bundle/main.go: {e}"))?;
    for req in [
        "cdxgen --spec-version 1.7",
        "sbom-tools --offline validate",
        "--format spdx",
        "oras\", \"attach\"",
        "cosign\", \"verify\"",
        "--offline=true",
    ] {
        if !rb_go.contains(req) {
            return Err(format!("release-bundle/main.go missing '{req}'"));
        }
    }

    let pipe_rs = fs::read_to_string(root.join("ci/ssdlc-pipeline/src/lib.rs"))
        .map_err(|e| format!("read ci/ssdlc-pipeline/src/lib.rs: {e}"))?;
    for req in [
        "IN_TOTO_STATEMENT_TYPE",
        "SLSA_PROVENANCE_V1_PREDICATE",
        "SLSA_VSA_V1_PREDICATE",
        "DSSE_PAYLOAD_TYPE_IN_TOTO",
        "internalParameters",
        "resolvedDependencies",
        "byproducts",
        "cryptographic-asset",
        "verify_dsse_slsa_v1",
        "verify_dsse_slsa_vsa_v1",
        "load_promoted_image_ref",
    ] {
        if !pipe_rs.contains(req) {
            return Err(format!("ci/ssdlc-pipeline/src/lib.rs missing '{req}'"));
        }
    }
    if pipe_rs.contains("sha256:0000000000000000000000000000000000000000000000000000000000000000") {
        return Err(
            "ci/ssdlc-pipeline/src/lib.rs still contains synthetic sha256:0000... digest".into(),
        );
    }

    // Also verify emitted release bundle & CycloneDX 1.7 CBOM if artifacts/release exists on disk
    let rel_dir = root.join("artifacts/release");
    let rel_status = if rel_dir.join("release-manifest.json").is_file() {
        let rm_bytes = fs::read(rel_dir.join("release-manifest.json"))
            .map_err(|e| format!("read artifacts/release/release-manifest.json: {e}"))?;
        let rm: Value = serde_json::from_slice(&rm_bytes)
            .map_err(|e| format!("parse release-manifest.json: {e}"))?;
        let digest_ref = rm["artifact_digest_ref"].as_str().unwrap_or("");
        let signer_id = rm["signer_spiffe_id"].as_str().unwrap_or("");
        let r_bundle = fs::read(rel_dir.join("bundle.mldsa87.json"))
            .map_err(|e| format!("read artifacts/release/bundle.mldsa87.json: {e}"))?;
        let r_root = fs::read(rel_dir.join("trusted-root.json"))
            .map_err(|e| format!("read artifacts/release/trusted-root.json: {e}"))?;
        libdagger_adapters::verify_offline_bundle_and_root(digest_ref, &r_bundle, &r_root)
            .map_err(|e| format!("release bundle ML-DSA-87 verification failed: {e}"))?;

        let dsse_raw = fs::read_to_string(rel_dir.join("provenance.intoto.jsonl"))
            .map_err(|e| format!("read artifacts/release/provenance.intoto.jsonl: {e}"))?;
        let dsse_env: libdagger_adapters::DsseEnvelope = serde_json::from_str(dsse_raw.trim())
            .map_err(|e| format!("parse DSSE envelope: {e}"))?;
        libdagger_adapters::verify_dsse_slsa_v1(&dsse_env, signer_id, None, &r_root)
            .map_err(|e| format!("release DSSE SLSA v1.0 verification failed: {e}"))?;
        let vsa_path = rel_dir.join("vsa.intoto.jsonl");
        if vsa_path.is_file() {
            let vsa_raw = fs::read_to_string(&vsa_path)
                .map_err(|e| format!("read artifacts/release/vsa.intoto.jsonl: {e}"))?;
            let vsa_env: libdagger_adapters::DsseEnvelope = serde_json::from_str(vsa_raw.trim())
                .map_err(|e| format!("parse VSA DSSE envelope: {e}"))?;
            let expected_source_level = load_slsa_source_enforced_level(root)?;
            libdagger_adapters::verify_dsse_slsa_vsa_v1(
                &vsa_env,
                signer_id,
                &[expected_source_level.as_str()],
                &r_root,
            )
            .map_err(|e| format!("release DSSE SLSA VSA v1.0 verification failed: {e}"))?;
        }

        // Validate CycloneDX 1.7 CBOM vocabulary (official assetType/primitive/numeric oid)
        let cdx: Value = serde_json::from_slice(
            &fs::read(rel_dir.join("sbom.cdx.json"))
                .map_err(|e| format!("read artifacts/release/sbom.cdx.json: {e}"))?,
        )
        .map_err(|e| format!("parse sbom.cdx.json: {e}"))?;
        if cdx["specVersion"].as_str() != Some("1.7") {
            return Err("sbom.cdx.json specVersion must be 1.7".to_string());
        }
        let allowed_prims = [
            "kem",
            "signature",
            "ae",
            "hash",
            "mac",
            "kdf",
            "drbg",
            "block-cipher",
        ];
        let mut cbom_count = 0usize;
        for comp in cdx["components"].as_array().into_iter().flatten() {
            if comp["type"].as_str() == Some("cryptographic-asset") {
                cbom_count += 1;
                let cp = &comp["cryptoProperties"];
                if cp["assetType"].as_str() != Some("algorithm") {
                    return Err(format!(
                        "invalid CBOM assetType '{}' for {}",
                        cp["assetType"], comp["name"]
                    ));
                }
                let prim = cp["algorithmProperties"]["primitive"]
                    .as_str()
                    .unwrap_or("");
                if !allowed_prims.contains(&prim) {
                    return Err(format!(
                        "invalid CBOM primitive '{prim}' for {}",
                        comp["name"]
                    ));
                }
                let oid = cp["oid"].as_str().unwrap_or("");
                if oid.is_empty()
                    || !oid.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                    || !oid.contains('.')
                {
                    return Err(format!(
                        "invalid CBOM numeric oid '{oid}' for {}",
                        comp["name"]
                    ));
                }
            }
        }
        if cbom_count == 0 {
            return Err("sbom.cdx.json missing valid cryptographic-asset CBOM entries".to_string());
        }
        format!("verified(cbom_assets={cbom_count})")
    } else {
        "absent(fixture_verified_only)".to_string()
    };

    println!(
        "SLSA VERIFICATION AUDIT PASSED: pinned_images={}, dsse_v1=enabled, slsa_v1=enabled, cbom=1.7, offline_mldsa87_fixture=crypto_verified, release_artifacts={rel_status}",
        images.len()
    );
    Ok(())
}
