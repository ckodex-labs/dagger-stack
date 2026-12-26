//! Air-gapped OCI 1.1 Dagger Module Catalog CLI (Phase 1).

use std::collections::BTreeMap;

use libdagger_adapters::oras::{Cnsa2OrasClient, OciLayerInput, OciTransportConfig};
use regex::Regex;
use serde_json::{Value, json};

use crate::{sha256_hex, sha384_hex};

pub const MODULE_MEDIA_TYPE: &str = "application/vnd.ckodex.dagger.module.v1+json";
const ALLOWED_SECRET_SCHEMES: &[&str] = &[
    "env://",
    "file://",
    "cmd://",
    "vault://",
    "op://",
    "doppler://",
    "aws+sm://",
    "aws+ps://",
    "gcp://",
    "libsecret://",
    "llmconfig://",
];
const ALLOWED_POOLS: &[&str] = &["protected-rw", "isolated-pr-ro", "untrusted-sandbox"];

pub fn validate_manifest(manifest: &Value) -> Result<(), String> {
    let mod_ref = manifest["module_ref"].as_str().unwrap_or("");
    let re = Regex::new(r"^[a-zA-Z0-9._/:+-]+@sha256:[0-9a-f]{64}$")
        .map_err(|e| format!("ref regex: {e}"))?;
    if !re.is_match(mod_ref) {
        return Err(format!(
            "module_ref must be pinned with @sha256:<64-hex>, got '{mod_ref}'"
        ));
    }
    for key in ["module_name", "version"] {
        if manifest[key].as_str().unwrap_or("").trim().is_empty() {
            return Err(format!("manifest missing non-empty '{key}'"));
        }
    }
    let pool = manifest["required_pool"].as_str().unwrap_or("");
    if !ALLOWED_POOLS.contains(&pool) {
        return Err(format!("invalid required_pool '{pool}'"));
    }
    let sboms = manifest
        .get("sbom_formats")
        .and_then(Value::as_array)
        .ok_or_else(|| "manifest must declare 'cyclonedx-1.7' in sbom_formats".to_string())?;
    if !sboms.iter().any(|v| v.as_str() == Some("cyclonedx-1.7")) {
        return Err("manifest must declare 'cyclonedx-1.7' in sbom_formats".to_string());
    }
    let schemes = manifest
        .get("required_secret_schemes")
        .and_then(Value::as_array)
        .ok_or_else(|| "required_secret_schemes must be a list".to_string())?;
    for s in schemes {
        let ss = s.as_str().unwrap_or("");
        if !ALLOWED_SECRET_SCHEMES.contains(&ss) {
            return Err(format!("unsupported secret scheme '{ss}'"));
        }
    }
    let mounts = manifest
        .get("required_mounts")
        .and_then(Value::as_array)
        .ok_or_else(|| "required_mounts must be a list".to_string())?;
    for m in mounts {
        let ms = m.as_str().unwrap_or("");
        if !ms.starts_with('/') || ms.split('/').any(|seg| seg == "..") {
            return Err(format!("invalid mount path '{ms}'"));
        }
    }
    Ok(())
}

pub fn validate_offline_bundle_and_root(
    expected_ref: &str,
    bundle: &Value,
    trusted_root: &Value,
) -> Result<(), String> {
    let bundle_bytes =
        serde_json::to_vec(bundle).map_err(|e| format!("serialize bundle JSON: {e}"))?;
    let root_bytes = serde_json::to_vec(trusted_root)
        .map_err(|e| format!("serialize trusted_root JSON: {e}"))?;
    libdagger_adapters::verify_offline_bundle_and_root(expected_ref, &bundle_bytes, &root_bytes)
        .map_err(|e| format!("offline ML-DSA-87 bundle verification failed: {e}"))
}

pub fn package_descriptor(
    manifest: &Value,
    bundle: &Value,
    trusted_root: &Value,
) -> Result<Value, String> {
    validate_manifest(manifest)?;
    let expected_ref = manifest["module_ref"].as_str().unwrap_or("");
    validate_offline_bundle_and_root(expected_ref, bundle, trusted_root)?;
    let canonical = serde_json::to_vec(&json!({"bundle": bundle, "manifest": manifest}))
        .map_err(|e| format!("canonicalize descriptor: {e}"))?;
    Ok(json!({
        "schemaVersion": 1,
        "mediaType": MODULE_MEDIA_TYPE,
        "digest": {
            "sha256": sha256_hex(&canonical),
            "sha384": sha384_hex(&canonical),
        },
        "size": canonical.len(),
        "manifest": manifest,
        "bundle": bundle,
    }))
}

pub fn verify_descriptor(descriptor: &Value, trusted_root: &Value) -> Result<(), String> {
    if descriptor["mediaType"].as_str() != Some(MODULE_MEDIA_TYPE) {
        return Err(format!(
            "unexpected mediaType '{}'",
            descriptor["mediaType"]
        ));
    }
    let manifest = descriptor
        .get("manifest")
        .filter(|v| v.is_object())
        .ok_or_else(|| "descriptor missing manifest".to_string())?;
    let bundle = descriptor
        .get("bundle")
        .filter(|v| v.is_object())
        .ok_or_else(|| "descriptor missing bundle".to_string())?;
    validate_manifest(manifest)?;
    validate_offline_bundle_and_root(
        manifest["module_ref"].as_str().unwrap_or(""),
        bundle,
        trusted_root,
    )?;

    let canonical = serde_json::to_vec(&json!({"bundle": bundle, "manifest": manifest}))
        .map_err(|e| format!("canonicalize descriptor: {e}"))?;
    let got_256 = sha256_hex(&canonical);
    let got_384 = sha384_hex(&canonical);
    if descriptor.pointer("/digest/sha256").and_then(Value::as_str) != Some(got_256.as_str())
        || descriptor.pointer("/digest/sha384").and_then(Value::as_str) != Some(got_384.as_str())
    {
        return Err("descriptor digest mismatch (tampered payload)".to_string());
    }
    Ok(())
}

/// Pushes a verified module descriptor to an OCI 1.1 registry via `libdagger_adapters::oras`.
pub fn push_to_oci_with_config(
    config: OciTransportConfig,
    repo: &str,
    tag: &str,
    descriptor: &Value,
) -> Result<(String, String), String> {
    let client = Cnsa2OrasClient::new(config).map_err(|e| e.to_string())?;
    let layer_bytes =
        serde_json::to_vec(descriptor).map_err(|e| format!("serialize descriptor: {e}"))?;
    let res = client
        .push_artifact(
            repo,
            tag,
            MODULE_MEDIA_TYPE,
            &[OciLayerInput {
                media_type: MODULE_MEDIA_TYPE.to_string(),
                data: layer_bytes,
                annotations: BTreeMap::new(),
            }],
            BTreeMap::new(),
        )
        .map_err(|e| e.to_string())?;
    let layer_digest = res
        .layer_digests
        .first()
        .cloned()
        .ok_or_else(|| "OCI push returned no layer digest".to_string())?;
    Ok((res.manifest_digest, layer_digest))
}

/// Convenience wrapper for loopback `http://127.0.0.1` registries (rejects non-loopback `http://`).
pub fn push_to_oci(
    registry: &str,
    repo: &str,
    tag: &str,
    descriptor: &Value,
) -> Result<(String, String), String> {
    push_to_oci_with_config(
        OciTransportConfig::loopback_http(registry),
        repo,
        tag,
        descriptor,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_repo_root;
    use std::fs;

    #[test]
    fn verify_descriptor_enforces_real_pinned_mldsa87_signature() {
        let root = default_repo_root();
        let bundle: Value = serde_json::from_slice(
            &fs::read(root.join("specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json"))
                .unwrap(),
        )
        .unwrap();
        let trusted_root: Value = serde_json::from_slice(
            &fs::read(root.join("specs/conformance/airgap-fixtures/trusted-root.json")).unwrap(),
        )
        .unwrap();
        let manifest = json!({
            "module_ref": bundle["artifact_digest_ref"].as_str().unwrap(),
            "module_name": "rust-ci",
            "version": "1.0.0",
            "required_pool": "isolated-pr-ro",
            "required_secret_schemes": ["vault://"],
            "requires_network": false,
            "required_mounts": ["/workspace"],
            "sbom_formats": ["cyclonedx-1.7"]
        });

        let desc = package_descriptor(&manifest, &bundle, &trusted_root).unwrap();
        assert!(verify_descriptor(&desc, &trusted_root).is_ok());

        // Empty signature must fail closed even when descriptor digest is recomputed
        let mut empty_sig = bundle.clone();
        empty_sig["signature_hex"] = json!("");
        let bad_canon =
            serde_json::to_vec(&json!({"bundle": empty_sig, "manifest": manifest})).unwrap();
        let forged_empty = json!({
            "schemaVersion": 1,
            "mediaType": MODULE_MEDIA_TYPE,
            "digest": { "sha256": sha256_hex(&bad_canon), "sha384": sha384_hex(&bad_canon) },
            "size": bad_canon.len(),
            "manifest": manifest,
            "bundle": empty_sig
        });
        assert!(verify_descriptor(&forged_empty, &trusted_root).is_err());

        // Unpinned rogue ML-DSA-87 key must fail closed
        let rogue = libdagger_adapters::MlDsa87Signer::from_seed([0xD4; 32]);
        let msg = format!(
            "{}|{}",
            bundle["artifact_digest_ref"].as_str().unwrap(),
            bundle["payload_sha384"].as_str().unwrap()
        );
        let sig = rogue
            .sign_with_context(msg.as_bytes(), libdagger_adapters::OFFLINE_BUNDLE_CONTEXT)
            .unwrap();
        let mut rogue_bundle = bundle;
        rogue_bundle["verifying_key_hex"] = json!(rogue.verifying_key_hex());
        rogue_bundle["signature_hex"] = json!(hex::encode(sig));
        let rogue_canon =
            serde_json::to_vec(&json!({"bundle": rogue_bundle, "manifest": manifest})).unwrap();
        let forged_rogue = json!({
            "schemaVersion": 1,
            "mediaType": MODULE_MEDIA_TYPE,
            "digest": { "sha256": sha256_hex(&rogue_canon), "sha384": sha384_hex(&rogue_canon) },
            "size": rogue_canon.len(),
            "manifest": manifest,
            "bundle": rogue_bundle
        });
        assert!(verify_descriptor(&forged_rogue, &trusted_root).is_err());
    }

    #[test]
    fn push_to_oci_rejects_non_loopback_plaintext_http() {
        let res = push_to_oci(
            "http://registry.internal.corp:5000",
            "ckodex/mod",
            "v1.0.0",
            &json!({"ok": true}),
        );
        assert!(res.is_err());
    }
}
