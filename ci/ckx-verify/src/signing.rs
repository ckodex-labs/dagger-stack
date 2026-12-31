#![forbid(unsafe_code)]
//! External durable `ML-DSA-87` signing and out-of-band pinned public-key verification helpers.
//!
//! Private seeds never enter this process: durable signing delegates to the `transparency` CLI
//! (`transparency vault sign` or `transparency pki sign-file`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use libdagger_adapters::{MlDsa87Signer, OFFLINE_BUNDLE_CONTEXT, SignedOfflineBundle};
use serde_json::{Value, json};

use crate::{sha256_hex, sha384_hex, unique_temp_dir};

pub const MLDSA87_PUB_RAW_LEN: usize = 2592;
pub const MLDSA87_SIG_RAW_LEN: usize = 4627;

#[derive(Debug, Clone)]
pub enum TransparencyKeySource {
    Vault(String),
    KeychainSeed(String),
    SeedFile(PathBuf),
}

#[derive(Debug, Clone, Default)]
pub enum ReleaseSigner {
    #[default]
    Ephemeral,
    TransparencyExternal {
        source: TransparencyKeySource,
        pub_key_path: PathBuf,
    },
}

#[derive(Debug, Clone)]
pub struct SigningOptions {
    pub require_clean_tree: bool,
    pub signer: ReleaseSigner,
}

impl Default for SigningOptions {
    fn default() -> Self {
        Self {
            require_clean_tree: false,
            signer: ReleaseSigner::Ephemeral,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub require_clean_tree: bool,
    pub trusted_pub_key: Option<PathBuf>,
}

pub struct SignatureArtifacts {
    pub sig_bundle: SignedOfflineBundle,
    pub trusted_root: Value,
    pub signature_mode: &'static str,
    pub signer_pubkey_sha384: String,
    pub signer_key_id: String,
}

/// Loads a raw (2592-byte) or hex-encoded (5184-char) FIPS 204 `ML-DSA-87` verifying key.
pub fn load_mldsa87_pubkey(path: &Path) -> Result<Vec<u8>, String> {
    let bytes =
        fs::read(path).map_err(|e| format!("read ML-DSA-87 pubkey '{}': {e}", path.display()))?;
    if bytes.len() == MLDSA87_PUB_RAW_LEN {
        return Ok(bytes);
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| {
            format!(
                "ML-DSA-87 pubkey '{}' must be {MLDSA87_PUB_RAW_LEN} raw bytes or 5184 hex chars (got {} bytes)",
                path.display(),
                bytes.len()
            )
        })?
        .trim();
    let decoded = hex::decode(text)
        .map_err(|e| format!("decode hex ML-DSA-87 pubkey '{}': {e}", path.display()))?;
    if decoded.len() != MLDSA87_PUB_RAW_LEN {
        return Err(format!(
            "ML-DSA-87 pubkey '{}' decoded to {} bytes (expected {MLDSA87_PUB_RAW_LEN})",
            path.display(),
            decoded.len()
        ));
    }
    Ok(decoded)
}

pub fn domain_key_id(pk_raw: &[u8]) -> String {
    format!("sha384:{}", sha384_hex(pk_raw))
}

pub fn transparency_key_id(pub_key_path: &Path) -> Result<String, String> {
    let out = Command::new("transparency")
        .args(["pki", "key-id", "--pub-key"])
        .arg(pub_key_path)
        .arg("--raw")
        .output()
        .map_err(|e| format!("spawn transparency pki key-id: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "transparency pki key-id failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !id.starts_with("sha384:") || id.len() != 7 + 96 {
        return Err(format!("unexpected transparency key-id output '{id}'"));
    }
    Ok(id)
}

fn sign_via_transparency(
    source: &TransparencyKeySource,
    msg_bytes: &[u8],
    pub_key_path: &Path,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let pk_raw = load_mldsa87_pubkey(pub_key_path)?;
    let work_dir = unique_temp_dir("ckx-transparency-sign");
    fs::create_dir_all(&work_dir).map_err(|e| format!("mkdir '{}': {e}", work_dir.display()))?;
    let msg_path = work_dir.join("msg.bin");
    let sig_path = work_dir.join("sig.bin");
    let write_res = fs::write(&msg_path, msg_bytes);
    if let Err(e) = write_res {
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!("write signing input: {e}"));
    }

    let mut cmd = Command::new("transparency");
    match source {
        TransparencyKeySource::Vault(name) => {
            cmd.args(["vault", "sign", "--name", name]);
        }
        TransparencyKeySource::KeychainSeed(svc) => {
            cmd.args(["pki", "sign-file", "--keychain-seed", svc]);
        }
        TransparencyKeySource::SeedFile(path) => {
            cmd.args(["pki", "sign-file", "--seed-file"]).arg(path);
        }
    }
    let ctx_str = std::str::from_utf8(OFFLINE_BUNDLE_CONTEXT)
        .map_err(|e| format!("OFFLINE_BUNDLE_CONTEXT is not valid UTF-8: {e}"))?;
    cmd.arg("--input")
        .arg(&msg_path)
        .arg("--out")
        .arg(&sig_path)
        .args(["--context", ctx_str, "--raw"]);

    let output = cmd.output();
    let sig_res = match output {
        Ok(out) if out.status.success() => fs::read(&sig_path)
            .map_err(|e| format!("read transparency signature '{}': {e}", sig_path.display())),
        Ok(out) => Err(format!(
            "transparency signing failed ({}): {}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) => Err(format!("spawn transparency CLI: {e}")),
    };
    let _ = fs::remove_dir_all(&work_dir);
    let sig_raw = sig_res?;
    if sig_raw.len() != MLDSA87_SIG_RAW_LEN {
        return Err(format!(
            "transparency returned {} signature bytes (expected {MLDSA87_SIG_RAW_LEN})",
            sig_raw.len()
        ));
    }
    Ok((pk_raw, sig_raw))
}

/// Signs a manifest payload using either an ephemeral dev signer or external `transparency` custody,
/// then cross-verifies the emitted `SignedOfflineBundle` against the generated `trusted-root.json`.
pub fn sign_manifest_bundle(
    signer_spiffe_id: &str,
    artifact_ref_prefix: &str,
    manifest_bytes: &[u8],
    signer_cfg: &ReleaseSigner,
) -> Result<SignatureArtifacts, String> {
    let manifest_sha256 = sha256_hex(manifest_bytes);
    let manifest_sha384 = sha384_hex(manifest_bytes);
    let artifact_ref = format!("{artifact_ref_prefix}@sha256:{manifest_sha256}");
    let sign_msg = format!("{artifact_ref}|{manifest_sha384}");

    let (pk_raw, sig_raw, signature_mode) = match signer_cfg {
        ReleaseSigner::Ephemeral => {
            let dev = MlDsa87Signer::generate_random()
                .map_err(|e| format!("ML-DSA-87 keygen failed: {e}"))?;
            let sig = dev
                .sign_with_context(sign_msg.as_bytes(), OFFLINE_BUNDLE_CONTEXT)
                .map_err(|e| format!("sign manifest: {e}"))?;
            let pk = hex::decode(dev.verifying_key_hex())
                .map_err(|e| format!("decode signer vk: {e}"))?;
            (pk, sig, "local-ephemeral")
        }
        ReleaseSigner::TransparencyExternal {
            source,
            pub_key_path,
        } => {
            let (pk, sig) = sign_via_transparency(source, sign_msg.as_bytes(), pub_key_path)?;
            (pk, sig, "durable-transparency-mldsa87")
        }
    };

    let pk_sha384 = sha384_hex(&pk_raw);
    let sig_bundle = SignedOfflineBundle {
        artifact_digest_ref: artifact_ref.clone(),
        algorithm: "ML-DSA-87".to_string(),
        payload_sha384: manifest_sha384,
        verifying_key_hex: hex::encode(&pk_raw),
        signature_hex: hex::encode(&sig_raw),
    };
    let trusted_root = json!({
        "offlineOnly": true,
        "tufRequired": false,
        "tlogs": [{ "baseUrl": "https://rekor.internal.corp", "hashAlgorithm": "SHA2_384" }],
        "trustedSigners": [{
            "id": signer_spiffe_id,
            "algorithm": "ML-DSA-87",
            "verifyingKeySha384": pk_sha384
        }]
    });

    // Fail closed if the produced signature does not verify with libdagger-adapters.
    let sig_bytes =
        serde_json::to_vec(&sig_bundle).map_err(|e| format!("serialize sig bundle: {e}"))?;
    let root_bytes =
        serde_json::to_vec(&trusted_root).map_err(|e| format!("serialize trusted-root: {e}"))?;
    libdagger_adapters::verify_offline_bundle_and_root(&artifact_ref, &sig_bytes, &root_bytes)
        .map_err(|e| format!("self-verification of emitted ML-DSA-87 signature failed: {e}"))?;

    Ok(SignatureArtifacts {
        sig_bundle,
        trusted_root,
        signature_mode,
        signer_pubkey_sha384: pk_sha384.clone(),
        signer_key_id: format!("sha384:{pk_sha384}"),
    })
}

/// Verifies a `SignedOfflineBundle` against `trusted-root.json` and, when supplied,
/// enforces an exact out-of-band pinned `ML-DSA-87` public verifying key.
pub fn verify_manifest_signature(
    expected_ref: &str,
    sig_bytes: &[u8],
    root_bytes: &[u8],
    trusted_pub_key: Option<&Path>,
) -> Result<(), String> {
    libdagger_adapters::verify_offline_bundle_and_root(expected_ref, sig_bytes, root_bytes)
        .map_err(|e| format!("ML-DSA-87 signature verification failed: {e}"))?;

    if let Some(pin_path) = trusted_pub_key {
        let pinned_raw = load_mldsa87_pubkey(pin_path)?;
        let pinned_hex = hex::encode(&pinned_raw);
        let pinned_sha384 = sha384_hex(&pinned_raw);
        let sig_val: Value =
            serde_json::from_slice(sig_bytes).map_err(|e| format!("parse sig bundle: {e}"))?;
        let bundle_vk = sig_val["verifying_key_hex"].as_str().unwrap_or("");
        if !bundle_vk.eq_ignore_ascii_case(&pinned_hex) {
            return Err(format!(
                "signature verifying_key_hex does not match pinned public key '{}'",
                pin_path.display()
            ));
        }
        let root_val: Value =
            serde_json::from_slice(root_bytes).map_err(|e| format!("parse trusted-root: {e}"))?;
        let trusted_matches = root_val["trustedSigners"].as_array().is_some_and(|arr| {
            arr.iter().any(|entry| {
                entry["algorithm"].as_str() == Some("ML-DSA-87")
                    && entry["verifyingKeySha384"]
                        .as_str()
                        .is_some_and(|h| h.eq_ignore_ascii_case(&pinned_sha384))
            })
        });
        if !trusted_matches {
            return Err(format!(
                "trusted-root.json does not pin expected public key SHA-384 '{pinned_sha384}'"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_repo_root;

    #[test]
    fn pinned_pubkey_verification_rejects_mismatched_self_consistent_signer() {
        let payload = br#"{"test":"ok"}"#;
        let arts = sign_manifest_bundle(
            "spiffe://ckodex.internal/ci/signer/test",
            "registry.internal.corp/test/bundle",
            payload,
            &ReleaseSigner::Ephemeral,
        )
        .unwrap();
        let sig_bytes = serde_json::to_vec(&arts.sig_bundle).unwrap();
        let root_bytes = serde_json::to_vec(&arts.trusted_root).unwrap();
        let expected_ref = format!(
            "registry.internal.corp/test/bundle@sha256:{}",
            sha256_hex(payload)
        );
        // Self-consistent verification passes without out-of-band pin.
        verify_manifest_signature(&expected_ref, &sig_bytes, &root_bytes, None).unwrap();
        // Out-of-band pin to the repo's durable release key MUST reject the ephemeral signer.
        let durable_pub = default_repo_root().join("keys/ckodex-release-mldsa87.pub");
        if durable_pub.is_file() {
            assert!(
                verify_manifest_signature(
                    &expected_ref,
                    &sig_bytes,
                    &root_bytes,
                    Some(&durable_pub)
                )
                .is_err()
            );
        }
    }
}
