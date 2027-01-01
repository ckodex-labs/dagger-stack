#![forbid(unsafe_code)]
//! FIPS 204 `ML-DSA-87` Execution Receipts, structured RFC 8615 JWKS /
//! `trusted_root.json` validation, and offline SLSA Level 3 verification.

use std::collections::BTreeMap;
use std::fs;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature;
use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa87, Seed, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use libdagger_domain::{
    DomainError, is_synthetic_digest, sha384_hex, validate_immutable_digest_ref,
    validate_jwks_json, validate_trusted_root_json,
};

/// Fixed byte length of a FIPS 204 `ML-DSA-87` signature.
pub const MLDSA87_SIG_LEN: usize = 4627;

/// Domain separation context for CNSA 2.0 `libdagger` receipts.
pub const RECEIPT_CONTEXT: &[u8] = b"ckodex.libdagger.receipt.v1";

/// Domain separation context for offline SLSA L3 / OCI 1.1 bundles.
pub const OFFLINE_BUNDLE_CONTEXT: &[u8] = b"ckodex.libdagger.slsa.bundle.v1";

/// Standard in-toto Statement v1 type URI.
pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// Standard SLSA Provenance v1.0 predicate type URI.
pub const SLSA_PROVENANCE_V1_PREDICATE: &str = "https://slsa.dev/provenance/v1";

/// Standard SLSA Verification Summary Attestation (VSA) v1.0 predicate type URI.
pub const SLSA_VSA_V1_PREDICATE: &str = "https://slsa.dev/verification_summary/v1";

/// Standard DSSE payloadType for in-toto statements.
pub const DSSE_PAYLOAD_TYPE_IN_TOTO: &str = "application/vnd.in-toto+json";

/// Domain separation context for CNSA 2.0 `ML-DSA-87` DSSE SLSA L3 envelopes.
pub const DSSE_SLSA_CONTEXT: &[u8] = b"ckodex.libdagger.dsse.slsa.v1";

/// Single signature entry inside a DSSE v1 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
    pub alg: String,
    pub verifying_key_hex: String,
}

/// Standard DSSE v1 envelope carrying a base64-encoded in-toto Statement v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

/// Computes the DSSE Pre-Authentication Encoding (PAE):
/// `"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload`.
#[must_use]
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn is_valid_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Verifies a CNSA 2.0 `ML-DSA-87` DSSE v1 envelope containing an in-toto Statement v1
/// with a SLSA Provenance v1.0 predicate (Build Level 3 requirements) against a pinned
/// `trusted_root.json`. Signatures MUST use standard Base64 encoding per DSSE v1 spec.
pub fn verify_dsse_slsa_v1(
    envelope: &DsseEnvelope,
    expected_builder_id: &str,
    expected_subject_sha256: Option<&str>,
    trusted_root_bytes: &[u8],
) -> Result<serde_json::Value, DomainError> {
    if envelope.payload_type != DSSE_PAYLOAD_TYPE_IN_TOTO {
        return Err(DomainError::SlsaUnverified(format!(
            "DSSE payloadType must be '{DSSE_PAYLOAD_TYPE_IN_TOTO}', got '{}'",
            envelope.payload_type
        )));
    }
    if envelope.signatures.is_empty() {
        return Err(DomainError::SlsaUnverified(
            "DSSE envelope must contain at least one signature".to_string(),
        ));
    }
    let root_str = std::str::from_utf8(trusted_root_bytes).map_err(|_| {
        DomainError::SlsaUnverified("trusted_root.json must be valid UTF-8 JSON".to_string())
    })?;
    let trusted_signers = validate_trusted_root_structured(root_str)?;
    let payload_bytes = crate::http::decode_base64(&envelope.payload)
        .map_err(|_| DomainError::SlsaUnverified("DSSE payload is not valid base64".to_string()))?;
    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);

    for sig_entry in &envelope.signatures {
        if sig_entry.alg != "ML-DSA-87" {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "forbidden DSSE signature algorithm '{}'",
                sig_entry.alg
            )));
        }
        let pk = hex::decode(&sig_entry.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad DSSE vk hex: {e}")))?;
        let pk_sha384 = sha384_hex(&pk);
        let pinned = trusted_signers.iter().any(|s| {
            s.algorithm == "ML-DSA-87" && s.verifying_key_sha384.eq_ignore_ascii_case(&pk_sha384)
        });
        if !pinned {
            return Err(DomainError::SlsaUnverified(format!(
                "DSSE signer key sha384:{pk_sha384} is not pinned in trusted_root.json trustedSigners"
            )));
        }
        let sig = crate::http::decode_base64(&sig_entry.sig).map_err(|_| {
            DomainError::SlsaUnverified(
                "DSSE signature must be standard Base64 encoded".to_string(),
            )
        })?;
        if sig.len() != MLDSA87_SIG_LEN {
            return Err(DomainError::SlsaUnverified(format!(
                "DSSE ML-DSA-87 signature must decode to {MLDSA87_SIG_LEN} bytes, got {}",
                sig.len()
            )));
        }
        MlDsa87Signer::verify_with_context(&pk, &pae, DSSE_SLSA_CONTEXT, &sig)?;
    }

    let stmt: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| DomainError::SlsaUnverified(format!("invalid in-toto JSON: {e}")))?;
    if stmt["_type"].as_str() != Some(IN_TOTO_STATEMENT_TYPE) {
        return Err(DomainError::SlsaUnverified(format!(
            "in-toto _type must be '{IN_TOTO_STATEMENT_TYPE}'"
        )));
    }
    if stmt["predicateType"].as_str() != Some(SLSA_PROVENANCE_V1_PREDICATE) {
        return Err(DomainError::SlsaUnverified(format!(
            "predicateType must be '{SLSA_PROVENANCE_V1_PREDICATE}'"
        )));
    }
    let subjects = stmt["subject"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| {
            DomainError::SlsaUnverified("SLSA statement missing subjects".to_string())
        })?;
    let mut found_expected = expected_subject_sha256.is_none();
    for subj in subjects {
        let s256 = subj["digest"]["sha256"].as_str().unwrap_or("");
        let s384 = subj["digest"]["sha384"].as_str().unwrap_or("");
        if !is_valid_hex_len(s256, 64) || is_synthetic_digest(s256) {
            return Err(DomainError::SlsaUnverified(
                "SLSA subject has missing/invalid/synthetic sha256 digest".to_string(),
            ));
        }
        if !is_valid_hex_len(s384, 96) || is_synthetic_digest(s384) {
            return Err(DomainError::SlsaUnverified(
                "SLSA subject has missing/invalid/synthetic sha384 digest".to_string(),
            ));
        }
        if expected_subject_sha256 == Some(s256) {
            found_expected = true;
        }
    }
    if !found_expected {
        return Err(DomainError::SlsaUnverified(
            "expected subject sha256 digest not found in SLSA statement".to_string(),
        ));
    }

    let bdef = &stmt["predicate"]["buildDefinition"];
    if bdef["buildType"].as_str().unwrap_or("").is_empty() {
        return Err(DomainError::SlsaUnverified(
            "SLSA buildDefinition.buildType is required".to_string(),
        ));
    }
    if bdef["externalParameters"]["offline"].as_bool() != Some(true) {
        return Err(DomainError::SlsaUnverified(
            "SLSA externalParameters.offline must be true".to_string(),
        ));
    }
    let ip = &bdef["internalParameters"];
    let release_mode = ip["releaseMode"].as_str();
    let achieved_level = ip["achievedSlsaBuildLevel"]
        .as_u64()
        .or_else(|| ip["slsaBuildLevel"].as_u64());
    match release_mode {
        Some("local-dogfood") => {
            if ip["hermetic"].as_bool() == Some(true) {
                return Err(DomainError::SlsaUnverified(
                    "local-dogfood provenance must not falsely claim hermetic=true".to_string(),
                ));
            }
            if achieved_level.is_some_and(|l| l >= 3) {
                return Err(DomainError::SlsaUnverified(
                    "local-dogfood provenance must not claim SLSA Build Level 3".to_string(),
                ));
            }
        }
        Some("enclave-release") => {
            if ip["hermetic"].as_bool() != Some(true)
                || ip["networkIsolated"].as_bool() != Some(true)
                || ip["fips140Enforced"].as_bool() != Some(true)
            {
                return Err(DomainError::SlsaUnverified(
                    "enclave-release provenance requires hermetic=true, networkIsolated=true, fips140Enforced=true"
                        .to_string(),
                ));
            }
            if ip["signerIsolation"].as_str() == Some("local-dogfood-signer") {
                return Err(DomainError::SlsaUnverified(
                    "enclave-release provenance must not use local-dogfood-signer".to_string(),
                ));
            }
        }
        None => {
            if ip["hermetic"].as_bool() != Some(true) {
                return Err(DomainError::SlsaUnverified(
                    "SLSA internalParameters.hermetic must be true".to_string(),
                ));
            }
        }
        Some(other) => {
            return Err(DomainError::SlsaUnverified(format!(
                "unknown SLSA internalParameters.releaseMode '{other}'"
            )));
        }
    }
    let deps = bdef["resolvedDependencies"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| {
            DomainError::SlsaUnverified(
                "SLSA buildDefinition.resolvedDependencies must be non-empty".to_string(),
            )
        })?;
    for dep in deps {
        let uri = dep["uri"].as_str().unwrap_or("");
        let d256 = dep["digest"]["sha256"].as_str().unwrap_or("");
        if uri.is_empty() || !is_valid_hex_len(d256, 64) || is_synthetic_digest(d256) {
            return Err(DomainError::SlsaUnverified(format!(
                "SLSA resolvedDependency '{uri}' has invalid or synthetic sha256 digest"
            )));
        }
    }

    let rdet = &stmt["predicate"]["runDetails"];
    let builder_id = rdet["builder"]["id"].as_str().unwrap_or("");
    if !builder_id.starts_with("spiffe://") || builder_id != expected_builder_id {
        return Err(DomainError::SlsaUnverified(format!(
            "SLSA builder.id '{builder_id}' does not match expected '{expected_builder_id}'"
        )));
    }
    for key in ["invocationId", "startedOn", "finishedOn"] {
        if rdet["metadata"][key].as_str().unwrap_or("").is_empty() {
            return Err(DomainError::SlsaUnverified(format!(
                "SLSA runDetails.metadata.{key} is required"
            )));
        }
    }
    let byproducts = rdet["byproducts"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| {
            DomainError::SlsaUnverified("SLSA runDetails.byproducts must be non-empty".to_string())
        })?;
    for bp in byproducts {
        let d256 = bp["digest"]["sha256"].as_str().unwrap_or("");
        if !is_valid_hex_len(d256, 64) || is_synthetic_digest(d256) {
            return Err(DomainError::SlsaUnverified(
                "SLSA byproduct has invalid or synthetic sha256 digest".to_string(),
            ));
        }
    }
    Ok(stmt)
}

/// Verifies a CNSA 2.0 `ML-DSA-87` DSSE v1 envelope containing an in-toto Statement v1
/// with a SLSA Verification Summary Attestation (VSA) v1.0 predicate against a pinned
/// `trusted_root.json`.
pub fn verify_dsse_slsa_vsa_v1(
    envelope: &DsseEnvelope,
    expected_verifier_id: &str,
    required_levels: &[&str],
    trusted_root_bytes: &[u8],
) -> Result<serde_json::Value, DomainError> {
    if envelope.payload_type != DSSE_PAYLOAD_TYPE_IN_TOTO {
        return Err(DomainError::SlsaUnverified(format!(
            "VSA DSSE payloadType must be '{DSSE_PAYLOAD_TYPE_IN_TOTO}', got '{}'",
            envelope.payload_type
        )));
    }
    if envelope.signatures.is_empty() {
        return Err(DomainError::SlsaUnverified(
            "VSA DSSE envelope must contain at least one signature".to_string(),
        ));
    }
    let root_str = std::str::from_utf8(trusted_root_bytes).map_err(|_| {
        DomainError::SlsaUnverified("trusted_root.json must be valid UTF-8 JSON".to_string())
    })?;
    let trusted_signers = validate_trusted_root_structured(root_str)?;
    let payload_bytes = crate::http::decode_base64(&envelope.payload).map_err(|_| {
        DomainError::SlsaUnverified("VSA DSSE payload is not valid base64".to_string())
    })?;
    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);

    for sig_entry in &envelope.signatures {
        if sig_entry.alg != "ML-DSA-87" {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "forbidden VSA DSSE signature algorithm '{}'",
                sig_entry.alg
            )));
        }
        let pk = hex::decode(&sig_entry.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad VSA DSSE vk hex: {e}")))?;
        let pk_sha384 = sha384_hex(&pk);
        let pinned = trusted_signers.iter().any(|s| {
            s.algorithm == "ML-DSA-87" && s.verifying_key_sha384.eq_ignore_ascii_case(&pk_sha384)
        });
        if !pinned {
            return Err(DomainError::SlsaUnverified(format!(
                "VSA DSSE signer key sha384:{pk_sha384} is not pinned in trusted_root.json trustedSigners"
            )));
        }
        let sig = crate::http::decode_base64(&sig_entry.sig).map_err(|_| {
            DomainError::SlsaUnverified(
                "VSA DSSE signature must be standard Base64 encoded".to_string(),
            )
        })?;
        if sig.len() != MLDSA87_SIG_LEN {
            return Err(DomainError::SlsaUnverified(format!(
                "VSA DSSE ML-DSA-87 signature must decode to {MLDSA87_SIG_LEN} bytes, got {}",
                sig.len()
            )));
        }
        MlDsa87Signer::verify_with_context(&pk, &pae, DSSE_SLSA_CONTEXT, &sig)?;
    }

    let stmt: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| DomainError::SlsaUnverified(format!("invalid VSA in-toto JSON: {e}")))?;
    if stmt["_type"].as_str() != Some(IN_TOTO_STATEMENT_TYPE) {
        return Err(DomainError::SlsaUnverified(format!(
            "VSA in-toto _type must be '{IN_TOTO_STATEMENT_TYPE}'"
        )));
    }
    if stmt["predicateType"].as_str() != Some(SLSA_VSA_V1_PREDICATE) {
        return Err(DomainError::SlsaUnverified(format!(
            "VSA predicateType must be '{SLSA_VSA_V1_PREDICATE}'"
        )));
    }
    let subjects = stmt["subject"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| DomainError::SlsaUnverified("VSA statement missing subjects".to_string()))?;
    for subj in subjects {
        let s256 = subj["digest"]["sha256"].as_str().unwrap_or("");
        if !is_valid_hex_len(s256, 64) || is_synthetic_digest(s256) {
            return Err(DomainError::SlsaUnverified(
                "VSA subject has missing/invalid/synthetic sha256 digest".to_string(),
            ));
        }
    }

    let pred = &stmt["predicate"];
    let verifier_id = pred["verifier"]["id"].as_str().unwrap_or("");
    if verifier_id.is_empty() || verifier_id != expected_verifier_id {
        return Err(DomainError::SlsaUnverified(format!(
            "VSA verifier.id '{verifier_id}' does not match expected '{expected_verifier_id}'"
        )));
    }
    if pred["verificationResult"].as_str() != Some("PASSED") {
        return Err(DomainError::SlsaUnverified(
            "VSA verificationResult must be 'PASSED'".to_string(),
        ));
    }
    for key in ["resourceUri", "timeVerified"] {
        if pred[key].as_str().unwrap_or("").is_empty() {
            return Err(DomainError::SlsaUnverified(format!(
                "VSA predicate.{key} is required"
            )));
        }
    }
    if pred["policy"]["uri"].as_str().unwrap_or("").is_empty() {
        return Err(DomainError::SlsaUnverified(
            "VSA predicate.policy.uri is required".to_string(),
        ));
    }
    let levels: Vec<&str> = pred["verifiedLevels"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    for req in required_levels {
        if !levels.contains(req) {
            return Err(DomainError::SlsaUnverified(format!(
                "VSA missing required verifiedLevel '{req}'"
            )));
        }
    }
    Ok(stmt)
}

/// FIPS 204 `ML-DSA-87` signer holding a zeroized 32-byte seed.
pub struct MlDsa87Signer {
    _seed: Zeroizing<[u8; 32]>,
    signing_key: SigningKey<MlDsa87>,
    verifying_key_bytes: [u8; 2592],
}

impl MlDsa87Signer {
    /// Creates an `ML-DSA-87` signer from a 32-byte seed (zeroized on drop).
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let zseed = Zeroizing::new(seed);
        let mut mldsa_seed = Zeroizing::new(Seed::default());
        mldsa_seed.as_mut_slice().copy_from_slice(&*zseed);
        let signing_key = SigningKey::<MlDsa87>::from_seed(&mldsa_seed);
        let encoded_vk = signing_key.verifying_key().encode();
        let mut verifying_key_bytes = [0u8; 2592];
        verifying_key_bytes.copy_from_slice(encoded_vk.as_slice());
        Self {
            _seed: zseed,
            signing_key,
            verifying_key_bytes,
        }
    }

    /// Generates a fresh `ML-DSA-87` signer using the `aws-lc-rs` CSPRNG into a zeroized seed.
    pub fn generate_random() -> Result<Self, DomainError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        SystemRandom::new().fill(&mut *seed).map_err(|_| {
            DomainError::CryptoPolicyViolation("AWS-LC CSPRNG seed generation failed".to_string())
        })?;
        Ok(Self::from_seed(*seed))
    }

    #[must_use]
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying_key_bytes)
    }

    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, DomainError> {
        let sig: Signature<MlDsa87> = self
            .signing_key
            .expanded_key()
            .sign_deterministic(message, context)
            .map_err(|e| {
                DomainError::CryptoPolicyViolation(format!("ML-DSA-87 sign failed: {e}"))
            })?;
        Ok(sig.encode().as_slice().to_vec())
    }

    /// Verifies a raw `ML-DSA-87` signature against public key and domain-separation context.
    pub fn verify_with_context(
        pk_bytes: &[u8],
        message: &[u8],
        context: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), DomainError> {
        let encoded_vk = EncodedVerifyingKey::<MlDsa87>::try_from(pk_bytes).map_err(|_| {
            DomainError::SlsaUnverified(format!(
                "ML-DSA-87 public key must be 2592 bytes, got {}",
                pk_bytes.len()
            ))
        })?;
        let vk = VerifyingKey::<MlDsa87>::decode(&encoded_vk);
        let sig = Signature::<MlDsa87>::try_from(sig_bytes).map_err(|_| {
            DomainError::SlsaUnverified(format!(
                "ML-DSA-87 signature must be {MLDSA87_SIG_LEN} bytes, got {}",
                sig_bytes.len()
            ))
        })?;
        if !vk.verify_with_context(message, context, &sig) {
            return Err(DomainError::SlsaUnverified(
                "ML-DSA-87 signature verification failed".to_string(),
            ));
        }
        Ok(())
    }

    /// Signs a canonical `ExecutionReceipt` for a GraphQL query/response pair.
    pub fn sign_execution_receipt(
        &self,
        spiffe_id: &str,
        query: &str,
        response: &[u8],
    ) -> Result<ExecutionReceipt, DomainError> {
        let query_sha384 = sha384_hex(query.as_bytes());
        let response_sha384 = sha384_hex(response);
        let payload = format!("{spiffe_id}|{query_sha384}|{response_sha384}");
        let sig = self.sign_with_context(payload.as_bytes(), RECEIPT_CONTEXT)?;
        Ok(ExecutionReceipt {
            algorithm: "ML-DSA-87".to_string(),
            spiffe_id: spiffe_id.to_string(),
            query_sha384,
            response_sha384,
            verifying_key_hex: self.verifying_key_hex(),
            signature_hex: hex::encode(sig),
        })
    }

    /// Wraps and signs an arbitrary payload inside a DSSE v1 envelope with `ML-DSA-87` over PAE.
    /// Encodes `sig` as standard Base64 per the DSSE v1 envelope specification.
    pub fn sign_dsse_envelope(
        &self,
        payload_type: &str,
        payload: &[u8],
    ) -> Result<DsseEnvelope, DomainError> {
        let pae = dsse_pae(payload_type, payload);
        let sig = self.sign_with_context(&pae, DSSE_SLSA_CONTEXT)?;
        let keyid = format!("sha384:{}", sha384_hex(&self.verifying_key_bytes));
        Ok(DsseEnvelope {
            payload_type: payload_type.to_string(),
            payload: crate::http::encode_base64(payload),
            signatures: vec![DsseSignature {
                keyid,
                sig: crate::http::encode_base64(&sig),
                alg: "ML-DSA-87".to_string(),
                verifying_key_hex: self.verifying_key_hex(),
            }],
        })
    }
}

/// Signed post-execution receipt bound to SPIFFE identity and SHA-384 query/response digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReceipt {
    pub algorithm: String,
    pub spiffe_id: String,
    pub query_sha384: String,
    pub response_sha384: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl ExecutionReceipt {
    pub fn verify(&self) -> Result<(), DomainError> {
        if self.algorithm != "ML-DSA-87" {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "receipt algorithm must be ML-DSA-87, got '{}'",
                self.algorithm
            )));
        }
        let pk = hex::decode(&self.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad receipt vk hex: {e}")))?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad receipt sig hex: {e}")))?;
        let payload = format!(
            "{}|{}|{}",
            self.spiffe_id, self.query_sha384, self.response_sha384
        );
        MlDsa87Signer::verify_with_context(&pk, payload.as_bytes(), RECEIPT_CONTEXT, &sig)
    }
}

#[derive(Debug, Deserialize)]
struct JwksDoc {
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Deserialize)]
struct JwkEntry {
    #[serde(default)]
    kty: String,
    #[serde(default)]
    crv: String,
    #[serde(default)]
    alg: String,
    #[serde(default)]
    kid: String,
    #[serde(default)]
    n: String,
}

fn decode_base64url_no_pad(input: &str) -> Result<Vec<u8>, DomainError> {
    let s = input.trim().trim_end_matches('=');
    let mut out = Vec::with_capacity((s.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in s.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => {
                return Err(DomainError::OidcForbidden(
                    "invalid base64url character in JWK modulus".to_string(),
                ));
            }
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let byte = u8::try_from((buf >> bits) & 0xff).map_err(|_| {
                DomainError::OidcForbidden("base64url byte conversion failed".to_string())
            })?;
            out.push(byte);
            buf &= (1u32 << bits) - 1;
        }
    }
    Ok(out)
}

fn rsa_jwk_modulus_bits(n_b64url: &str) -> Result<usize, DomainError> {
    if n_b64url.trim().is_empty() {
        return Err(DomainError::CryptoPolicyViolation(
            "RSA JWK entry missing modulus 'n' (minimum 3072 bits required)".to_string(),
        ));
    }
    let bytes = decode_base64url_no_pad(n_b64url)?;
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => return Ok(0),
    };
    let leading = usize::try_from(trimmed[0].leading_zeros()).unwrap_or(0);
    Ok(trimmed.len() * 8 - leading)
}

/// Parses an RFC-3339 timestamp (`YYYY-MM-DDTHH:MM:SS[Z|±HH:MM]`) to Unix seconds (UTC).
pub fn parse_rfc3339_utc_seconds(raw: &str) -> Result<i64, DomainError> {
    let s = raw.trim();
    if !s.is_ascii() || s.len() < 20 {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "invalid RFC-3339 derogation expiry '{s}'"
        )));
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "invalid RFC-3339 derogation expiry '{s}'"
        )));
    }
    let parse_u = |range: std::ops::Range<usize>| -> Result<i64, DomainError> {
        s[range].parse::<i64>().map_err(|_| {
            DomainError::CryptoPolicyViolation(format!("invalid RFC-3339 expiry '{s}'"))
        })
    };
    let year = parse_u(0..4)?;
    let month = parse_u(5..7)?;
    let day = parse_u(8..10)?;
    let hour = parse_u(11..13)?;
    let minute = parse_u(14..16)?;
    let second = parse_u(17..19)?;
    if !(1..=12).contains(&month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "out-of-range RFC-3339 derogation expiry '{s}'"
        )));
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    };
    if !(1..=max_day).contains(&day) {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "invalid day in RFC-3339 derogation expiry '{s}'"
        )));
    }
    let rest = &s[19..];
    let rest = if let Some(after_dot) = rest.strip_prefix('.') {
        let end = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        if end == 0 {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "invalid fractional seconds in RFC-3339 expiry '{s}'"
            )));
        }
        &after_dot[end..]
    } else {
        rest
    };
    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes()[3] == b':'
    {
        let sign = if rest.starts_with('+') { 1i64 } else { -1i64 };
        let oh = rest[1..3].parse::<i64>().map_err(|_| {
            DomainError::CryptoPolicyViolation(format!("invalid RFC-3339 tz '{s}'"))
        })?;
        let om = rest[4..6].parse::<i64>().map_err(|_| {
            DomainError::CryptoPolicyViolation(format!("invalid RFC-3339 tz '{s}'"))
        })?;
        if oh > 23 || om > 59 {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "out-of-range RFC-3339 tz '{s}'"
            )));
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "missing timezone offset in RFC-3339 expiry '{s}'"
        )));
    };
    // Howard Hinnant days_from_civil
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let utc_secs = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(hour * 3_600 + minute * 60 + second))
        .and_then(|t| t.checked_sub(offset_secs))
        .ok_or_else(|| {
            DomainError::CryptoPolicyViolation(format!("overflow in RFC-3339 expiry '{s}'"))
        })?;
    Ok(utc_secs)
}

fn current_unix_s() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn has_valid_unexpired_derogation(d: &serde_json::Value) -> bool {
    let authority_ok = d
        .get("authority")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let expiry_ok = d
        .get("expiry")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| parse_rfc3339_utc_seconds(s).ok())
        .is_some_and(|exp| exp > current_unix_s());
    d.is_object() && authority_ok && expiry_ok
}

/// Structured RFC 8615 JWKS validation rejecting 256-bit ECC and requiring approved P-384/RSA>=3072 keys.
pub fn validate_jwks_structured(raw: &str) -> Result<usize, DomainError> {
    let doc: JwksDoc = serde_json::from_str(raw)
        .map_err(|e| DomainError::OidcForbidden(format!("invalid JWKS JSON: {e}")))?;
    if doc.keys.is_empty() {
        return Err(DomainError::OidcForbidden(
            "JWKS keys array must not be empty".to_string(),
        ));
    }
    for k in &doc.keys {
        if matches!(
            k.crv.as_str(),
            "P-256" | "secp256r1" | "prime256v1" | "Ed25519" | "X25519"
        ) || matches!(
            k.alg.as_str(),
            "ES256" | "EdDSA" | "HS256" | "RS256" | "PS256"
        ) {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "JWKS entry uses forbidden non-CNSA algorithm/curve ({}/{})",
                k.crv, k.alg
            )));
        }
        if k.kid.is_empty() || k.kty.is_empty() {
            return Err(DomainError::OidcForbidden(
                "JWKS key entry missing kid or kty".to_string(),
            ));
        }
        if k.alg.eq_ignore_ascii_case("none") {
            return Err(DomainError::CryptoPolicyViolation(
                "JWKS entry uses forbidden alg=none".to_string(),
            ));
        }
        let ok = match k.kty.as_str() {
            "EC" => k.crv == "P-384" && k.alg == "ES384",
            "RSA" => {
                if !matches!(k.alg.as_str(), "RS384" | "RS512" | "PS384" | "PS512") {
                    false
                } else {
                    let bits = rsa_jwk_modulus_bits(&k.n)?;
                    if bits < 3072 {
                        return Err(DomainError::CryptoPolicyViolation(format!(
                            "RSA JWKS key '{}' modulus is {bits} bits (minimum 3072 required)",
                            k.kid
                        )));
                    }
                    true
                }
            }
            _ => false,
        };
        if !ok {
            return Err(DomainError::OidcForbidden(format!(
                "JWKS key '{}' has invalid kty/crv/alg combination ({}/{}/{})",
                k.kid, k.kty, k.crv, k.alg
            )));
        }
    }
    validate_jwks_json(raw)?;
    Ok(doc.keys.len())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedSignerEntry {
    #[serde(default)]
    pub id: String,
    pub algorithm: String,
    pub verifying_key_sha384: String,
    #[serde(default)]
    pub verifying_key_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetAuthorityEntry {
    pub actor: String,
    pub algorithm: String,
    pub verifying_key_sha384: String,
    #[serde(default)]
    pub verifying_key_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustedRootDoc {
    offline_only: Option<bool>,
    tuf_required: Option<bool>,
    #[serde(default)]
    tlogs: Vec<serde_json::Value>,
    #[serde(default)]
    derogation: Option<serde_json::Value>,
    #[serde(default)]
    trusted_signers: Vec<TrustedSignerEntry>,
    #[serde(default)]
    reset_authorities: Vec<ResetAuthorityEntry>,
}

fn validate_signer_alg_and_key(
    alg: &str,
    vk_sha384: &str,
    vk_hex: &str,
    allow_p384: bool,
) -> Result<(), DomainError> {
    let banned = matches!(
        alg,
        "Ed25519"
            | "EdDSA"
            | "ES256"
            | "ECDSA-P256"
            | "RS256"
            | "PS256"
            | "ML-DSA-44"
            | "ML-DSA-65"
    );
    if banned {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "trusted_root.json contains forbidden signer algorithm '{alg}'"
        )));
    }
    let allowed = alg == "ML-DSA-87" || (allow_p384 && alg == "ECDSA-P384-SHA384");
    if !allowed {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "trusted_root.json contains unsupported signer algorithm '{alg}'"
        )));
    }
    if !is_valid_hex_len(vk_sha384, 96) || is_synthetic_digest(vk_sha384) {
        return Err(DomainError::SlsaUnverified(
            "trusted_root.json signer verifyingKeySha384 must be 96 non-synthetic hex chars"
                .to_string(),
        ));
    }
    if !vk_hex.is_empty() {
        let pk = hex::decode(vk_hex).map_err(|e| {
            DomainError::SlsaUnverified(format!("bad trusted_root verifyingKeyHex: {e}"))
        })?;
        let computed = sha384_hex(&pk);
        if computed != vk_sha384.to_ascii_lowercase() {
            return Err(DomainError::SlsaUnverified(
                "trusted_root.json verifyingKeyHex does not match verifyingKeySha384".to_string(),
            ));
        }
    }
    Ok(())
}

/// Structured offline Private Sigstore `trusted_root.json` validation.
/// Returns the validated list of pinned `trustedSigners`.
pub fn validate_trusted_root_structured(raw: &str) -> Result<Vec<TrustedSignerEntry>, DomainError> {
    validate_trusted_root_json(raw)?;
    let doc: TrustedRootDoc = serde_json::from_str(raw)
        .map_err(|e| DomainError::SlsaUnverified(format!("invalid trusted_root.json: {e}")))?;
    if doc.offline_only != Some(true) || doc.tuf_required != Some(false) {
        return Err(DomainError::SlsaUnverified(
            "trusted_root.json must set offlineOnly=true and tufRequired=false".to_string(),
        ));
    }
    if doc.tlogs.is_empty() {
        return Err(DomainError::SlsaUnverified(
            "trusted_root.json must declare at least one offline Rekor tlog".to_string(),
        ));
    }
    if doc.trusted_signers.is_empty() {
        return Err(DomainError::SlsaUnverified(
            "trusted_root.json must pin at least one entry in trustedSigners".to_string(),
        ));
    }
    for s in &doc.trusted_signers {
        validate_signer_alg_and_key(
            &s.algorithm,
            &s.verifying_key_sha384,
            &s.verifying_key_hex,
            true,
        )?;
    }
    for ra in &doc.reset_authorities {
        if ra.actor.trim().is_empty() {
            return Err(DomainError::SlsaUnverified(
                "trusted_root.json resetAuthorities entry missing actor".to_string(),
            ));
        }
        validate_signer_alg_and_key(
            &ra.algorithm,
            &ra.verifying_key_sha384,
            &ra.verifying_key_hex,
            false,
        )?;
    }
    Ok(doc.trusted_signers)
}

/// Parses pinned `ML-DSA-87` Quarantine reset authorities (`actor -> verifyingKeySha384`)
/// from a validated `trusted_root.json` payload.
pub fn parse_reset_authorities(raw: &str) -> Result<BTreeMap<String, String>, DomainError> {
    validate_trusted_root_structured(raw)?;
    let doc: TrustedRootDoc = serde_json::from_str(raw)
        .map_err(|e| DomainError::SlsaUnverified(format!("invalid trusted_root.json: {e}")))?;
    let mut map = BTreeMap::new();
    for ra in doc.reset_authorities {
        map.insert(ra.actor, ra.verifying_key_sha384.to_ascii_lowercase());
    }
    Ok(map)
}

/// Cryptographically verifiable offline SLSA L3 / OCI 1.1 attestation bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOfflineBundle {
    pub artifact_digest_ref: String,
    pub algorithm: String,
    pub payload_sha384: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl SignedOfflineBundle {
    pub fn verify_with_pins(
        &self,
        expected_digest_ref: &str,
        trusted_signers: &[TrustedSignerEntry],
        allow_transitional_p384: bool,
        has_derogation: bool,
    ) -> Result<(), DomainError> {
        validate_immutable_digest_ref(expected_digest_ref)?;
        validate_immutable_digest_ref(&self.artifact_digest_ref)?;
        if self.artifact_digest_ref != expected_digest_ref {
            return Err(DomainError::SlsaUnverified(format!(
                "bundle artifact_digest_ref '{}' != expected '{expected_digest_ref}'",
                self.artifact_digest_ref
            )));
        }
        let pk = hex::decode(&self.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad bundle vk hex: {e}")))?;
        let pk_sha384 = sha384_hex(&pk);
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad bundle sig hex: {e}")))?;
        let msg = format!("{}|{}", self.artifact_digest_ref, self.payload_sha384);

        match self.algorithm.as_str() {
            "ML-DSA-87" => {
                let pinned = trusted_signers.iter().any(|s| {
                    s.algorithm == "ML-DSA-87"
                        && s.verifying_key_sha384.eq_ignore_ascii_case(&pk_sha384)
                });
                if !pinned {
                    return Err(DomainError::SlsaUnverified(format!(
                        "bundle signer key sha384:{pk_sha384} is not pinned in trusted_root.json trustedSigners"
                    )));
                }
                MlDsa87Signer::verify_with_context(
                    &pk,
                    msg.as_bytes(),
                    OFFLINE_BUNDLE_CONTEXT,
                    &sig,
                )
            }
            "ECDSA-P384-SHA384" => {
                if !allow_transitional_p384 || !has_derogation {
                    return Err(DomainError::CryptoPolicyViolation(
                        "ECDSA-P384-SHA384 offline bundle rejected outside TransitionalX509 profile with active derogation"
                            .to_string(),
                    ));
                }
                let pinned = trusted_signers.iter().any(|s| {
                    s.algorithm == "ECDSA-P384-SHA384"
                        && s.verifying_key_sha384.eq_ignore_ascii_case(&pk_sha384)
                });
                if !pinned {
                    return Err(DomainError::SlsaUnverified(format!(
                        "bundle P-384 signer key sha384:{pk_sha384} is not pinned in trusted_root.json trustedSigners"
                    )));
                }
                let peer =
                    signature::UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_ASN1, &pk);
                peer.verify(msg.as_bytes(), &sig).map_err(|_| {
                    DomainError::SlsaUnverified(
                        "ECDSA-P384-SHA384 offline bundle signature verification failed"
                            .to_string(),
                    )
                })
            }
            other => Err(DomainError::CryptoPolicyViolation(format!(
                "forbidden offline bundle signature algorithm '{other}'"
            ))),
        }
    }
}

/// Verifies offline artifact provenance using `bundle_bytes` and `trusted_root_bytes`
/// under the explicit crypto profile (`CNSA2_STRICT` when `allow_transitional_p384 == false`).
pub fn verify_offline_bundle_and_root_for_profile(
    digest_ref: &str,
    bundle_bytes: &[u8],
    trusted_root_bytes: &[u8],
    allow_transitional_p384: bool,
) -> Result<(), DomainError> {
    validate_immutable_digest_ref(digest_ref)?;
    if bundle_bytes.is_empty() || trusted_root_bytes.is_empty() {
        return Err(DomainError::SlsaUnverified(
            "offline bundle and trusted_root.json must be non-empty".to_string(),
        ));
    }
    let root_str = std::str::from_utf8(trusted_root_bytes).map_err(|_| {
        DomainError::SlsaUnverified("trusted_root.json must be valid UTF-8 JSON".to_string())
    })?;
    if !root_str.trim_start().starts_with('{') {
        return Err(DomainError::SlsaUnverified(
            "trusted_root.json must be a JSON object".to_string(),
        ));
    }
    let trusted_signers = validate_trusted_root_structured(root_str)?;
    let root_doc: TrustedRootDoc = serde_json::from_str(root_str)
        .map_err(|e| DomainError::SlsaUnverified(format!("invalid trusted_root.json: {e}")))?;
    let has_derogation = root_doc
        .derogation
        .as_ref()
        .is_some_and(has_valid_unexpired_derogation);

    let bundle_str = std::str::from_utf8(bundle_bytes).map_err(|_| {
        DomainError::SlsaUnverified("offline bundle must be valid UTF-8 JSON".to_string())
    })?;
    if !bundle_str.trim_start().starts_with('{') {
        return Err(DomainError::SlsaUnverified(
            "offline bundle must be a JSON object".to_string(),
        ));
    }
    let bundle: SignedOfflineBundle = serde_json::from_str(bundle_str).map_err(|e| {
        DomainError::SlsaUnverified(format!("invalid signed offline bundle JSON: {e}"))
    })?;
    bundle.verify_with_pins(
        digest_ref,
        &trusted_signers,
        allow_transitional_p384,
        has_derogation,
    )
}

/// Strict CNSA 2.0 convenience wrapper (`allow_transitional_p384 = false`).
pub fn verify_offline_bundle_and_root(
    digest_ref: &str,
    bundle_bytes: &[u8],
    trusted_root_bytes: &[u8],
) -> Result<(), DomainError> {
    verify_offline_bundle_and_root_for_profile(digest_ref, bundle_bytes, trusted_root_bytes, false)
}

/// Convenience helper checking `require_offline`, requiring both `bundle_path` and
/// `trusted_root_path` to exist on disk as valid JSON files, and delegating to
/// [`verify_offline_bundle_and_root`].
pub fn verify_offline_artifact_on_disk(
    digest_ref: &str,
    bundle_path: &str,
    trusted_root_path: &str,
    require_offline: bool,
) -> Result<(), DomainError> {
    if !require_offline {
        return Err(DomainError::SlsaUnverified(
            "online TUF resolution is forbidden in air-gap mode".to_string(),
        ));
    }
    validate_immutable_digest_ref(digest_ref)?;
    if bundle_path.is_empty() || trusted_root_path.is_empty() {
        return Err(DomainError::SlsaUnverified(
            "bundle_path and trusted_root_path must be non-empty".to_string(),
        ));
    }
    let root_bytes = fs::read(trusted_root_path).map_err(|e| {
        DomainError::SlsaUnverified(format!(
            "missing or unreadable trusted_root_path '{trusted_root_path}': {e}"
        ))
    })?;
    let bundle_bytes = fs::read(bundle_path).map_err(|e| {
        DomainError::SlsaUnverified(format!(
            "missing or unreadable bundle_path '{bundle_path}': {e}"
        ))
    })?;
    verify_offline_bundle_and_root(digest_ref, &bundle_bytes, &root_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa87_receipt_signs_verifies_and_rejects_tamper() {
        let signer = MlDsa87Signer::from_seed([0x42; 32]);
        let receipt = signer
            .sign_execution_receipt(
                "spiffe://ckodex.internal/runner/01",
                "{version}",
                b"{\"data\":\"1.0\"}",
            )
            .unwrap();
        assert!(receipt.verify().is_ok());

        let mut tampered = receipt.clone();
        tampered.response_sha384 = sha384_hex(b"tampered");
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn signed_offline_bundle_verifies_mldsa87_and_rejects_tamper() {
        let digest_ref = "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
        let payload_sha384 = sha384_hex(b"slsa-v1.0-predicate");
        let signer = MlDsa87Signer::from_seed([0x19; 32]);
        let msg = format!("{digest_ref}|{payload_sha384}");
        let sig = signer
            .sign_with_context(msg.as_bytes(), OFFLINE_BUNDLE_CONTEXT)
            .unwrap();

        let bundle = SignedOfflineBundle {
            artifact_digest_ref: digest_ref.to_string(),
            algorithm: "ML-DSA-87".to_string(),
            payload_sha384,
            verifying_key_hex: signer.verifying_key_hex(),
            signature_hex: hex::encode(sig),
        };
        let bundle_json = serde_json::to_vec(&bundle).unwrap();
        let pk_bytes = hex::decode(signer.verifying_key_hex()).unwrap();
        let pk_sha384 = sha384_hex(&pk_bytes);
        let root_json_str = format!(
            r#"{{"offlineOnly":true,"tufRequired":false,"tlogs":[{{"hashAlgorithm":"SHA2_384"}}],"trustedSigners":[{{"id":"spiffe://ckodex.internal/ci/signer/platform","algorithm":"ML-DSA-87","verifyingKeySha384":"{pk_sha384}"}}]}}"#
        );
        let root_json = root_json_str.as_bytes();

        assert!(verify_offline_bundle_and_root(digest_ref, &bundle_json, root_json).is_ok());

        // Rogue freshly generated ML-DSA-87 key (valid sig, unpinned key) MUST fail closed
        let rogue = MlDsa87Signer::from_seed([0x99; 32]);
        let rogue_sig = rogue
            .sign_with_context(msg.as_bytes(), OFFLINE_BUNDLE_CONTEXT)
            .unwrap();
        let rogue_bundle = SignedOfflineBundle {
            artifact_digest_ref: digest_ref.to_string(),
            algorithm: "ML-DSA-87".to_string(),
            payload_sha384: bundle.payload_sha384.clone(),
            verifying_key_hex: rogue.verifying_key_hex(),
            signature_hex: hex::encode(rogue_sig),
        };
        let rogue_json = serde_json::to_vec(&rogue_bundle).unwrap();
        assert!(matches!(
            verify_offline_bundle_and_root(digest_ref, &rogue_json, root_json),
            Err(DomainError::SlsaUnverified(_))
        ));

        // ECDSA-P384-SHA384 MUST fail under CNSA2_STRICT (allow_transitional_p384 = false)
        let p384_bundle = SignedOfflineBundle {
            artifact_digest_ref: digest_ref.to_string(),
            algorithm: "ECDSA-P384-SHA384".to_string(),
            payload_sha384: bundle.payload_sha384.clone(),
            verifying_key_hex: "04".to_string(),
            signature_hex: "30".to_string(),
        };
        let p384_json = serde_json::to_vec(&p384_bundle).unwrap();
        assert!(matches!(
            verify_offline_bundle_and_root_for_profile(digest_ref, &p384_json, root_json, false),
            Err(DomainError::CryptoPolicyViolation(_))
        ));

        let mut bad_bundle = bundle.clone();
        bad_bundle.payload_sha384 = sha384_hex(b"evil");
        let bad_json = serde_json::to_vec(&bad_bundle).unwrap();
        assert!(verify_offline_bundle_and_root(digest_ref, &bad_json, root_json).is_err());

        let mut bad_alg = bundle;
        bad_alg.algorithm = "Ed25519".to_string();
        let bad_alg_json = serde_json::to_vec(&bad_alg).unwrap();
        assert!(matches!(
            verify_offline_bundle_and_root(digest_ref, &bad_alg_json, root_json),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
    }

    #[test]
    fn structured_jwks_rejects_es256_and_accepts_es384() {
        let good = r#"{"keys":[{"kty":"EC","crv":"P-384","alg":"ES384","kid":"k1"}]}"#;
        assert_eq!(validate_jwks_structured(good).unwrap(), 1);

        let rs256 = r#"{"keys":[{"kty":"RSA","alg":"RS256","kid":"k1"}]}"#;
        assert!(matches!(
            validate_jwks_structured(rs256),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
    }

    #[test]
    fn generate_random_creates_distinct_valid_signers() {
        let s1 = MlDsa87Signer::generate_random().unwrap();
        let s2 = MlDsa87Signer::generate_random().unwrap();
        assert_ne!(s1.verifying_key_hex(), s2.verifying_key_hex());

        let sig = s1
            .sign_with_context(b"hello-gate", RECEIPT_CONTEXT)
            .unwrap();
        let pk = hex::decode(s1.verifying_key_hex()).unwrap();
        assert!(
            MlDsa87Signer::verify_with_context(&pk, b"hello-gate", RECEIPT_CONTEXT, &sig).is_ok()
        );
    }

    #[test]
    fn dsse_slsa_v1_verifies_and_rejects_tamper_and_downgrade() {
        let signer = MlDsa87Signer::from_seed([0x77; 32]);
        let subj_256 = "64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
        let subj_384 = sha384_hex(b"subject-bytes");
        let stmt = serde_json::json!({
            "_type": IN_TOTO_STATEMENT_TYPE,
            "subject": [{
                "name": "sbom.cdx.json",
                "digest": { "sha256": subj_256, "sha384": subj_384 }
            }],
            "predicateType": SLSA_PROVENANCE_V1_PREDICATE,
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://ckodex.internal/dagger-stack/ssdlc-release/v1",
                    "externalParameters": { "offline": true },
                    "internalParameters": { "hermetic": true },
                    "resolvedDependencies": [{
                        "uri": "oci://registry.internal.corp/toolchains/rust-hardened:1.100-bookworm",
                        "digest": { "sha256": "8c98557c192e5af26f32fc971516ebec17d9cf3e8ccfe7db3683ca34db8e1756" }
                    }]
                },
                "runDetails": {
                    "builder": { "id": "spiffe://ckodex.internal/ci/signer/platform" },
                    "metadata": {
                        "invocationId": "inv-1735689600",
                        "startedOn": "2025-01-01T00:00:00Z",
                        "finishedOn": "2025-01-01T00:00:01Z"
                    },
                    "byproducts": [{
                        "name": "sbom.cdx.json",
                        "digest": { "sha256": "d652e8f46cb1ba8a6e3fd9c48500e88f7e82d8aa4b5a1e10da9f8a950d0b6c7f" }
                    }]
                }
            }
        });
        let raw = serde_json::to_vec(&stmt).unwrap();
        let env = signer
            .sign_dsse_envelope(DSSE_PAYLOAD_TYPE_IN_TOTO, &raw)
            .unwrap();
        let pk_bytes = hex::decode(signer.verifying_key_hex()).unwrap();
        let pk_sha384 = sha384_hex(&pk_bytes);
        let root_str = format!(
            r#"{{"offlineOnly":true,"tufRequired":false,"tlogs":[{{"hashAlgorithm":"SHA2_384"}}],"trustedSigners":[{{"id":"spiffe://ckodex.internal/ci/signer/platform","algorithm":"ML-DSA-87","verifyingKeySha384":"{pk_sha384}"}}]}}"#
        );
        let root_bytes = root_str.as_bytes();
        assert!(
            verify_dsse_slsa_v1(
                &env,
                "spiffe://ckodex.internal/ci/signer/platform",
                Some(subj_256),
                root_bytes,
            )
            .is_ok()
        );

        // Non-Base64 (hex) DSSE signature MUST fail closed
        let mut hex_env = env.clone();
        let raw_sig = crate::http::decode_base64(&hex_env.signatures[0].sig).unwrap();
        hex_env.signatures[0].sig = hex::encode(raw_sig);
        assert!(
            verify_dsse_slsa_v1(
                &hex_env,
                "spiffe://ckodex.internal/ci/signer/platform",
                Some(subj_256),
                root_bytes,
            )
            .is_err()
        );

        // Unpinned rogue signer key MUST fail closed
        let rogue = MlDsa87Signer::from_seed([0x88; 32]);
        let rogue_env = rogue
            .sign_dsse_envelope(DSSE_PAYLOAD_TYPE_IN_TOTO, &raw)
            .unwrap();
        assert!(
            verify_dsse_slsa_v1(
                &rogue_env,
                "spiffe://ckodex.internal/ci/signer/platform",
                Some(subj_256),
                root_bytes,
            )
            .is_err()
        );

        // Wrong builder ID fails closed
        assert!(
            verify_dsse_slsa_v1(
                &env,
                "spiffe://ckodex.internal/ci/signer/wrong",
                Some(subj_256),
                root_bytes,
            )
            .is_err()
        );

        // Algorithm downgrade fails closed
        let mut downgraded = env.clone();
        downgraded.signatures[0].alg = "Ed25519".to_string();
        assert!(matches!(
            verify_dsse_slsa_v1(
                &downgraded,
                "spiffe://ckodex.internal/ci/signer/platform",
                Some(subj_256),
                root_bytes,
            ),
            Err(DomainError::CryptoPolicyViolation(_))
        ));

        // Tampered payload fails closed
        let mut tampered = env;
        tampered.payload = crate::http::encode_base64(b"{}");
        assert!(
            verify_dsse_slsa_v1(
                &tampered,
                "spiffe://ckodex.internal/ci/signer/platform",
                Some(subj_256),
                root_bytes,
            )
            .is_err()
        );
    }

    #[test]
    fn dsse_slsa_vsa_v1_verifies_and_fails_closed() {
        let signer = MlDsa87Signer::from_seed([0x51; 32]);
        let pk_raw = hex::decode(signer.verifying_key_hex()).unwrap();
        let pk_sha384 = sha384_hex(&pk_raw);
        let root_json = serde_json::json!({
            "offlineOnly": true,
            "tufRequired": false,
            "tlogs": [{ "baseUrl": "https://rekor.internal.corp", "hashAlgorithm": "SHA2_384" }],
            "trustedSigners": [{
                "id": "spiffe://ckodex.internal/ci/signer/platform",
                "algorithm": "ML-DSA-87",
                "verifyingKeySha384": pk_sha384
            }]
        });
        let root_bytes = serde_json::to_vec(&root_json).unwrap();
        let subj_256 = "64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
        let vsa_stmt = serde_json::json!({
            "_type": IN_TOTO_STATEMENT_TYPE,
            "subject": [{ "name": "dagger-stack", "digest": { "sha256": subj_256 } }],
            "predicateType": SLSA_VSA_V1_PREDICATE,
            "predicate": {
                "verifier": { "id": "spiffe://ckodex.internal/ci/signer/platform" },
                "timeVerified": "2026-12-25T00:00:00Z",
                "resourceUri": format!("registry.internal.corp/releases/dagger-stack@sha256:{subj_256}"),
                "policy": { "uri": "https://ckodex.internal/policies/ssdlc-slsa/v1" },
                "verificationResult": "PASSED",
                "verifiedLevels": ["SLSA_BUILD_LEVEL_3", "SLSA_SOURCE_LEVEL_3"]
            }
        });
        let payload = serde_json::to_vec(&vsa_stmt).unwrap();
        let env = signer
            .sign_dsse_envelope(DSSE_PAYLOAD_TYPE_IN_TOTO, &payload)
            .unwrap();
        verify_dsse_slsa_vsa_v1(
            &env,
            "spiffe://ckodex.internal/ci/signer/platform",
            &["SLSA_BUILD_LEVEL_3", "SLSA_SOURCE_LEVEL_3"],
            &root_bytes,
        )
        .unwrap();

        // Missing required level fails closed
        assert!(
            verify_dsse_slsa_vsa_v1(
                &env,
                "spiffe://ckodex.internal/ci/signer/platform",
                &["CKODEX_MISSING_LEVEL"],
                &root_bytes,
            )
            .is_err()
        );
        // Wrong verifier id fails closed
        assert!(
            verify_dsse_slsa_vsa_v1(
                &env,
                "spiffe://ckodex.internal/ci/signer/wrong",
                &["SLSA_BUILD_LEVEL_3"],
                &root_bytes,
            )
            .is_err()
        );
        // Downgraded algorithm fails closed
        let mut downgraded = env.clone();
        downgraded.signatures[0].alg = "Ed25519".to_string();
        assert!(matches!(
            verify_dsse_slsa_vsa_v1(
                &downgraded,
                "spiffe://ckodex.internal/ci/signer/platform",
                &[],
                &root_bytes,
            ),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
        // FAILED verificationResult fails closed
        let mut failed_vsa = vsa_stmt.clone();
        failed_vsa["predicate"]["verificationResult"] = serde_json::json!("FAILED");
        let failed_env = signer
            .sign_dsse_envelope(
                DSSE_PAYLOAD_TYPE_IN_TOTO,
                &serde_json::to_vec(&failed_vsa).unwrap(),
            )
            .unwrap();
        assert!(
            verify_dsse_slsa_vsa_v1(
                &failed_env,
                "spiffe://ckodex.internal/ci/signer/platform",
                &[],
                &root_bytes,
            )
            .is_err()
        );
        // Synthetic subject digest fails closed
        let mut syn_vsa = vsa_stmt;
        syn_vsa["subject"][0]["digest"]["sha256"] = serde_json::json!("0".repeat(64));
        let syn_env = signer
            .sign_dsse_envelope(
                DSSE_PAYLOAD_TYPE_IN_TOTO,
                &serde_json::to_vec(&syn_vsa).unwrap(),
            )
            .unwrap();
        assert!(
            verify_dsse_slsa_vsa_v1(
                &syn_env,
                "spiffe://ckodex.internal/ci/signer/platform",
                &[],
                &root_bytes,
            )
            .is_err()
        );
    }

    #[test]
    fn jwks_rejects_alg_none_and_mismatched_kty() {
        let alg_none = r#"{"keys":[{"kid":"k1","kty":"EC","crv":"P-384","alg":"none"}]}"#;
        assert!(validate_jwks_structured(alg_none).is_err());

        let mismatch = r#"{"keys":[{"kid":"k2","kty":"RSA","crv":"P-384","alg":"ES384"}]}"#;
        assert!(validate_jwks_structured(mismatch).is_err());

        let valid = r#"{"keys":[{"kid":"k3","kty":"EC","crv":"P-384","alg":"ES384"}]}"#;
        assert!(validate_jwks_structured(valid).is_ok());

        // RSA-2048 (256 bytes = 2048 bits) must fail closed
        let n_2048 = "w".repeat(342); // 342 base64url chars ~= 256 bytes (2048 bits)
        let rsa_2048 =
            format!(r#"{{"keys":[{{"kid":"k4","kty":"RSA","alg":"PS384","n":"{n_2048}"}}]}}"#);
        assert!(validate_jwks_structured(&rsa_2048).is_err());

        // RSA missing modulus 'n' must fail closed
        let rsa_missing = r#"{"keys":[{"kid":"k5","kty":"RSA","alg":"RS384"}]}"#;
        assert!(validate_jwks_structured(rsa_missing).is_err());

        // RSA-3072 (384 bytes = 3072 bits) with MSB set passes modulus check
        let n_3072 = "w".repeat(512);
        let rsa_3072 =
            format!(r#"{{"keys":[{{"kid":"k6","kty":"RSA","alg":"PS384","n":"{n_3072}"}}]}}"#);
        assert!(validate_jwks_structured(&rsa_3072).is_ok());
    }

    #[test]
    fn derogation_expiry_rejects_expired_and_malformed_rfc3339() {
        assert!(parse_rfc3339_utc_seconds("never").is_err());
        assert!(parse_rfc3339_utc_seconds("2026-13-01T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_seconds("2026-01-01T00:00:00é").is_err());
        assert!(parse_rfc3339_utc_seconds("éééééééééééééééééééé").is_err());
        let expired = serde_json::json!({
            "authority": "secops",
            "expiry": "2020-01-01T00:00:00Z"
        });
        assert!(!has_valid_unexpired_derogation(&expired));
        let malformed = serde_json::json!({
            "authority": "secops",
            "expiry": "not-a-timestamp"
        });
        assert!(!has_valid_unexpired_derogation(&malformed));
        let future = serde_json::json!({
            "authority": "secops",
            "expiry": "2099-12-31T23:59:59Z"
        });
        assert!(has_valid_unexpired_derogation(&future));
    }

    #[test]
    fn mldsa87_seed_pubkey_and_empty_ctx_interop_with_aws_lc_rs() {
        use aws_lc_rs::signature::{
            KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
        };

        let seed = [0x42u8; 32];
        let rustcrypto = MlDsa87Signer::from_seed(seed);
        let rc_pk = hex::decode(rustcrypto.verifying_key_hex()).unwrap();
        assert_eq!(rc_pk.len(), 2592);

        let aws_kp = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed)
            .expect("aws-lc-rs PqdsaKeyPair::from_seed(ML_DSA_87_SIGNING) must succeed");
        assert_eq!(
            aws_kp.public_key().as_ref(),
            rc_pk.as_slice(),
            "aws-lc-rs and ml-dsa must derive identical 2592-byte ML-DSA-87 public key from same seed"
        );

        let msg = b"ckodex-mldsa87-cross-impl-empty-ctx-interop-v1";
        let mut aws_sig = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let sig_len = aws_kp
            .sign(msg, &mut aws_sig)
            .expect("aws-lc-rs empty-ctx ML-DSA-87 sign must succeed");
        aws_sig.truncate(sig_len);
        assert_eq!(aws_sig.len(), MLDSA87_SIG_LEN);

        // Direction 1: aws-lc-rs signs (empty ctx) -> RustCrypto ml-dsa verifies (empty ctx)
        MlDsa87Signer::verify_with_context(&rc_pk, msg, b"", &aws_sig)
            .expect("ml-dsa must verify aws-lc-rs empty-ctx ML-DSA-87 signature");

        // Direction 2: RustCrypto ml-dsa signs (empty ctx) -> aws-lc-rs verifies (empty ctx)
        let rc_sig = rustcrypto
            .sign_with_context(msg, b"")
            .expect("ml-dsa empty-ctx sign must succeed");
        UnparsedPublicKey::new(&ML_DSA_87, rc_pk.as_slice())
            .verify(msg, &rc_sig)
            .expect("aws-lc-rs must verify ml-dsa empty-ctx ML-DSA-87 signature");
    }
}
