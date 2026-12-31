#![forbid(unsafe_code)]
//! Zone Z2: Adapter implementations for `libdagger-domain` ports.
//!
//! Includes:
//! - Real CNSA 2.0 TLS 1.3 (`rustls` + `aws-lc-rs`) transport with `MLKEM1024` / `SecP384r1MLKEM1024`
//! - Real Unix domain socket (`unix://`) and HTTP/1.1 loopback (`http://127.0.0.1`) transports
//!   with RFC 9112 chunked transfer decoding
//! - Deterministic FIPS 140-3 POST attestation adapter (`AWS-LC FIPS 4`, 4.3.0; NIST CMVP #5596 static, OE applicability under audit via POAM-2026-06)
//! - FIPS 204 `ML-DSA-87` execution receipts & offline SLSA L3 bundle verification

pub mod http;
pub mod leased_scope;
pub mod oidc;
pub mod oras;
pub mod pki_guard;
pub mod receipt;
pub mod spiffe;
pub mod time_guard;
pub mod tls;

pub use http::{
    CANCEL_POLL_SLICE, HttpCancel, HttpTarget, LoopbackSessionClient, UnixSessionClient,
    WireScopeHeaders, decode_base64, decode_chunked_body, encode_base64,
    execute_http1_graphql_scoped_with_deadline, execute_http1_graphql_with_deadline,
    format_http1_graphql_request_scoped,
};
pub use leased_scope::{
    BootHooks, CancelHookGuard, CancelObserver, EvidenceLease, HeartbeatLoopHandle, LiveScope,
    RESET_EVIDENCE_CONTEXT, SCOPE_LEASE_TOKEN_CONTEXT, SCOPE_RECEIPT_CONTEXT, ScopeReceiptPayload,
    SignedResetEvidence, SignedScopeLeaseToken, SignedScopeReceipt, TapHandle, TaskGuard,
};
pub use oidc::{
    JwkKey, OidcDiscoveryClient, OidcDiscoveryConfig, OidcProviderMetadata,
    validate_issuer_url_policy,
};
pub use oras::{
    CYCLONEDX_ARTIFACT_TYPE, Cnsa2OrasClient, MAX_OCI_HEADER_BYTES, MAX_OCI_RESPONSE_BYTES,
    MLDSA87_RECEIPT_ARTIFACT_TYPE, OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_IMAGE_INDEX_MEDIA_TYPE,
    OCI_IMAGE_MANIFEST_MEDIA_TYPE, OCI_LAYOUT_VERSION, OSCAL_ARTIFACT_TYPE, OciAttachResult,
    OciDescriptor, OciIndex, OciLayerInput, OciLayoutAudit, OciLayoutStore, OciManifest,
    OciTransportConfig, SPDX_ARTIFACT_TYPE, percent_encode_query_value, sha256_digest,
    sha384_digest, validate_oci_digest, validate_oci_reference, validate_oci_repo,
};
pub use pki_guard::{SanitizedBundleResult, TrustStoreAuditReport, TrustStoreGuard};
pub use receipt::{
    DSSE_PAYLOAD_TYPE_IN_TOTO, DSSE_SLSA_CONTEXT, DsseEnvelope, DsseSignature, ExecutionReceipt,
    IN_TOTO_STATEMENT_TYPE, MLDSA87_SIG_LEN, MlDsa87Signer, OFFLINE_BUNDLE_CONTEXT,
    RECEIPT_CONTEXT, ResetAuthorityEntry, SLSA_PROVENANCE_V1_PREDICATE, SLSA_VSA_V1_PREDICATE,
    SignedOfflineBundle, TrustedSignerEntry, dsse_pae, parse_reset_authorities,
    validate_jwks_structured, validate_trusted_root_structured, verify_dsse_slsa_v1,
    verify_dsse_slsa_vsa_v1, verify_offline_bundle_and_root,
    verify_offline_bundle_and_root_for_profile,
};
pub use spiffe::{RotatingSvidSource, SvidWatcherHandle};
pub use time_guard::{
    Cnsa2TimestampVerifier, HMAC_SHA384_TAG_LEN, SNAPSHOT_HMAC_CONTEXT, SignedTimestampEnvelope,
    TIMESTAMP_MLDSA87_CONTEXT, from_authenticated_snapshot, sign_hmac_sha384,
    sign_timestamp_envelope, to_authenticated_snapshot, verify_hmac_sha384,
};
pub use tls::{
    Cnsa2TlsAcceptor, Cnsa2TlsClientStream, Cnsa2TlsProfile, Cnsa2TlsServerStream,
    NegotiatedTlsInfo, TlsEngineConfig, TlsServerConfigSpec, TlsSessionClient,
    cnsa2_crypto_provider, extract_spiffe_uri_san,
};

use libdagger_domain::{
    ArtifactTrustPort, CryptoFipsPort, CryptoNegotiationSpec, DomainError, FipsPostAttestation,
    WorkloadIdentityPort, validate_immutable_digest_ref,
};

/// Live CMVP runtime verifier querying `aws-lc-rs` FIPS module state (`FIPS_mode()` /
/// `fips_version()`). When compiled without `--features fips`, `verify_live()` fails closed.
#[derive(Debug, Clone)]
pub struct StrictRuntimeFipsVerifier {
    pub spiffe_id: String,
}

impl StrictRuntimeFipsVerifier {
    /// Verifies active FIPS 140-3 mode and module version at runtime.
    pub fn verify_live() -> Result<FipsPostAttestation, DomainError> {
        aws_lc_rs::try_fips_mode().map_err(|_| DomainError::FipsPostFailed)?;
        let fips_ver = aws_lc_rs::fips_version().ok_or(DomainError::FipsPostFailed)?;
        Ok(FipsPostAttestation {
            module_name: format!("AWS-LC FIPS {}", aws_lc_rs::awslc_version()),
            cmvp_certificate: "5596-UNVERIFIED-OE".to_string(),
            fips_version: fips_ver,
            post_verified: true,
        })
    }
}

impl CryptoFipsPort for StrictRuntimeFipsVerifier {
    fn verify_fips_post(&self) -> Result<FipsPostAttestation, DomainError> {
        Self::verify_live()
    }

    fn validate_transport_spec(&self, spec: &CryptoNegotiationSpec) -> Result<(), DomainError> {
        spec.validate()
    }
}

#[derive(Debug, Clone)]
pub struct DeterministicAirgapAdapter {
    pub spiffe_id: String,
    pub simulate_post_failure: bool,
}

impl CryptoFipsPort for DeterministicAirgapAdapter {
    fn verify_fips_post(&self) -> Result<FipsPostAttestation, DomainError> {
        if self.simulate_post_failure {
            return Err(DomainError::FipsPostFailed);
        }
        #[cfg(feature = "fips")]
        {
            StrictRuntimeFipsVerifier::verify_live()
        }
        #[cfg(all(not(feature = "fips"), not(debug_assertions)))]
        {
            Err(DomainError::FipsPostFailed)
        }
        #[cfg(all(not(feature = "fips"), debug_assertions))]
        Ok(FipsPostAttestation {
            module_name: "AWS-LC (non-FIPS debug build)".to_string(),
            cmvp_certificate: "UNVALIDATED-DEBUG".to_string(),
            fips_version: 0,
            post_verified: false,
        })
    }

    fn validate_transport_spec(&self, spec: &CryptoNegotiationSpec) -> Result<(), DomainError> {
        spec.validate()
    }
}

impl WorkloadIdentityPort for DeterministicAirgapAdapter {
    fn current_spiffe_id(&self) -> Result<String, DomainError> {
        if !self.spiffe_id.starts_with("spiffe://") {
            return Err(DomainError::SpiffeUnavailable(
                "missing valid SPIFFE ID".to_string(),
            ));
        }
        Ok(self.spiffe_id.clone())
    }

    fn validate_oidc_issuer(
        &self,
        issuer: &str,
        allow_private_net: bool,
    ) -> Result<(), DomainError> {
        oidc::validate_issuer_url_policy(issuer, allow_private_net)
    }
}

impl ArtifactTrustPort for DeterministicAirgapAdapter {
    fn verify_offline_slsa_l3(
        &self,
        digest_ref: &str,
        bundle_bytes: &[u8],
        trusted_root_json: &[u8],
    ) -> Result<(), DomainError> {
        verify_offline_bundle_and_root(digest_ref, bundle_bytes, trusted_root_json)
    }
}

/// Verifies an artifact offline using on-disk `bundle_path` and `trusted_root_path`
/// under the explicit crypto profile (`allow_transitional_p384`).
pub fn verify_offline_artifact_files_for_profile(
    digest_ref: &str,
    bundle_path: &str,
    trusted_root_path: &str,
    require_offline: bool,
    allow_transitional_p384: bool,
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
    let root_bytes = std::fs::read(trusted_root_path).map_err(|e| {
        DomainError::SlsaUnverified(format!(
            "missing or unreadable trusted_root_path '{trusted_root_path}': {e}"
        ))
    })?;
    let bundle_bytes = std::fs::read(bundle_path).map_err(|e| {
        DomainError::SlsaUnverified(format!(
            "missing or unreadable bundle_path '{bundle_path}': {e}"
        ))
    })?;
    verify_offline_bundle_and_root_for_profile(
        digest_ref,
        &bundle_bytes,
        &root_bytes,
        allow_transitional_p384,
    )
}

/// Strict CNSA 2.0 convenience wrapper (`allow_transitional_p384 = false`).
pub fn verify_offline_artifact_files(
    _adapter: &DeterministicAirgapAdapter,
    digest_ref: &str,
    bundle_path: &str,
    trusted_root_path: &str,
    require_offline: bool,
) -> Result<(), DomainError> {
    verify_offline_artifact_files_for_profile(
        digest_ref,
        bundle_path,
        trusted_root_path,
        require_offline,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_closed_fips_post_and_oidc_ssrf() {
        let failing = DeterministicAirgapAdapter {
            spiffe_id: "spiffe://ckodex.internal/ci/runner".to_string(),
            simulate_post_failure: true,
        };
        assert!(matches!(
            failing.verify_fips_post(),
            Err(DomainError::FipsPostFailed)
        ));

        let ok = DeterministicAirgapAdapter {
            spiffe_id: "spiffe://ckodex.internal/ci/runner".to_string(),
            simulate_post_failure: false,
        };
        assert!(
            ok.validate_oidc_issuer(
                "https://vault.internal.corp/v1/identity/oidc/provider/main",
                false
            )
            .is_err()
        );
        assert!(
            ok.validate_oidc_issuer(
                "https://vault.internal.corp/v1/identity/oidc/provider/main",
                true
            )
            .is_ok()
        );
    }

    #[test]
    fn offline_trusted_root_file_verification() {
        let adapter = DeterministicAirgapAdapter {
            spiffe_id: "spiffe://ckodex.internal/ci/runner".to_string(),
            simulate_post_failure: false,
        };
        let digest_ref = "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
        let root_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../specs/conformance/airgap-fixtures/trusted-root.json"
        );
        let bundle_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json"
        );
        assert!(
            verify_offline_artifact_files(&adapter, digest_ref, bundle_path, root_path, true)
                .is_ok()
        );
        // Missing files must fail closed
        assert!(matches!(
            verify_offline_artifact_files(
                &adapter,
                digest_ref,
                "/nonexistent/bundle.sigstore.json",
                root_path,
                true
            ),
            Err(DomainError::SlsaUnverified(_))
        ));
        assert!(matches!(
            verify_offline_artifact_files(
                &adapter,
                digest_ref,
                bundle_path,
                "/nonexistent/trusted-root.json",
                true
            ),
            Err(DomainError::SlsaUnverified(_))
        ));
        // Non-JSON placeholder bytes must fail closed
        assert!(matches!(
            verify_offline_bundle_and_root(digest_ref, b"bundle.json", b"trusted-root.json"),
            Err(DomainError::SlsaUnverified(_))
        ));
    }

    #[test]
    fn strict_runtime_fips_verifier_fails_closed_without_fips_module() {
        let strict = StrictRuntimeFipsVerifier {
            spiffe_id: "spiffe://ckodex.internal/ci/runner".to_string(),
        };
        let adapter = DeterministicAirgapAdapter {
            spiffe_id: "spiffe://ckodex.internal/ci/runner".to_string(),
            simulate_post_failure: false,
        };
        assert!(!aws_lc_rs::awslc_version().is_empty());
        #[cfg(not(feature = "fips"))]
        {
            assert!(matches!(
                strict.verify_fips_post(),
                Err(DomainError::FipsPostFailed)
            ));
            let info = adapter.verify_fips_post().unwrap();
            assert_eq!(info.module_name, "AWS-LC (non-FIPS debug build)");
            assert!(!info.post_verified);
            assert_eq!(info.fips_version, 0);
            assert_eq!(info.cmvp_certificate, "UNVALIDATED-DEBUG");
        }
        #[cfg(feature = "fips")]
        {
            let info = strict.verify_fips_post().unwrap();
            assert!(info.post_verified && info.fips_version > 0);
            assert!(info.module_name.starts_with("AWS-LC FIPS"));
            assert!(
                adapter
                    .verify_fips_post()
                    .unwrap()
                    .module_name
                    .starts_with("AWS-LC FIPS")
            );
        }
    }
}
