#![forbid(unsafe_code)]
//! Zone Z3: Admission & signed evidence verification sidecar (`ckodex-gate`).
//!
//! Enforces non-bypassable pre-execution admission rules:
//! 1. Mandatory anti-invariant dominance (never average or derogate away).
//! 2. Verified FIPS 140-3 POST + CNSA 2.0 compliance via Zone Z2 adapters.
//! 3. Strict SPIFFE trust-zone identity matching `specs/policy/zone_boundaries.rego`.
//! 4. Immutable `@sha256:` image/module digest pinning (no mutable tags).
//! 5. Cryptographic offline SLSA Level 3 + `trusted_root.json` verification and
//!    `ML-DSA-87` signed 6D State Vector admission receipts.

use libdagger_adapters::{
    Cnsa2TimestampVerifier, DeterministicAirgapAdapter, MlDsa87Signer, SignedTimestampEnvelope,
    TrustStoreGuard, decode_base64, from_authenticated_snapshot, sign_timestamp_envelope,
    to_authenticated_snapshot, verify_offline_bundle_and_root,
};
use libdagger_domain::{
    AgentSandboxPolicy, CachedStateEntry, CapabilityLease, CasAccessRequest, ClockGuard,
    CryptoFipsPort, DomainError, MerkleFlightRecorder, MerkleInclusionProof,
    ModuleCapabilityManifest, ReplayCache, SnapshotError, StateReuseRequest, TimeSecurityError,
    UtcTimestamp, attenuate_capability_lease, authorize_module_capabilities, evaluate_cas_access,
    evaluate_sandbox_step, evaluate_state_reuse, sha384_hex, validate_capability_lease,
    validate_immutable_digest_ref,
};

pub mod rego_engine;
pub mod scope_registry;
pub mod server;
pub mod uds_bridge;
pub use rego_engine::EmbeddedPolicyEngine;
pub use scope_registry::{
    MAX_QUARANTINED_URNS, MAX_REGISTERED_SCOPES, ScopeHeartbeatRequest, ScopeHeartbeatResponse,
    ScopeRegisterRequest, ScopeRegisterResponse, ScopeRegistry, ScopeResetRequest,
    ScopeResetResponse, ScopeRevokeRequest, ScopeRevokeResponse, ScopeStatusListResponse,
    ScopeStatusSummary, SignedResetEvidenceDto,
};
pub use server::{
    AdmitModuleHttpRequest, AdmitModuleHttpResponse, AttenuateLeaseHttpRequest,
    AttenuateLeaseHttpResponse, CacheReuseHttpRequest, CacheReuseHttpResponse, CasAccessEntryDto,
    CasAccessHttpRequest, CasAccessHttpResponse, CkodexGateServer, PolicyEvalHttpRequest,
    PolicyEvalHttpResponse, RouteAuthzRequest, RouteAuthzResponse, SandboxBudgetDto,
    SandboxPolicyDto, SandboxStepHttpRequest, SandboxStepHttpResponse,
};
pub use uds_bridge::{
    GateBridgeRequest, GateBridgeResponse, MAX_GATE_BRIDGE_MESSAGE_BYTES, UnixGateBridgeClient,
};

/// Domain-separation context for FIPS 204 `ML-DSA-87` admission receipts.
pub const GATE_ADMISSION_CONTEXT: &[u8] = b"ckodex.gate.admission.v1";

/// Domain-separation context for FIPS 204 `ML-DSA-87` cache reuse permits.
pub const GATE_CACHE_REUSE_CONTEXT: &[u8] = b"ckodex.gate.cache-reuse.v1";

/// Domain-separation context for FIPS 204 `ML-DSA-87` attenuated capability leases.
pub const GATE_LEASE_CONTEXT: &[u8] = b"ckodex.gate.capability-lease.v1";

/// Domain-separation context for FIPS 204 `ML-DSA-87` module admission receipts.
pub const GATE_MODULE_ADMIT_CONTEXT: &[u8] = b"ckodex.gate.module-admit.v1";

/// Domain-separation context for FIPS 204 `ML-DSA-87` OCI image admission receipts (CM-14).
pub const GATE_IMAGE_ADMIT_CONTEXT: &[u8] = b"ckodex.gate.image-admit.v1";

/// Domain-separation context for FIPS 204 `ML-DSA-87` Two-Tier Sovereign CAS access permits.
pub const GATE_CAS_ACCESS_CONTEXT: &[u8] = b"ckodex.gate.cas-access.v1";

/// Domain-separation context for FIPS 204 `ML-DSA-87` AI agent sandbox step permits.
pub const GATE_SANDBOX_STEP_CONTEXT: &[u8] = b"ckodex.gate.sandbox-step.v1";

/// Domain-separation context for FIPS 204 `ML-DSA-87` cross-process Leased Scope events.
pub const GATE_SCOPE_EVENT_CONTEXT: &[u8] = b"ckodex.gate.scope-event.v1";

/// Length-prefixed binary encoding eliminating delimiter-injection ambiguity in signed payloads.
pub(crate) fn encode_signed_fields(domain: &str, fields: &[&str]) -> Vec<u8> {
    let total = 8 + domain.len() + 8 + fields.iter().map(|f| 8 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(domain.len() as u64).to_be_bytes());
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&(fields.len() as u64).to_be_bytes());
    for f in fields {
        out.extend_from_slice(&(f.len() as u64).to_be_bytes());
        out.extend_from_slice(f.as_bytes());
    }
    out
}

pub(crate) fn encode_signed_fields_with_list(
    domain: &str,
    fields: &[&str],
    list: &[String],
) -> Vec<u8> {
    let mut out = encode_signed_fields(domain, fields);
    out.extend_from_slice(&(list.len() as u64).to_be_bytes());
    for item in list {
        out.extend_from_slice(&(item.len() as u64).to_be_bytes());
        out.extend_from_slice(item.as_bytes());
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionDecision {
    Admit,
    AdmitWithObligations(Vec<String>),
    Deny(&'static str),
    Quarantine(&'static str),
}

impl AdmissionDecision {
    pub(crate) fn tag_string(&self) -> String {
        match self {
            Self::Admit => "ADMIT".to_string(),
            Self::AdmitWithObligations(obs) => {
                format!("ADMIT_WITH_OBLIGATIONS({})", obs.join(";"))
            }
            Self::Deny(reason) => format!("DENY:{reason}"),
            Self::Quarantine(reason) => format!("QUARANTINE:{reason}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionRequest {
    pub artifact_ref: String,
    pub offline_slsa_verified: bool,
    pub fips_post_verified: bool,
    pub anti_violations: usize,
}

/// Verifies a CNSA 2.0 signed-timestamp envelope through `Cnsa2TimestampVerifier`.
/// Collapses all internal failure reasons into `TimeSecurityError::Rejected`.
pub fn verify_gate_timestamp_envelope(
    verifier: &Cnsa2TimestampVerifier<'_>,
    env: &SignedTimestampEnvelope,
    now: UtcTimestamp,
) -> Result<(), TimeSecurityError> {
    verifier.verify(env, now, None)
}

/// Runs a deterministic live CNSA 2.0 `time_guard` self-check using the gate's `ML-DSA-87` signer.
pub fn self_check_time_guard(signer: &MlDsa87Signer) -> Result<(), String> {
    let pk_raw = hex::decode(signer.verifying_key_hex()).map_err(|e| format!("decode vk: {e}"))?;
    let root_bytes = serde_json::to_vec(&serde_json::json!({
        "offlineOnly": true,
        "tufRequired": false,
        "tlogs": [{ "baseUrl": "https://rekor.internal.corp", "hashAlgorithm": "SHA2_384" }],
        "trustedSigners": [{
            "id": "spiffe://ckodex.internal/services/ckodex-gate",
            "algorithm": "ML-DSA-87",
            "verifyingKeySha384": sha384_hex(&pk_raw)
        }]
    }))
    .map_err(|e| format!("serialize time_guard root: {e}"))?;
    let mac_key = b"ckodex-gate-time-guard-self-check-hmac-sha384-v1";
    let now = UtcTimestamp::from_second(1_800_000_000)
        .map_err(|e| format!("invalid self-check timestamp: {e:?}"))?;
    let clock = ClockGuard::new(now);
    let replay = ReplayCache::with_max_entries(16);
    let verifier = Cnsa2TimestampVerifier {
        trusted_root_bytes: &root_bytes,
        mac_key: Some(mac_key),
        clock: &clock,
        replay: &replay,
    };
    let env = sign_timestamp_envelope(
        signer,
        Some(mac_key),
        b"spiffe://ckodex.internal/services/ckodex-gate",
        b"self-check",
        now,
        [0x42; 16],
    )
    .map_err(|e| format!("sign time_guard envelope: {e}"))?;
    verify_gate_timestamp_envelope(&verifier, &env, now)
        .map_err(|e| format!("valid time_guard envelope rejected: {e}"))?;
    if verify_gate_timestamp_envelope(&verifier, &env, now) != Err(TimeSecurityError::Rejected) {
        return Err("time_guard self-check failed to reject replayed nonce".to_string());
    }
    let earlier = UtcTimestamp::from_second(1_799_999_995)
        .map_err(|e| format!("invalid rollback timestamp: {e:?}"))?;
    if verify_gate_timestamp_envelope(&verifier, &env, earlier) != Err(TimeSecurityError::Rejected)
    {
        return Err("time_guard self-check failed to reject clock rollback".to_string());
    }
    let snap = to_authenticated_snapshot(&replay, mac_key)
        .map_err(|e| format!("encode replay snapshot: {e}"))?;
    let restored = from_authenticated_snapshot(&snap, mac_key)
        .map_err(|e| format!("decode replay snapshot: {e}"))?;
    if restored.len() != 1 {
        return Err("time_guard replay snapshot roundtrip count mismatch".to_string());
    }
    let mut bad_snap = snap;
    bad_snap[0] ^= 0x01;
    if from_authenticated_snapshot(&bad_snap, mac_key).err()
        != Some(SnapshotError::AuthenticationFailed)
    {
        return Err("time_guard self-check failed to reject tampered snapshot HMAC".to_string());
    }
    Ok(())
}

/// Legacy lightweight admission check preserved for backwards-compatible callers.
pub fn evaluate_admission(req: &AdmissionRequest) -> AdmissionDecision {
    if req.anti_violations > 0 {
        return AdmissionDecision::Deny("mandatory anti-invariant violation");
    }
    if !req.fips_post_verified {
        return AdmissionDecision::Deny("missing FIPS 140-3 POST attestation");
    }
    if !req.artifact_ref.contains("@sha256:") {
        return AdmissionDecision::Deny("mutable image/module tag rejected");
    }
    if !req.offline_slsa_verified {
        return AdmissionDecision::Deny("missing offline SLSA Level 3 verification");
    }
    AdmissionDecision::Admit
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Empty,
    Present,
    Unknown,
    Redacted,
}

impl Presence {
    fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "EMPTY",
            Self::Present => "PRESENT",
            Self::Unknown => "UNKNOWN",
            Self::Redacted => "REDACTED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Valence {
    Positive,
    Negative,
    Neutral,
    Mixed,
}

impl Valence {
    fn as_str(self) -> &'static str {
        match self {
            Self::Positive => "POSITIVE",
            Self::Negative => "NEGATIVE",
            Self::Neutral => "NEUTRAL",
            Self::Mixed => "MIXED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coherence {
    Coherent,
    Partial,
    Decoherent,
}

impl Coherence {
    fn as_str(self) -> &'static str {
        match self {
            Self::Coherent => "COHERENT",
            Self::Partial => "PARTIAL",
            Self::Decoherent => "DECOHERENT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceStatus {
    Verified,
    Unverified,
    Tampered,
    Missing,
}

impl EvidenceStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::Unverified => "UNVERIFIED",
            Self::Tampered => "TAMPERED",
            Self::Missing => "MISSING",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    Admitted,
    Denied,
    Quarantined,
    Degraded,
}

impl LifecycleState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "ADMITTED",
            Self::Denied => "DENIED",
            Self::Quarantined => "QUARANTINED",
            Self::Degraded => "DEGRADED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalMode {
    Normal,
    Degraded,
    SafeHold,
    Quarantined,
}

impl OperationalMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "NORMAL",
            Self::Degraded => "DEGRADED",
            Self::SafeHold => "SAFE_HOLD",
            Self::Quarantined => "QUARANTINED",
        }
    }
}

/// 6D Semantic State Vector (`S(e,t) = <P, V, C, E, L, tau>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateVector {
    pub presence: Presence,
    pub valence: Valence,
    pub coherence: Coherence,
    pub evidence: EvidenceStatus,
    pub lifecycle: LifecycleState,
    pub epoch: u64,
}

impl StateVector {
    #[must_use]
    pub fn canonical_str(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.presence.as_str(),
            self.valence.as_str(),
            self.coherence.as_str(),
            self.evidence.as_str(),
            self.lifecycle.as_str(),
            self.epoch
        )
    }
}

/// Time-bounded explicit derogation metadata. Never converts a failed invariant into PASS/Normal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerogationRecord {
    pub failed_requirement: String,
    pub scope: String,
    pub authority: String,
    pub justification: String,
    pub compensating_controls: Vec<String>,
    pub expiry_unix_s: u64,
    pub reeval_trigger: String,
}

/// Full governed admission evaluation input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernedAdmissionInput {
    pub artifact_ref: String,
    pub target_zone: String,
    pub caller_spiffe_id: String,
    pub bundle_bytes: Vec<u8>,
    pub trusted_root_json: Vec<u8>,
    pub ca_bundle_pem: Option<Vec<u8>>,
    pub simulate_fips_post_failure: bool,
    pub anti_invariants: Vec<String>,
    pub derogation: Option<DerogationRecord>,
    pub now_unix_s: u64,
    pub epoch: u64,
}

/// FIPS 204 `ML-DSA-87` signed admission receipt binding input evidence and 6D state vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionReceipt {
    pub algorithm: String,
    pub artifact_ref: String,
    pub target_zone: String,
    pub caller_spiffe_id: String,
    pub evidence_sha384: String,
    pub decision: String,
    pub state: StateVector,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl AdmissionReceipt {
    fn payload_bytes(
        artifact_ref: &str,
        target_zone: &str,
        caller_spiffe_id: &str,
        evidence_sha384: &str,
        decision: &str,
        state: &StateVector,
    ) -> Vec<u8> {
        let state_str = state.canonical_str();
        encode_signed_fields(
            "ckodex.gate.admission.v2",
            &[
                artifact_ref,
                target_zone,
                caller_spiffe_id,
                evidence_sha384,
                decision,
                &state_str,
            ],
        )
    }

    pub fn verify(&self) -> Result<(), DomainError> {
        if self.algorithm != "ML-DSA-87" {
            return Err(DomainError::SlsaUnverified(format!(
                "unsupported admission receipt algorithm '{}'",
                self.algorithm
            )));
        }
        let payload = Self::payload_bytes(
            &self.artifact_ref,
            &self.target_zone,
            &self.caller_spiffe_id,
            &self.evidence_sha384,
            &self.decision,
            &self.state,
        );
        let pk = hex::decode(&self.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad gate receipt pk hex: {e}")))?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad gate receipt sig hex: {e}")))?;
        MlDsa87Signer::verify_with_context(&pk, &payload, GATE_ADMISSION_CONTEXT, &sig)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernedAdmissionOutcome {
    pub decision: AdmissionDecision,
    pub state: StateVector,
    pub mode: OperationalMode,
    pub obligations: Vec<String>,
    pub receipt: AdmissionReceipt,
}

/// Canonical SPIFFE identity mapping matching `specs/policy/zone_boundaries.rego`.
#[must_use]
pub fn zone_spiffe_identity(zone: &str) -> Option<&'static str> {
    match zone {
        "Z0-specs" => Some("spiffe://ckodex.internal/ci/signer/specs"),
        "Z1-runtime" => Some("spiffe://ckodex.internal/ci/signer/runtime"),
        "Z2-client-core" => Some("spiffe://ckodex.internal/ci/signer/client-core"),
        "Z3-sdks-services" => Some("spiffe://ckodex.internal/ci/signer/apps"),
        "Z4-ci-deploy" => Some("spiffe://ckodex.internal/ci/signer/platform"),
        _ => None,
    }
}

pub(crate) fn build_and_sign_receipt(
    artifact_ref: &str,
    target_zone: &str,
    caller_spiffe_id: &str,
    evidence_sha384: String,
    decision: &AdmissionDecision,
    state: StateVector,
    signer: &MlDsa87Signer,
) -> Result<AdmissionReceipt, DomainError> {
    let decision_str = decision.tag_string();
    let payload = AdmissionReceipt::payload_bytes(
        artifact_ref,
        target_zone,
        caller_spiffe_id,
        &evidence_sha384,
        &decision_str,
        &state,
    );
    let sig = signer.sign_with_context(&payload, GATE_ADMISSION_CONTEXT)?;
    Ok(AdmissionReceipt {
        algorithm: "ML-DSA-87".to_string(),
        artifact_ref: artifact_ref.to_string(),
        target_zone: target_zone.to_string(),
        caller_spiffe_id: caller_spiffe_id.to_string(),
        evidence_sha384,
        decision: decision_str,
        state,
        verifying_key_hex: signer.verifying_key_hex(),
        signature_hex: hex::encode(sig),
    })
}

fn sign_outcome(
    input: &GovernedAdmissionInput,
    signer: &MlDsa87Signer,
    decision: AdmissionDecision,
    state: StateVector,
    mode: OperationalMode,
    obligations: Vec<String>,
) -> Result<GovernedAdmissionOutcome, DomainError> {
    let mut combined = Vec::with_capacity(input.bundle_bytes.len() + input.trusted_root_json.len());
    combined.extend_from_slice(&input.bundle_bytes);
    combined.extend_from_slice(&input.trusted_root_json);
    let evidence_sha384 = sha384_hex(&combined);
    let receipt = build_and_sign_receipt(
        &input.artifact_ref,
        &input.target_zone,
        &input.caller_spiffe_id,
        evidence_sha384,
        &decision,
        state,
        signer,
    )?;
    Ok(GovernedAdmissionOutcome {
        decision,
        state,
        mode,
        obligations,
        receipt,
    })
}

/// Evaluates governed admission across mandatory invariants, FIPS POST, SPIFFE zone identity,
/// immutable digest pinning, and cryptographic offline SLSA Level 3 verification.
pub fn evaluate_governed_admission(
    input: &GovernedAdmissionInput,
    signer: &MlDsa87Signer,
) -> Result<GovernedAdmissionOutcome, DomainError> {
    let has_any_evidence = !input.bundle_bytes.is_empty() && !input.trusted_root_json.is_empty();
    let initial_presence = if has_any_evidence {
        Presence::Present
    } else {
        Presence::Empty
    };

    // 1. Mandatory anti-invariants dominate everything and cannot be derogated.
    if !input.anti_invariants.is_empty() {
        return sign_outcome(
            input,
            signer,
            AdmissionDecision::Deny("mandatory anti-invariant violation"),
            StateVector {
                presence: initial_presence,
                valence: Valence::Negative,
                coherence: Coherence::Decoherent,
                evidence: if has_any_evidence {
                    EvidenceStatus::Tampered
                } else {
                    EvidenceStatus::Missing
                },
                lifecycle: LifecycleState::Denied,
                epoch: input.epoch,
            },
            OperationalMode::SafeHold,
            Vec::new(),
        );
    }

    // 2. FIPS 140-3 POST attestation via Zone Z2 adapter (cannot be derogated).
    let adapter = DeterministicAirgapAdapter {
        spiffe_id: input.caller_spiffe_id.clone(),
        simulate_post_failure: input.simulate_fips_post_failure,
    };
    if adapter.verify_fips_post().is_err() {
        return sign_outcome(
            input,
            signer,
            AdmissionDecision::Quarantine("FIPS 140-3 POST failed"),
            StateVector {
                presence: initial_presence,
                valence: Valence::Negative,
                coherence: Coherence::Decoherent,
                evidence: EvidenceStatus::Unverified,
                lifecycle: LifecycleState::Quarantined,
                epoch: input.epoch,
            },
            OperationalMode::Quarantined,
            Vec::new(),
        );
    }

    // 2b. Stage 5.2 Offline PKI Trust-Store Guard (cannot be derogated).
    if let Some(pem) = &input.ca_bundle_pem {
        let pki_ok = TrustStoreGuard::audit_pem_bundle(pem).is_ok_and(|rep| rep.clean);
        if !pki_ok {
            return sign_outcome(
                input,
                signer,
                AdmissionDecision::Quarantine("compromised CA in trust store"),
                StateVector {
                    presence: Presence::Present,
                    valence: Valence::Negative,
                    coherence: Coherence::Decoherent,
                    evidence: EvidenceStatus::Tampered,
                    lifecycle: LifecycleState::Quarantined,
                    epoch: input.epoch,
                },
                OperationalMode::Quarantined,
                Vec::new(),
            );
        }
    }

    // 3. SPIFFE zone identity check (prevents zone impersonation / privilege escalation).
    let expected_spiffe = zone_spiffe_identity(&input.target_zone);
    if expected_spiffe != Some(input.caller_spiffe_id.as_str()) {
        return sign_outcome(
            input,
            signer,
            AdmissionDecision::Deny("SPIFFE zone escalation denied"),
            StateVector {
                presence: initial_presence,
                valence: Valence::Negative,
                coherence: Coherence::Decoherent,
                evidence: EvidenceStatus::Unverified,
                lifecycle: LifecycleState::Denied,
                epoch: input.epoch,
            },
            OperationalMode::SafeHold,
            Vec::new(),
        );
    }

    // 4. Immutable `@sha256:<64-hex>` reference pinning.
    if validate_immutable_digest_ref(&input.artifact_ref).is_err() {
        return sign_outcome(
            input,
            signer,
            AdmissionDecision::Deny("mutable or malformed artifact digest rejected"),
            StateVector {
                presence: initial_presence,
                valence: Valence::Negative,
                coherence: Coherence::Decoherent,
                evidence: EvidenceStatus::Unverified,
                lifecycle: LifecycleState::Denied,
                epoch: input.epoch,
            },
            OperationalMode::SafeHold,
            Vec::new(),
        );
    }

    // 5. Real cryptographic offline SLSA L3 + trusted_root verification.
    match verify_offline_bundle_and_root(
        &input.artifact_ref,
        &input.bundle_bytes,
        &input.trusted_root_json,
    ) {
        Ok(()) => sign_outcome(
            input,
            signer,
            AdmissionDecision::Admit,
            StateVector {
                presence: Presence::Present,
                valence: Valence::Positive,
                coherence: Coherence::Coherent,
                evidence: EvidenceStatus::Verified,
                lifecycle: LifecycleState::Admitted,
                epoch: input.epoch,
            },
            OperationalMode::Normal,
            Vec::new(),
        ),
        Err(_) => {
            let ev_status = if !has_any_evidence {
                EvidenceStatus::Missing
            } else {
                EvidenceStatus::Tampered
            };

            if let Some(d) = &input.derogation
                && input.now_unix_s < d.expiry_unix_s
                && d.failed_requirement == "offline_slsa_l3"
                && !d.compensating_controls.is_empty()
                && !d.authority.is_empty()
            {
                let mut obligations = d.compensating_controls.clone();
                obligations.push(format!("reeval:{}", d.reeval_trigger));
                return sign_outcome(
                    input,
                    signer,
                    AdmissionDecision::AdmitWithObligations(obligations.clone()),
                    StateVector {
                        presence: initial_presence,
                        valence: Valence::Negative,
                        coherence: Coherence::Partial,
                        evidence: ev_status,
                        lifecycle: LifecycleState::Degraded,
                        epoch: input.epoch,
                    },
                    OperationalMode::Degraded,
                    obligations,
                );
            }

            sign_outcome(
                input,
                signer,
                AdmissionDecision::Deny("offline SLSA Level 3 verification failed"),
                StateVector {
                    presence: initial_presence,
                    valence: Valence::Negative,
                    coherence: Coherence::Decoherent,
                    evidence: ev_status,
                    lifecycle: LifecycleState::Denied,
                    epoch: input.epoch,
                },
                OperationalMode::SafeHold,
                Vec::new(),
            )
        }
    }
}

/// Cryptographically signed cache reuse decision (`CacheHit != ReuseAuthorized`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedStateReusePermit {
    pub entry_key: String,
    pub allow_reuse: bool,
    pub denial_reasons: Vec<String>,
    pub policy_epoch: String,
    pub trust_epoch: String,
    pub state_summary: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl SignedStateReusePermit {
    fn payload_bytes(
        entry_key: &str,
        allow_reuse: bool,
        denial_reasons: &[String],
        policy_epoch: &str,
        trust_epoch: &str,
        state_summary: &str,
    ) -> Vec<u8> {
        let allow_str = if allow_reuse { "true" } else { "false" };
        encode_signed_fields_with_list(
            "ckodex.gate.cache-reuse.v2",
            &[
                entry_key,
                allow_str,
                policy_epoch,
                trust_epoch,
                state_summary,
            ],
            denial_reasons,
        )
    }

    #[must_use]
    pub fn merkle_leaf_bytes(&self) -> Vec<u8> {
        serde_json::json!({
            "kind": "reuse",
            "entry_key": self.entry_key,
            "allow_reuse": self.allow_reuse,
            "signature_hex": self.signature_hex,
        })
        .to_string()
        .into_bytes()
    }

    pub fn verify(&self) -> Result<(), DomainError> {
        if self.algorithm != "ML-DSA-87" {
            return Err(DomainError::SlsaUnverified(format!(
                "unsupported reuse permit algorithm '{}'",
                self.algorithm
            )));
        }
        let payload = Self::payload_bytes(
            &self.entry_key,
            self.allow_reuse,
            &self.denial_reasons,
            &self.policy_epoch,
            &self.trust_epoch,
            &self.state_summary,
        );
        let pk = hex::decode(&self.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad reuse permit pk hex: {e}")))?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad reuse permit sig hex: {e}")))?;
        MlDsa87Signer::verify_with_context(&pk, &payload, GATE_CACHE_REUSE_CONTEXT, &sig)
    }
}

/// Evaluates whether a cached execution entry can be safely reused under the active policy/trust
/// epochs and target tier, emitting a signed `ML-DSA-87` `SignedStateReusePermit`.
pub fn evaluate_cache_reuse(
    entry: &CachedStateEntry,
    req: &StateReuseRequest,
    signer: &MlDsa87Signer,
) -> Result<SignedStateReusePermit, DomainError> {
    let dec = evaluate_state_reuse(entry, req);
    let state_summary = format!(
        "{:?}|{:?}|{}",
        dec.resulting_state.valence, dec.resulting_state.coherence, dec.resulting_state.epoch
    );
    let payload = SignedStateReusePermit::payload_bytes(
        &entry.key,
        dec.allow_reuse,
        &dec.denial_reasons,
        &req.current_policy_epoch,
        &req.current_trust_epoch,
        &state_summary,
    );
    let sig = signer.sign_with_context(&payload, GATE_CACHE_REUSE_CONTEXT)?;
    Ok(SignedStateReusePermit {
        entry_key: entry.key.clone(),
        allow_reuse: dec.allow_reuse,
        denial_reasons: dec.denial_reasons,
        policy_epoch: req.current_policy_epoch.clone(),
        trust_epoch: req.current_trust_epoch.clone(),
        state_summary,
        algorithm: "ML-DSA-87".to_string(),
        verifying_key_hex: signer.verifying_key_hex(),
        signature_hex: hex::encode(sig),
    })
}

/// Cryptographically signed, time-bounded capability lease (`ML-DSA-87`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedCapabilityLease {
    pub lease_id: String,
    pub issuer_spiffe_id: String,
    pub subject_spiffe_id: String,
    pub allowed_pool: String,
    pub allowed_secret_schemes: Vec<String>,
    pub allow_network: bool,
    pub allowed_mounts: Vec<String>,
    pub issued_at_unix_s: u64,
    pub expires_at_unix_s: u64,
    #[serde(default)]
    pub parent_lease_sha384: Option<String>,
    pub lease_sha384: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl SignedCapabilityLease {
    fn parse_pool(raw: &str) -> Result<libdagger_domain::CacheTrustTier, DomainError> {
        match raw {
            "protected-rw" | "protected" => Ok(libdagger_domain::CacheTrustTier::ProtectedRw),
            "isolated-pr-ro" | "pr" => Ok(libdagger_domain::CacheTrustTier::IsolatedPrRo),
            "untrusted-sandbox" => Ok(libdagger_domain::CacheTrustTier::UntrustedSandbox),
            other => Err(DomainError::InvalidArgument(format!(
                "invalid allowed_pool '{other}'"
            ))),
        }
    }

    pub fn to_domain(&self) -> Result<CapabilityLease, DomainError> {
        Ok(CapabilityLease {
            lease_id: self.lease_id.clone(),
            issuer_spiffe_id: self.issuer_spiffe_id.clone(),
            subject_spiffe_id: self.subject_spiffe_id.clone(),
            allowed_pool: Self::parse_pool(&self.allowed_pool)?,
            allowed_secret_schemes: self.allowed_secret_schemes.clone(),
            allow_network: self.allow_network,
            allowed_mounts: self.allowed_mounts.clone(),
            issued_at_unix_s: self.issued_at_unix_s,
            expires_at_unix_s: self.expires_at_unix_s,
            parent_lease_sha384: self.parent_lease_sha384.clone(),
        })
    }

    pub fn from_domain_signed(
        lease: &CapabilityLease,
        signer: &MlDsa87Signer,
    ) -> Result<Self, DomainError> {
        let digest = lease.canonical_digest_sha384();
        let sig = signer.sign_with_context(digest.as_bytes(), GATE_LEASE_CONTEXT)?;
        Ok(Self {
            lease_id: lease.lease_id.clone(),
            issuer_spiffe_id: lease.issuer_spiffe_id.clone(),
            subject_spiffe_id: lease.subject_spiffe_id.clone(),
            allowed_pool: lease.allowed_pool.as_str().to_string(),
            allowed_secret_schemes: lease.allowed_secret_schemes.clone(),
            allow_network: lease.allow_network,
            allowed_mounts: lease.allowed_mounts.clone(),
            issued_at_unix_s: lease.issued_at_unix_s,
            expires_at_unix_s: lease.expires_at_unix_s,
            parent_lease_sha384: lease.parent_lease_sha384.clone(),
            lease_sha384: digest,
            algorithm: "ML-DSA-87".to_string(),
            verifying_key_hex: signer.verifying_key_hex(),
            signature_hex: hex::encode(sig),
        })
    }

    pub fn verify_with_authority(
        &self,
        expected_verifying_key_hex: &str,
    ) -> Result<CapabilityLease, DomainError> {
        let got = self.verifying_key_hex.as_bytes();
        let exp = expected_verifying_key_hex.as_bytes();
        let mut diff = 0u8;
        for (a, b) in got.iter().zip(exp.iter()) {
            diff |= a ^ b;
        }
        if got.len() != exp.len() || diff != 0 {
            return Err(DomainError::SlsaUnverified(
                "capability lease signed by untrusted authority key".to_string(),
            ));
        }
        self.verify()
    }

    pub fn verify(&self) -> Result<CapabilityLease, DomainError> {
        if self.algorithm != "ML-DSA-87" {
            return Err(DomainError::SlsaUnverified(format!(
                "unsupported lease signature algorithm '{}'",
                self.algorithm
            )));
        }
        let dom = self.to_domain()?;
        let computed = dom.canonical_digest_sha384();
        if computed != self.lease_sha384 {
            return Err(DomainError::SlsaUnverified(
                "capability lease digest mismatch (tampered lease fields)".to_string(),
            ));
        }
        let pk = hex::decode(&self.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad lease pk hex: {e}")))?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad lease sig hex: {e}")))?;
        MlDsa87Signer::verify_with_context(&pk, computed.as_bytes(), GATE_LEASE_CONTEXT, &sig)?;
        Ok(dom)
    }

    #[must_use]
    pub fn merkle_leaf_bytes(&self) -> Vec<u8> {
        format!(
            "lease|{}|{}|{}",
            self.lease_id, self.lease_sha384, self.signature_hex
        )
        .into_bytes()
    }
}

/// Evaluates root or attenuated child capability lease minting under `ckodex-gate`.
pub fn mint_or_attenuate_lease(
    parent: Option<&SignedCapabilityLease>,
    requested: &CapabilityLease,
    now_unix_s: u64,
    signer: &MlDsa87Signer,
) -> Result<SignedCapabilityLease, DomainError> {
    let effective = match parent {
        Some(p) => {
            let parent_dom = p.verify_with_authority(&signer.verifying_key_hex())?;
            attenuate_capability_lease(&parent_dom, requested, now_unix_s)?
        }
        None => {
            validate_capability_lease(requested, now_unix_s)?;
            requested.clone()
        }
    };
    SignedCapabilityLease::from_domain_signed(&effective, signer)
}

fn extract_bundle_sbom_components(bundle_bytes: &[u8]) -> Vec<serde_json::Value> {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(bundle_bytes) else {
        return Vec::new();
    };
    if let Some(arr) = v
        .get("sbom")
        .and_then(|s| s.get("components"))
        .and_then(|c| c.as_array())
    {
        return arr.clone();
    }
    if let Some(arr) = v.get("components").and_then(|c| c.as_array()) {
        return arr.clone();
    }
    if let Some(payload_b64) = v
        .get("dsseEnvelope")
        .and_then(|e| e.get("payload"))
        .and_then(|p| p.as_str())
        && let Ok(payload_bytes) = decode_base64(payload_b64)
        && let Ok(payload_val) = serde_json::from_slice::<serde_json::Value>(&payload_bytes)
        && let Some(pred) = payload_val.get("predicate")
    {
        if let Some(arr) = pred
            .get("sbom")
            .and_then(|s| s.get("components"))
            .and_then(|c| c.as_array())
        {
            return arr.clone();
        }
        if let Some(arr) = pred.get("components").and_then(|c| c.as_array()) {
            return arr.clone();
        }
    }
    Vec::new()
}

/// Evaluates module admission against an attenuated lease, offline `ML-DSA-87` bundle, and Rego.
pub fn admit_signed_module(
    manifest: &ModuleCapabilityManifest,
    lease: &SignedCapabilityLease,
    bundle_bytes: &[u8],
    trusted_root_json: &[u8],
    now_unix_s: u64,
    signer: &MlDsa87Signer,
) -> Result<(String, String), DomainError> {
    let lease_dom = lease.verify_with_authority(&signer.verifying_key_hex())?;
    authorize_module_capabilities(manifest, &lease_dom, now_unix_s)?;
    verify_offline_bundle_and_root(&manifest.module_ref, bundle_bytes, trusted_root_json)?;
    let digest_part = manifest
        .module_ref
        .split_once('@')
        .map(|(_, d)| d)
        .unwrap_or("");
    let sbom_components = extract_bundle_sbom_components(bundle_bytes);
    let sc_input = serde_json::json!({
        "build": { "offline": true },
        "sbom": {
            "formats": manifest.sbom_formats,
            "components": sbom_components
        },
        "dagger_lock": {
            "references": [{
                "name": manifest.module_name,
                "digest": digest_part
            }]
        },
        "anti_violations": []
    })
    .to_string();
    let sc_denies = EmbeddedPolicyEngine::new().evaluate_supply_chain(&sc_input)?;
    if !sc_denies.is_empty() {
        return Err(DomainError::SlsaUnverified(format!(
            "supply_chain policy denied module: {}",
            sc_denies.join("; ")
        )));
    }
    let receipt_payload = serde_json::json!({
        "decision": "ADMIT",
        "kind": "module-admit",
        "lease_sha384": lease.lease_sha384,
        "module_ref": manifest.module_ref,
        "now_unix_s": now_unix_s,
    })
    .to_string();
    let sig = signer.sign_with_context(receipt_payload.as_bytes(), GATE_MODULE_ADMIT_CONTEXT)?;
    Ok((receipt_payload, hex::encode(sig)))
}

/// Evaluates OCI container image admission against an immutable `@sha256:` reference,
/// an explicit digest allowlist, and an offline `ML-DSA-87` signature bundle (CM-14 / POAM-2026-04).
pub fn admit_oci_image(
    image_ref: &str,
    allowed_digests: &[String],
    bundle_bytes: &[u8],
    trusted_root_json: &[u8],
    signer: &MlDsa87Signer,
) -> Result<(String, String), DomainError> {
    validate_immutable_digest_ref(image_ref)?;
    let Some((_, digest_part)) = image_ref.split_once('@') else {
        return Err(DomainError::SlsaUnverified(
            "image reference missing immutable @sha256: digest".to_string(),
        ));
    };
    if allowed_digests.is_empty() {
        return Err(DomainError::SlsaUnverified(
            "image digest allowlist is empty (fail-closed)".to_string(),
        ));
    }
    if !allowed_digests.iter().any(|d| d == digest_part) {
        return Err(DomainError::SlsaUnverified(format!(
            "image digest '{digest_part}' is not in the admitted allowlist"
        )));
    }
    if bundle_bytes.is_empty() {
        return Err(DomainError::SlsaUnverified(
            "missing ML-DSA-87 signature bundle for image".to_string(),
        ));
    }
    if trusted_root_json.is_empty() {
        return Err(DomainError::SlsaUnverified(
            "missing trusted root for image signature verification".to_string(),
        ));
    }
    verify_offline_bundle_and_root(image_ref, bundle_bytes, trusted_root_json)?;
    let receipt_payload = serde_json::json!({
        "decision": "ADMIT",
        "kind": "oci-image-admit",
        "image_ref": image_ref,
        "digest": digest_part,
    })
    .to_string();
    let sig = signer.sign_with_context(receipt_payload.as_bytes(), GATE_IMAGE_ADMIT_CONTEXT)?;
    Ok((receipt_payload, hex::encode(sig)))
}

/// Cryptographically signed Two-Tier Sovereign CAS access permit (`ML-DSA-87`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCasAccessPermit {
    pub object_key: String,
    pub caller_spiffe_id: String,
    pub mode: String,
    pub allowed: bool,
    pub poisoning_attempt: bool,
    pub operational_mode: String,
    pub denial_reasons: Vec<String>,
    pub policy_epoch: String,
    pub trust_epoch: String,
    pub state_summary: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl SignedCasAccessPermit {
    fn payload_bytes(
        fields: (&str, &str, &str, bool, bool, &str),
        denial_reasons: &[String],
        epochs: (&str, &str),
        state_summary: &str,
    ) -> Vec<u8> {
        let (object_key, caller_spiffe_id, mode, allowed, poisoning_attempt, operational_mode) =
            fields;
        let (policy_epoch, trust_epoch) = epochs;
        let allowed_s = if allowed { "true" } else { "false" };
        let poison_s = if poisoning_attempt { "true" } else { "false" };
        encode_signed_fields_with_list(
            "ckodex.gate.cas-access.v2",
            &[
                object_key,
                caller_spiffe_id,
                mode,
                allowed_s,
                poison_s,
                operational_mode,
                policy_epoch,
                trust_epoch,
                state_summary,
            ],
            denial_reasons,
        )
    }

    #[must_use]
    pub fn merkle_leaf_bytes(&self) -> Vec<u8> {
        serde_json::json!({
            "kind": "cas",
            "object_key": self.object_key,
            "caller_spiffe_id": self.caller_spiffe_id,
            "allowed": self.allowed,
            "operational_mode": self.operational_mode,
            "signature_hex": self.signature_hex,
        })
        .to_string()
        .into_bytes()
    }

    pub fn verify(&self) -> Result<(), DomainError> {
        if self.algorithm != "ML-DSA-87" {
            return Err(DomainError::SlsaUnverified(format!(
                "unsupported CAS access permit algorithm '{}'",
                self.algorithm
            )));
        }
        let payload = Self::payload_bytes(
            (
                &self.object_key,
                &self.caller_spiffe_id,
                &self.mode,
                self.allowed,
                self.poisoning_attempt,
                &self.operational_mode,
            ),
            &self.denial_reasons,
            (&self.policy_epoch, &self.trust_epoch),
            &self.state_summary,
        );
        let pk = hex::decode(&self.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad cas permit pk hex: {e}")))?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad cas permit sig hex: {e}")))?;
        MlDsa87Signer::verify_with_context(&pk, &payload, GATE_CAS_ACCESS_CONTEXT, &sig)
    }
}

/// Evaluates Two-Tier Sovereign CAS access and returns an `ML-DSA-87` signed permit.
pub fn evaluate_cas_authorization(
    entry: Option<&CachedStateEntry>,
    req: &CasAccessRequest,
    signer: &MlDsa87Signer,
) -> Result<SignedCasAccessPermit, DomainError> {
    let dec = evaluate_cas_access(entry, req);
    let operational_mode = if dec.allowed {
        "NORMAL"
    } else if dec.poisoning_attempt {
        "QUARANTINED"
    } else {
        "SAFE_HOLD"
    };
    let state_summary = format!(
        "{:?}|{:?}|{:?}|{}",
        dec.resulting_state.valence,
        dec.resulting_state.coherence,
        dec.resulting_state.lifecycle,
        dec.resulting_state.epoch
    );
    let payload = SignedCasAccessPermit::payload_bytes(
        (
            &req.object_key,
            &req.caller_spiffe_id,
            req.mode.as_str(),
            dec.allowed,
            dec.poisoning_attempt,
            operational_mode,
        ),
        &dec.denial_reasons,
        (&req.current_policy_epoch, &req.current_trust_epoch),
        &state_summary,
    );
    let sig = signer.sign_with_context(&payload, GATE_CAS_ACCESS_CONTEXT)?;
    Ok(SignedCasAccessPermit {
        object_key: req.object_key.clone(),
        caller_spiffe_id: req.caller_spiffe_id.clone(),
        mode: req.mode.as_str().to_string(),
        allowed: dec.allowed,
        poisoning_attempt: dec.poisoning_attempt,
        operational_mode: operational_mode.to_string(),
        denial_reasons: dec.denial_reasons,
        policy_epoch: req.current_policy_epoch.clone(),
        trust_epoch: req.current_trust_epoch.clone(),
        state_summary,
        algorithm: "ML-DSA-87".to_string(),
        verifying_key_hex: signer.verifying_key_hex(),
        signature_hex: hex::encode(sig),
    })
}

/// Request bundle for evaluating a governed AI agent sandbox step.
#[derive(Debug, Clone)]
pub struct SandboxStepAuthzRequest<'a> {
    pub session_id: &'a str,
    pub agent_spiffe_id: &'a str,
    pub branch_name: &'a str,
    pub lease: &'a SignedCapabilityLease,
    pub policy: &'a AgentSandboxPolicy,
    pub argv: &'a [String],
    pub working_dir: &'a str,
    pub total_steps: u32,
    pub checkpoint_count: usize,
    pub started_at_unix_s: u64,
    pub now_unix_s: u64,
}

/// Cryptographically signed AI agent sandbox step permit (`ML-DSA-87`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSandboxStepPermit {
    pub session_id: String,
    pub agent_spiffe_id: String,
    pub branch_name: String,
    pub step_index: u32,
    pub command_sha384: String,
    pub allowed: bool,
    pub quarantined: bool,
    pub operational_mode: String,
    pub denial_reasons: Vec<String>,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl SignedSandboxStepPermit {
    fn payload_bytes(
        meta: (&str, &str, &str, u32, &str),
        flags: (bool, bool, &str),
        denial_reasons: &[String],
    ) -> Vec<u8> {
        let (session_id, agent_spiffe_id, branch_name, step_index, command_sha384) = meta;
        let (allowed, quarantined, operational_mode) = flags;
        let step_s = step_index.to_string();
        let allowed_s = if allowed { "true" } else { "false" };
        let q_s = if quarantined { "true" } else { "false" };
        encode_signed_fields_with_list(
            "ckodex.gate.sandbox-step.v2",
            &[
                session_id,
                agent_spiffe_id,
                branch_name,
                &step_s,
                command_sha384,
                allowed_s,
                q_s,
                operational_mode,
            ],
            denial_reasons,
        )
    }

    #[must_use]
    pub fn merkle_leaf_bytes(&self) -> Vec<u8> {
        serde_json::json!({
            "kind": "sandbox",
            "session_id": self.session_id,
            "agent_spiffe_id": self.agent_spiffe_id,
            "step_index": self.step_index,
            "allowed": self.allowed,
            "operational_mode": self.operational_mode,
            "signature_hex": self.signature_hex,
        })
        .to_string()
        .into_bytes()
    }

    pub fn verify(&self) -> Result<(), DomainError> {
        if self.algorithm != "ML-DSA-87" {
            return Err(DomainError::SlsaUnverified(format!(
                "unsupported sandbox permit algorithm '{}'",
                self.algorithm
            )));
        }
        let payload = Self::payload_bytes(
            (
                &self.session_id,
                &self.agent_spiffe_id,
                &self.branch_name,
                self.step_index,
                &self.command_sha384,
            ),
            (self.allowed, self.quarantined, &self.operational_mode),
            &self.denial_reasons,
        );
        let pk = hex::decode(&self.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad sandbox permit pk hex: {e}")))?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad sandbox permit sig hex: {e}")))?;
        MlDsa87Signer::verify_with_context(&pk, &payload, GATE_SANDBOX_STEP_CONTEXT, &sig)
    }
}

/// Evaluates an AI agent sandbox step against a signed `ML-DSA-87` capability lease and policy.
pub fn evaluate_sandbox_step_authorization(
    req: &SandboxStepAuthzRequest<'_>,
    signer: &MlDsa87Signer,
) -> Result<SignedSandboxStepPermit, DomainError> {
    let command_sha384 = sha384_hex(req.argv.join("\x1f").as_bytes());
    let (allowed, quarantined, operational_mode, denial_reasons) =
        match req.lease.verify_with_authority(&signer.verifying_key_hex()) {
            Ok(lease_dom) => {
                let dec = evaluate_sandbox_step(
                    req.agent_spiffe_id,
                    &lease_dom,
                    req.policy,
                    req.argv,
                    req.working_dir,
                    (
                        req.total_steps,
                        req.checkpoint_count,
                        req.started_at_unix_s,
                        req.now_unix_s,
                    ),
                );
                let mode = if dec.allowed {
                    "NORMAL"
                } else if dec.quarantine {
                    "QUARANTINED"
                } else {
                    "SAFE_HOLD"
                };
                (dec.allowed, dec.quarantine, mode, dec.denial_reasons)
            }
            Err(err) => (
                false,
                true,
                "QUARANTINED",
                vec![format!("invalid lease: {err}")],
            ),
        };

    let step_index = req.total_steps.saturating_add(1);
    let payload = SignedSandboxStepPermit::payload_bytes(
        (
            req.session_id,
            req.agent_spiffe_id,
            req.branch_name,
            step_index,
            &command_sha384,
        ),
        (allowed, quarantined, operational_mode),
        &denial_reasons,
    );
    let sig = signer.sign_with_context(&payload, GATE_SANDBOX_STEP_CONTEXT)?;
    Ok(SignedSandboxStepPermit {
        session_id: req.session_id.to_string(),
        agent_spiffe_id: req.agent_spiffe_id.to_string(),
        branch_name: req.branch_name.to_string(),
        step_index,
        command_sha384,
        allowed,
        quarantined,
        operational_mode: operational_mode.to_string(),
        denial_reasons,
        algorithm: "ML-DSA-87".to_string(),
        verifying_key_hex: signer.verifying_key_hex(),
        signature_hex: hex::encode(sig),
    })
}

/// RFC 9162 SHA-384 Merkle Flight Recorder for `ckodex-gate` admission and cache-reuse receipts.
#[derive(Debug, Default)]
pub struct GateFlightRecorder {
    inner: MerkleFlightRecorder,
}

impl GateFlightRecorder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_admission(&mut self, receipt: &AdmissionReceipt) -> (usize, String) {
        let leaf = format!(
            "admission|{}|{}|{}",
            receipt.artifact_ref, receipt.decision, receipt.signature_hex
        );
        self.inner.append(leaf.as_bytes())
    }

    pub fn record_cache_reuse(&mut self, permit: &SignedStateReusePermit) -> (usize, String) {
        self.inner.append(&permit.merkle_leaf_bytes())
    }

    pub fn record_raw_leaf(&mut self, leaf: &[u8]) -> (usize, String) {
        self.inner.append(leaf)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.inner.epoch()
    }

    #[must_use]
    pub fn total_appended(&self) -> u64 {
        self.inner.total_appended()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[must_use]
    pub fn root_hex(&self) -> String {
        self.inner.root_hex()
    }

    pub fn inclusion_proof(&self, index: usize) -> Result<MerkleInclusionProof, DomainError> {
        self.inner.inclusion_proof(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libdagger_adapters::{OFFLINE_BUNDLE_CONTEXT, SignedOfflineBundle};

    const PINNED_REF: &str = "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";

    fn valid_trusted_root(signer: &MlDsa87Signer) -> Vec<u8> {
        let vk_sha384 = sha384_hex(&hex::decode(signer.verifying_key_hex()).unwrap());
        format!(
            r#"{{"offlineOnly":true,"tufRequired":false,"tlogs":[{{"baseUrl":"https://rekor.internal.corp"}}],"trustedSigners":[{{"id":"spiffe://ckodex.internal/ci/signer/apps","algorithm":"ML-DSA-87","verifyingKeySha384":"{vk_sha384}"}}]}}"#
        )
        .into_bytes()
    }

    fn make_valid_bundle(signer: &MlDsa87Signer, artifact_ref: &str) -> Vec<u8> {
        let payload_sha384 = sha384_hex(b"slsa-provenance-predicate-v1");
        let msg = format!("{artifact_ref}|{payload_sha384}");
        let sig = signer
            .sign_with_context(msg.as_bytes(), OFFLINE_BUNDLE_CONTEXT)
            .unwrap();
        let bundle = SignedOfflineBundle {
            artifact_digest_ref: artifact_ref.to_string(),
            algorithm: "ML-DSA-87".to_string(),
            payload_sha384,
            verifying_key_hex: signer.verifying_key_hex(),
            signature_hex: hex::encode(sig),
        };
        format!(
            "{{\"artifact_digest_ref\":\"{}\",\"algorithm\":\"{}\",\"payload_sha384\":\"{}\",\"verifying_key_hex\":\"{}\",\"signature_hex\":\"{}\"}}",
            bundle.artifact_digest_ref,
            bundle.algorithm,
            bundle.payload_sha384,
            bundle.verifying_key_hex,
            bundle.signature_hex
        )
        .into_bytes()
    }

    fn base_input(bundle_signer: &MlDsa87Signer) -> GovernedAdmissionInput {
        GovernedAdmissionInput {
            artifact_ref: PINNED_REF.to_string(),
            target_zone: "Z3-sdks-services".to_string(),
            caller_spiffe_id: "spiffe://ckodex.internal/ci/signer/apps".to_string(),
            bundle_bytes: make_valid_bundle(bundle_signer, PINNED_REF),
            trusted_root_json: valid_trusted_root(bundle_signer),
            ca_bundle_pem: None,
            simulate_fips_post_failure: false,
            anti_invariants: Vec::new(),
            derogation: None,
            now_unix_s: 1_765_000_000,
            epoch: 12,
        }
    }

    #[test]
    fn admits_verified_digest_and_denies_mutable_or_unverified() {
        let good = AdmissionRequest {
            artifact_ref: PINNED_REF.to_string(),
            offline_slsa_verified: true,
            fips_post_verified: true,
            anti_violations: 0,
        };
        assert_eq!(evaluate_admission(&good), AdmissionDecision::Admit);

        let mutable = AdmissionRequest {
            artifact_ref: "registry.internal.corp/dagger/engine:latest".to_string(),
            ..good
        };
        assert!(matches!(
            evaluate_admission(&mutable),
            AdmissionDecision::Deny(_)
        ));
    }

    #[test]
    fn governed_full_pass_emits_coherent_vector_and_verifiable_mldsa87_receipt() {
        let bundle_signer = MlDsa87Signer::from_seed([0x11; 32]);
        let gate_signer = MlDsa87Signer::from_seed([0x22; 32]);
        let input = base_input(&bundle_signer);
        let out = evaluate_governed_admission(&input, &gate_signer).unwrap();

        assert_eq!(out.decision, AdmissionDecision::Admit);
        assert_eq!(out.mode, OperationalMode::Normal);
        assert_eq!(out.state.presence, Presence::Present);
        assert_eq!(out.state.valence, Valence::Positive);
        assert_eq!(out.state.coherence, Coherence::Coherent);
        assert_eq!(out.state.evidence, EvidenceStatus::Verified);
        assert_eq!(out.state.lifecycle, LifecycleState::Admitted);
        assert_eq!(out.state.epoch, 12);
        out.receipt.verify().expect("admission receipt must verify");

        // Tampered receipt signature must fail verification
        let mut tampered_receipt = out.receipt.clone();
        tampered_receipt.decision = "DENY:fake".to_string();
        assert!(tampered_receipt.verify().is_err());

        // Valid ML-DSA-87 signature from an unpinned rogue key MUST be denied
        let rogue_signer = MlDsa87Signer::from_seed([0x99; 32]);
        let mut rogue_input = input;
        rogue_input.bundle_bytes = make_valid_bundle(&rogue_signer, PINNED_REF);
        let rogue_out = evaluate_governed_admission(&rogue_input, &gate_signer).unwrap();
        assert!(matches!(rogue_out.decision, AdmissionDecision::Deny(_)));
    }

    #[test]
    fn governed_rejects_tampered_bundle_and_non_offline_trusted_root() {
        let bundle_signer = MlDsa87Signer::from_seed([0x11; 32]);
        let gate_signer = MlDsa87Signer::from_seed([0x22; 32]);

        let mut tampered = base_input(&bundle_signer);
        let s = String::from_utf8(tampered.bundle_bytes).unwrap();
        tampered.bundle_bytes = s.replace("slsa-provenance", "tampered").into_bytes();
        // Flip a hex char inside signature_hex to guarantee cryptographic tamper
        let flipped = String::from_utf8(tampered.bundle_bytes).unwrap().replacen(
            "\"signature_hex\":\"0",
            "\"signature_hex\":\"1",
            1,
        );
        tampered.bundle_bytes = if flipped.contains("\"signature_hex\":\"1") {
            flipped.into_bytes()
        } else {
            b"{}".to_vec()
        };
        let o1 = evaluate_governed_admission(&tampered, &gate_signer).unwrap();
        assert!(matches!(o1.decision, AdmissionDecision::Deny(_)));
        assert_eq!(o1.state.coherence, Coherence::Decoherent);
        assert_eq!(o1.state.evidence, EvidenceStatus::Tampered);
        o1.receipt.verify().unwrap();

        let mut online_root = base_input(&bundle_signer);
        online_root.trusted_root_json =
            br#"{"offlineOnly":false,"tufRequired":true,"tlogs":[]}"#.to_vec();
        let o2 = evaluate_governed_admission(&online_root, &gate_signer).unwrap();
        assert!(matches!(o2.decision, AdmissionDecision::Deny(_)));
        assert_eq!(o2.state.valence, Valence::Negative);
    }

    #[test]
    fn governed_rejects_mutable_tag_and_spiffe_zone_escalation() {
        let bundle_signer = MlDsa87Signer::from_seed([0x11; 32]);
        let gate_signer = MlDsa87Signer::from_seed([0x22; 32]);

        let mut mutable = base_input(&bundle_signer);
        mutable.artifact_ref = "registry.internal.corp/dagger/engine:latest".to_string();
        let o1 = evaluate_governed_admission(&mutable, &gate_signer).unwrap();
        assert_eq!(
            o1.decision,
            AdmissionDecision::Deny("mutable or malformed artifact digest rejected")
        );

        let mut escalated = base_input(&bundle_signer);
        escalated.target_zone = "Z0-specs".to_string(); // caller holds Z3 apps SVID
        let o2 = evaluate_governed_admission(&escalated, &gate_signer).unwrap();
        assert_eq!(
            o2.decision,
            AdmissionDecision::Deny("SPIFFE zone escalation denied")
        );
        assert_eq!(o2.state.coherence, Coherence::Decoherent);
    }

    #[test]
    fn governed_quarantines_on_fips_post_failure_and_dominates_anti_invariants() {
        let bundle_signer = MlDsa87Signer::from_seed([0x11; 32]);
        let gate_signer = MlDsa87Signer::from_seed([0x22; 32]);

        let mut fips_fail = base_input(&bundle_signer);
        fips_fail.simulate_fips_post_failure = true;
        let o1 = evaluate_governed_admission(&fips_fail, &gate_signer).unwrap();
        assert_eq!(
            o1.decision,
            AdmissionDecision::Quarantine("FIPS 140-3 POST failed")
        );
        assert_eq!(o1.mode, OperationalMode::Quarantined);
        assert_eq!(o1.state.lifecycle, LifecycleState::Quarantined);

        // Even with 100% valid bundle + active derogation, anti-invariant denies
        let mut anti = base_input(&bundle_signer);
        anti.anti_invariants = vec!["INVALIDATED_BY:revoked_provenance".to_string()];
        anti.derogation = Some(DerogationRecord {
            failed_requirement: "offline_slsa_l3".to_string(),
            scope: "temp".to_string(),
            authority: "sec-board".to_string(),
            justification: "override".to_string(),
            compensating_controls: vec!["network_quarantine".to_string()],
            expiry_unix_s: u64::MAX,
            reeval_trigger: "next_build".to_string(),
        });
        let o2 = evaluate_governed_admission(&anti, &gate_signer).unwrap();
        assert_eq!(
            o2.decision,
            AdmissionDecision::Deny("mandatory anti-invariant violation")
        );
        assert_eq!(o2.state.coherence, Coherence::Decoherent);
    }

    #[test]
    fn governed_derogation_preserves_negative_valence_and_expires_closed() {
        let bundle_signer = MlDsa87Signer::from_seed([0x11; 32]);
        let gate_signer = MlDsa87Signer::from_seed([0x22; 32]);

        let mut with_derog = base_input(&bundle_signer);
        with_derog.bundle_bytes = Vec::new(); // missing SLSA bundle
        with_derog.derogation = Some(DerogationRecord {
            failed_requirement: "offline_slsa_l3".to_string(),
            scope: "Z3-sdks-services".to_string(),
            authority: "ciso-quorum".to_string(),
            justification: "airgap mirror transfer in flight".to_string(),
            compensating_controls: vec!["sha384_pinned_fetch".to_string()],
            expiry_unix_s: 1_765_003_600,
            reeval_trigger: "next_rekor_sync".to_string(),
        });

        // Active derogation admits with obligations, NEVER rewrites NEGATIVE/DEGRADED to PASS/Normal
        let active = evaluate_governed_admission(&with_derog, &gate_signer).unwrap();
        assert!(matches!(
            active.decision,
            AdmissionDecision::AdmitWithObligations(_)
        ));
        assert_eq!(active.mode, OperationalMode::Degraded);
        assert_eq!(active.state.valence, Valence::Negative);
        assert_eq!(active.state.coherence, Coherence::Partial);
        assert_eq!(active.state.evidence, EvidenceStatus::Missing);
        assert_eq!(active.state.lifecycle, LifecycleState::Degraded);
        active.receipt.verify().unwrap();

        // Expired derogation fails closed
        with_derog.now_unix_s = 1_765_003_600;
        let expired = evaluate_governed_admission(&with_derog, &gate_signer).unwrap();
        assert_eq!(
            expired.decision,
            AdmissionDecision::Deny("offline SLSA Level 3 verification failed")
        );
        assert_eq!(expired.state.coherence, Coherence::Decoherent);
    }

    #[test]
    fn governed_quarantines_compromised_ca_bundle_and_records_reuse_in_merkle_ledger() {
        use libdagger_domain::{
            CacheTrustTier, Coherence as DomCoherence, EvidenceStatus as DomEvidence,
            LifecycleState as DomLifecycle, Presence as DomPresence, StateVector as DomStateVector,
            Valence as DomValence, verify_merkle_inclusion_proof,
        };
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

        let bundle_signer = MlDsa87Signer::from_seed([0x11; 32]);
        let gate_signer = MlDsa87Signer::from_seed([0x22; 32]);

        // 1. Compromised intermediate CN forces QUARANTINE even when SLSA L3 & FIPS POST pass
        let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "EM DV TLS CA - G3B");
        let bad_ca = params.self_signed(&kp).unwrap();

        let mut bad_pki_input = base_input(&bundle_signer);
        bad_pki_input.ca_bundle_pem = Some(bad_ca.pem().into_bytes());
        let bad_out = evaluate_governed_admission(&bad_pki_input, &gate_signer).unwrap();
        assert_eq!(
            bad_out.decision,
            AdmissionDecision::Quarantine("compromised CA in trust store")
        );
        assert_eq!(bad_out.mode, OperationalMode::Quarantined);
        assert_eq!(bad_out.state.coherence, Coherence::Decoherent);
        bad_out.receipt.verify().unwrap();

        // 2. Signed StateReusePermit admits matching conformant cache entry and denies cross-tier/stale
        let entry = CachedStateEntry {
            key: "ckx-entry-1".to_string(),
            capsule_sha384: sha384_hex(b"cap"),
            input_commitments_sha384: sha384_hex(b"inp"),
            runtime_sha384: sha384_hex(b"rt"),
            policy_epoch: "pol-v1".to_string(),
            trust_epoch: "trust-v1".to_string(),
            trust_tier: CacheTrustTier::IsolatedPrRo,
            state_vector: DomStateVector {
                presence: DomPresence::Present,
                valence: DomValence::Positive,
                coherence: DomCoherence::Coherent,
                evidence_status: DomEvidence::Verified,
                lifecycle: DomLifecycle::VerifiedHermetic,
                epoch: 7,
                anti_relations: Vec::new(),
            },
            created_at_unix_s: 10,
            expires_at_unix_s: 500,
            invalidated: false,
            invalidation_reason: None,
        };
        let req_ok = StateReuseRequest {
            target_capsule_sha384: sha384_hex(b"cap"),
            input_commitments_sha384: sha384_hex(b"inp"),
            runtime_sha384: sha384_hex(b"rt"),
            current_policy_epoch: "pol-v1".to_string(),
            current_trust_epoch: "trust-v1".to_string(),
            target_tier: CacheTrustTier::IsolatedPrRo,
            now_unix_s: 100,
        };
        let permit_ok = evaluate_cache_reuse(&entry, &req_ok, &gate_signer).unwrap();
        assert!(permit_ok.allow_reuse);
        permit_ok.verify().unwrap();

        let mut req_cross_tier = req_ok.clone();
        req_cross_tier.target_tier = CacheTrustTier::ProtectedRw;
        let permit_deny = evaluate_cache_reuse(&entry, &req_cross_tier, &gate_signer).unwrap();
        assert!(!permit_deny.allow_reuse);
        permit_deny.verify().unwrap();

        // 3. Commit admission + reuse permits into RFC 9162 Merkle ledger and verify proofs
        let mut recorder = GateFlightRecorder::new();
        let (idx_adm, _) = recorder.record_admission(&bad_out.receipt);
        let (idx_ok, _) = recorder.record_cache_reuse(&permit_ok);
        let (idx_deny, root_final) = recorder.record_cache_reuse(&permit_deny);

        let p_adm = recorder.inclusion_proof(idx_adm).unwrap();
        let adm_leaf = format!(
            "admission|{}|{}|{}",
            bad_out.receipt.artifact_ref, bad_out.receipt.decision, bad_out.receipt.signature_hex
        );
        verify_merkle_inclusion_proof(adm_leaf.as_bytes(), &p_adm).unwrap();

        let p_ok = recorder.inclusion_proof(idx_ok).unwrap();
        verify_merkle_inclusion_proof(&permit_ok.merkle_leaf_bytes(), &p_ok).unwrap();

        let p_deny = recorder.inclusion_proof(idx_deny).unwrap();
        assert_eq!(p_deny.root_hex, root_final);
        verify_merkle_inclusion_proof(&permit_deny.merkle_leaf_bytes(), &p_deny).unwrap();
    }

    #[test]
    fn gate_time_guard_self_check_passes() {
        let signer = MlDsa87Signer::from_seed([0x33; 32]);
        self_check_time_guard(&signer).unwrap();
    }

    #[test]
    fn rogue_signer_lease_rejected_by_verify_with_authority() {
        let authority = MlDsa87Signer::from_seed([0x41; 32]);
        let rogue = MlDsa87Signer::from_seed([0x42; 32]);
        let lease = CapabilityLease {
            lease_id: "lease-rogue".to_string(),
            issuer_spiffe_id: "spiffe://ckodex.internal/ci/signer/platform".to_string(),
            subject_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
            allowed_pool: libdagger_domain::CacheTrustTier::IsolatedPrRo,
            allowed_secret_schemes: vec![],
            allow_network: false,
            allowed_mounts: vec!["/workspace".to_string()],
            issued_at_unix_s: 1_735_689_600,
            expires_at_unix_s: 1_735_693_200,
            parent_lease_sha384: None,
        };
        let rogue_signed = SignedCapabilityLease::from_domain_signed(&lease, &rogue).unwrap();
        assert!(rogue_signed.verify().is_ok());
        assert!(
            rogue_signed
                .verify_with_authority(&authority.verifying_key_hex())
                .is_err()
        );
        assert!(
            mint_or_attenuate_lease(Some(&rogue_signed), &lease, 1_735_689_610, &authority)
                .is_err()
        );
    }

    #[test]
    fn admit_signed_module_denies_copyleft_sbom_in_dsse_bundle() {
        let bundle_signer = MlDsa87Signer::from_seed([0x51; 32]);
        let gate_signer = MlDsa87Signer::from_seed([0x52; 32]);
        let module_ref = format!(
            "registry.internal.corp/dagger/mod@sha256:{}",
            "a".repeat(64)
        );
        let manifest = ModuleCapabilityManifest {
            module_name: "mod".to_string(),
            version: "1.0.0".to_string(),
            module_ref: module_ref.clone(),
            required_pool: libdagger_domain::CacheTrustTier::IsolatedPrRo,
            required_secret_schemes: vec![],
            requires_network: false,
            required_mounts: vec!["/workspace".to_string()],
            sbom_formats: vec!["cyclonedx-1.7".to_string()],
        };
        let lease = CapabilityLease {
            lease_id: "lease-mod-copyleft".to_string(),
            issuer_spiffe_id: "spiffe://ckodex.internal/ci/signer/platform".to_string(),
            subject_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
            allowed_pool: libdagger_domain::CacheTrustTier::IsolatedPrRo,
            allowed_secret_schemes: vec![],
            allow_network: false,
            allowed_mounts: vec!["/workspace".to_string()],
            issued_at_unix_s: 1_735_689_600,
            expires_at_unix_s: 1_735_693_200,
            parent_lease_sha384: None,
        };
        let signed_lease = SignedCapabilityLease::from_domain_signed(&lease, &gate_signer).unwrap();

        let statement = serde_json::json!({
            "predicate": {
                "sbom": {
                    "components": [{
                        "purl": "pkg:cargo/evil-gpl@1.0.0",
                        "licenses": [{ "id": "GPL-3.0-only" }]
                    }]
                }
            }
        });
        let statement_bytes = serde_json::to_vec(&statement).unwrap();
        let payload_b64 = libdagger_adapters::encode_base64(&statement_bytes);
        let payload_sha384 = sha384_hex(&statement_bytes);
        let sig_msg = format!("{module_ref}|{payload_sha384}");
        let sig = bundle_signer
            .sign_with_context(
                sig_msg.as_bytes(),
                libdagger_adapters::OFFLINE_BUNDLE_CONTEXT,
            )
            .unwrap();
        let bundle_json = serde_json::json!({
            "artifact_digest_ref": module_ref,
            "algorithm": "ML-DSA-87",
            "payload_sha384": payload_sha384,
            "verifying_key_hex": bundle_signer.verifying_key_hex(),
            "signature_hex": hex::encode(sig),
            "dsseEnvelope": {
                "payload": payload_b64
            }
        });
        let bundle_bytes = serde_json::to_vec(&bundle_json).unwrap();
        let trusted_root_json = valid_trusted_root(&bundle_signer);

        let err = admit_signed_module(
            &manifest,
            &signed_lease,
            &bundle_bytes,
            &trusted_root_json,
            1_735_689_610,
            &gate_signer,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("PROHIBITED_LICENSE") && msg.contains("GPL-3.0-only"),
            "expected PROHIBITED_LICENSE denial, got: {msg}"
        );
    }
}
