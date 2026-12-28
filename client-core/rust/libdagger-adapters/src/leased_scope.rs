#![forbid(unsafe_code)]
//! `ML-DSA-87` wire tokens, signed receipts, sealed adapter `EvidenceLease`,
//! and synchronous `std::sync` **Leased Scope** supervision runtime (zero `tokio`).
//!
//! Enforces invariants I1–I12 across process boundaries and in-process trees:
//! - Remaining-duration wire deadlines (never absolute TTL on the wire)
//! - `ML-DSA-87` (FIPS 204) domain-separated signatures on lease tokens, reset
//!   evidence, and receipts committed into an RFC 9162 SHA-384 Merkle ledger
//! - Detached `EvidenceLease` restricted strictly to `{EmitReceipt}` (I7–I8)
//! - 5-phase bounded boot with Quarantine history gate (I9–I10)
//! - 6-phase reverse-order graceful shutdown with no-orphans guarantee (I11–I12)

use std::collections::VecDeque;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libdagger_domain::{
    AntiRelation, AntiRelationKind, BootInputs, CancelCause, CancelLevel, CancelRecord,
    CancelledActionReceipt, ChildOutcome, Coherence, DeriveError, DomainError,
    EvidenceLeaseContract, EvidenceStatus, HeartbeatTracker, InitFailedReceipt, LifecycleState,
    MAX_OBSERVABILITY_EVENTS, MerkleFlightRecorder, Presence, ReadinessReceipt, ResetEvidence,
    ScopeAttenuation, ScopeEffect, ScopeError, ScopeEventKind, ScopeLease, ScopeLeaseConfig,
    ScopeObservabilityEvent, ScopeObserver, ScopePhase, ScopeSnapshot, ShutdownPhase, ShutdownPlan,
    ShutdownReceipt, StateVector, TraceExportMeta, TraceRunSnapshot, TruthChannel, Valence,
    build_trace_run_snapshot, sha384_hex, topological_order_deps,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::http::{
    WireScopeHeaders, decode_base64, encode_base64, has_crlf_or_nul,
    send_and_read_http1_response_bounded, split_host_and_port, truncate_utf8_prefix,
};
use crate::receipt::MlDsa87Signer;

/// Domain separation context for cross-process `ML-DSA-87` scope lease tokens.
pub const SCOPE_LEASE_TOKEN_CONTEXT: &[u8] = b"ckodex.libdagger.scope-lease.v1";

/// Domain separation context for `ML-DSA-87` scope lifecycle/action receipts.
pub const SCOPE_RECEIPT_CONTEXT: &[u8] = b"ckodex.libdagger.scope-receipt.v1";

/// Domain separation context for human-approved `ML-DSA-87` Quarantine reset evidence.
pub const RESET_EVIDENCE_CONTEXT: &[u8] = b"ckodex.libdagger.reset-evidence.v1";

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Read-only observer for a [`LiveScope`]'s cancellation flag.
#[derive(Clone, Debug)]
pub struct CancelObserver(Arc<AtomicBool>);

impl CancelObserver {
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Wire representation of a signed Leased Scope token (§12 schema delta).
/// Carries `deadline_remaining_ms` (relative duration) so clock skew cannot extend a lease.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedScopeLeaseToken {
    pub kind: String,
    pub lease_id: String,
    pub parent_urn: Option<String>,
    pub scope_urn: String,
    pub deadline_remaining_ms: u64,
    pub phase: String,
    pub evidence_deadline_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub revocable_by: Vec<String>,
    pub traceparent: String,
    pub issuer_spiffe_id: String,
    pub subject_spiffe_id: String,
    pub allowed_pool: String,
    pub allowed_secret_schemes: Vec<String>,
    pub allow_network: bool,
    pub allowed_mounts: Vec<String>,
    pub budget_steps: u32,
    pub budget_wall_ms: u64,
    pub budget_checkpoints: u32,
    pub budget_branches: u32,
    pub budget_output_bytes: u64,
    pub budget_cpu_millicores: u32,
    pub budget_memory_mib: u32,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl std::fmt::Debug for SignedScopeLeaseToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedScopeLeaseToken")
            .field("kind", &self.kind)
            .field("lease_id", &self.lease_id)
            .field("parent_urn", &self.parent_urn)
            .field("scope_urn", &self.scope_urn)
            .field("deadline_remaining_ms", &self.deadline_remaining_ms)
            .field("phase", &self.phase)
            .field("evidence_deadline_ms", &self.evidence_deadline_ms)
            .field("heartbeat_interval_ms", &self.heartbeat_interval_ms)
            .field("revocable_by", &self.revocable_by)
            .field("traceparent", &self.traceparent)
            .field("issuer_spiffe_id", &self.issuer_spiffe_id)
            .field("subject_spiffe_id", &self.subject_spiffe_id)
            .field("allowed_pool", &self.allowed_pool)
            .field("allowed_secret_schemes", &self.allowed_secret_schemes)
            .field("allow_network", &self.allow_network)
            .field("allowed_mounts", &self.allowed_mounts)
            .field("budget_steps", &self.budget_steps)
            .field("budget_wall_ms", &self.budget_wall_ms)
            .field("budget_checkpoints", &self.budget_checkpoints)
            .field("budget_branches", &self.budget_branches)
            .field("budget_output_bytes", &self.budget_output_bytes)
            .field("budget_cpu_millicores", &self.budget_cpu_millicores)
            .field("budget_memory_mib", &self.budget_memory_mib)
            .field("algorithm", &self.algorithm)
            .field("verifying_key_hex", &self.verifying_key_hex)
            .field("signature_hex", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SignedScopeLeaseToken {
    fn drop(&mut self) {
        self.signature_hex.zeroize();
    }
}

impl SignedScopeLeaseToken {
    fn canonical_payload(&self) -> String {
        let mut schemes = self.allowed_secret_schemes.clone();
        schemes.sort();
        let mut mounts = self.allowed_mounts.clone();
        mounts.sort();
        let mut rev = self.revocable_by.clone();
        rev.sort();
        format!(
            "scope_lease|kind={}|id={}|parent={}|scope={}|rem_ms={}|phase={}|ev_ms={}|hb_ms={}|rev={}|tp={}|iss={}|sub={}|pool={}|sch={}|net={}|mnt={}|b={},{},{},{},{},{},{}",
            self.kind,
            self.lease_id,
            self.parent_urn.as_deref().unwrap_or("ROOT"),
            self.scope_urn,
            self.deadline_remaining_ms,
            self.phase,
            self.evidence_deadline_ms,
            self.heartbeat_interval_ms,
            rev.join(","),
            self.traceparent,
            self.issuer_spiffe_id,
            self.subject_spiffe_id,
            self.allowed_pool,
            schemes.join(","),
            self.allow_network,
            mounts.join(","),
            self.budget_steps,
            self.budget_wall_ms,
            self.budget_checkpoints,
            self.budget_branches,
            self.budget_output_bytes,
            self.budget_cpu_millicores,
            self.budget_memory_mib,
        )
    }

    /// Signs a [`ScopeLease`] into a wire token with `ML-DSA-87` and remaining duration.
    pub fn sign(
        signer: &MlDsa87Signer,
        lease: &ScopeLease,
        remaining_deadline_ms: u64,
    ) -> Result<Self, DomainError> {
        let mut tok = Self {
            kind: lease.kind.as_str().to_string(),
            lease_id: lease.lease_id.clone(),
            parent_urn: lease.parent_urn.clone(),
            scope_urn: lease.scope_urn.clone(),
            deadline_remaining_ms: remaining_deadline_ms,
            phase: lease.phase.as_str().to_string(),
            evidence_deadline_ms: lease.evidence_deadline_ms,
            heartbeat_interval_ms: lease.heartbeat_interval_ms,
            revocable_by: lease.revocable_by.clone(),
            traceparent: lease.trace.to_traceparent(),
            issuer_spiffe_id: lease.authority.issuer_spiffe_id.clone(),
            subject_spiffe_id: lease.authority.subject_spiffe_id.clone(),
            allowed_pool: lease.authority.allowed_pool.as_str().to_string(),
            allowed_secret_schemes: lease.authority.allowed_secret_schemes.clone(),
            allow_network: lease.authority.allow_network,
            allowed_mounts: lease.authority.allowed_mounts.clone(),
            budget_steps: lease.budget_remaining.steps,
            budget_wall_ms: lease.budget_remaining.wall_ms,
            budget_checkpoints: lease.budget_remaining.checkpoints,
            budget_branches: lease.budget_remaining.branches,
            budget_output_bytes: lease.budget_remaining.output_bytes,
            budget_cpu_millicores: lease.budget_remaining.cpu_millicores,
            budget_memory_mib: lease.budget_remaining.memory_mib,
            algorithm: "ML-DSA-87".to_string(),
            verifying_key_hex: signer.verifying_key_hex(),
            signature_hex: String::new(),
        };
        let payload = tok.canonical_payload();
        let sig = signer.sign_with_context(payload.as_bytes(), SCOPE_LEASE_TOKEN_CONTEXT)?;
        tok.signature_hex = hex::encode(sig);
        Ok(tok)
    }

    /// Verifies `ML-DSA-87` signature and rejects any non-CNSA algorithm.
    pub fn verify(&self) -> Result<(), DomainError> {
        if self.algorithm != "ML-DSA-87" {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "scope lease token algorithm must be ML-DSA-87, got '{}'",
                self.algorithm
            )));
        }
        let pk = hex::decode(&self.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad lease token vk hex: {e}")))?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad lease token sig hex: {e}")))?;
        let payload = self.canonical_payload();
        MlDsa87Signer::verify_with_context(&pk, payload.as_bytes(), SCOPE_LEASE_TOKEN_CONTEXT, &sig)
    }

    /// Encodes the signed token as a Base64 header value for `x-ckx-lease-token`.
    pub fn encode_wire_header(&self) -> Result<String, DomainError> {
        let json =
            Zeroizing::new(serde_json::to_vec(self).map_err(|e| {
                DomainError::InvalidArgument(format!("serialize lease token: {e}"))
            })?);
        Ok(encode_base64(&json))
    }

    /// Decodes and verifies a Base64 `x-ckx-lease-token` wire header value.
    pub fn decode_wire_header(raw: &str) -> Result<Self, DomainError> {
        let bytes = Zeroizing::new(decode_base64(raw)?);
        let tok: Self = serde_json::from_slice(&bytes)
            .map_err(|e| DomainError::InvalidArgument(format!("parse lease token JSON: {e}")))?;
        tok.verify()?;
        Ok(tok)
    }
}

/// Human-approved reset evidence signed with `ML-DSA-87` to clear a Quarantine boot gate (I9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedResetEvidence {
    pub evidence: ResetEvidence,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl SignedResetEvidence {
    pub fn sign(signer: &MlDsa87Signer, evidence: ResetEvidence) -> Result<Self, DomainError> {
        let payload = format!(
            "reset|{}|{}|{}",
            evidence.scope_urn, evidence.quarantined_receipt_sha384, evidence.reset_sha384
        );
        let sig = signer.sign_with_context(payload.as_bytes(), RESET_EVIDENCE_CONTEXT)?;
        Ok(Self {
            evidence,
            algorithm: "ML-DSA-87".to_string(),
            verifying_key_hex: signer.verifying_key_hex(),
            signature_hex: hex::encode(sig),
        })
    }

    /// Verifies both the `ML-DSA-87` signature and binding to `last_shutdown` (I9).
    pub fn verify(
        &self,
        expected_scope_urn: &str,
        last_shutdown: &ShutdownReceipt,
    ) -> Result<(), ScopeError> {
        if self.algorithm != "ML-DSA-87" {
            return Err(ScopeError::Domain(DomainError::CryptoPolicyViolation(
                format!(
                    "reset evidence algorithm must be ML-DSA-87, got '{}'",
                    self.algorithm
                ),
            )));
        }
        let pk = hex::decode(&self.verifying_key_hex).map_err(|e| {
            ScopeError::InvalidResetEvidence(format!("bad reset evidence vk hex: {e}"))
        })?;
        let sig = hex::decode(&self.signature_hex).map_err(|e| {
            ScopeError::InvalidResetEvidence(format!("bad reset evidence sig hex: {e}"))
        })?;
        let payload = format!(
            "reset|{}|{}|{}",
            self.evidence.scope_urn,
            self.evidence.quarantined_receipt_sha384,
            self.evidence.reset_sha384
        );
        MlDsa87Signer::verify_with_context(&pk, payload.as_bytes(), RESET_EVIDENCE_CONTEXT, &sig)
            .map_err(ScopeError::Domain)?;
        self.evidence
            .validate_against(expected_scope_urn, last_shutdown)
    }
}

/// Typed payload carried inside a [`SignedScopeReceipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeReceiptPayload {
    Readiness(ReadinessReceipt),
    InitFailed(InitFailedReceipt),
    CancelledAction(CancelledActionReceipt),
    Shutdown(ShutdownReceipt),
}

impl ScopeReceiptPayload {
    #[must_use]
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Readiness(_) => "readiness",
            Self::InitFailed(_) => "init_failed",
            Self::CancelledAction(_) => "cancelled_action",
            Self::Shutdown(_) => "shutdown",
        }
    }

    #[must_use]
    pub fn scope_urn(&self) -> &str {
        match self {
            Self::Readiness(r) => &r.scope_urn,
            Self::InitFailed(r) => &r.scope_urn,
            Self::CancelledAction(r) => &r.scope_urn,
            Self::Shutdown(r) => &r.scope_urn,
        }
    }

    #[must_use]
    pub fn lease_id(&self) -> &str {
        match self {
            Self::Readiness(r) => &r.lease_id,
            Self::InitFailed(r) => &r.lease_id,
            Self::CancelledAction(r) => &r.lease_id,
            Self::Shutdown(r) => &r.lease_id,
        }
    }

    #[must_use]
    pub fn receipt_sha384(&self) -> &str {
        match self {
            Self::Readiness(r) => &r.receipt_sha384,
            Self::InitFailed(r) => &r.receipt_sha384,
            Self::CancelledAction(r) => &r.receipt_sha384,
            Self::Shutdown(r) => &r.receipt_sha384,
        }
    }
}

/// `ML-DSA-87` signed scope receipt anchored in the RFC 9162 SHA-384 Merkle flight recorder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedScopeReceipt {
    pub receipt_kind: String,
    pub scope_urn: String,
    pub lease_id: String,
    pub receipt_sha384: String,
    pub merkle_leaf_index: u64,
    pub merkle_root_sha384: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
    pub payload: ScopeReceiptPayload,
}

impl SignedScopeReceipt {
    /// Verifies the `ML-DSA-87` signature over `receipt_kind|scope_urn|lease_id|receipt_sha384`.
    pub fn verify(&self) -> Result<(), DomainError> {
        if self.algorithm != "ML-DSA-87" {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "scope receipt algorithm must be ML-DSA-87, got '{}'",
                self.algorithm
            )));
        }
        let pk = hex::decode(&self.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad receipt vk hex: {e}")))?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("bad receipt sig hex: {e}")))?;
        let msg = format!(
            "{}|{}|{}|{}",
            self.receipt_kind, self.scope_urn, self.lease_id, self.receipt_sha384
        );
        MlDsa87Signer::verify_with_context(&pk, msg.as_bytes(), SCOPE_RECEIPT_CONTEXT, &sig)
    }

    #[must_use]
    pub fn as_readiness(&self) -> Option<&ReadinessReceipt> {
        match &self.payload {
            ScopeReceiptPayload::Readiness(r) => Some(r),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_init_failed(&self) -> Option<&InitFailedReceipt> {
        match &self.payload {
            ScopeReceiptPayload::InitFailed(r) => Some(r),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_cancelled_action(&self) -> Option<&CancelledActionReceipt> {
        match &self.payload {
            ScopeReceiptPayload::CancelledAction(r) => Some(r),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_shutdown(&self) -> Option<&ShutdownReceipt> {
        match &self.payload {
            ScopeReceiptPayload::Shutdown(r) => Some(r),
            _ => None,
        }
    }
}

struct HubInner {
    next_seq: u64,
    next_tap_id: u64,
    events: VecDeque<ScopeObservabilityEvent>,
    taps: Vec<(u64, Arc<dyn ScopeObserver>)>,
}

struct ObservabilityHub {
    inner: Mutex<HubInner>,
}

impl ObservabilityHub {
    fn new(initial_observer: Option<Arc<dyn ScopeObserver>>) -> Self {
        let mut taps = Vec::new();
        let mut next_tap_id = 1u64;
        if let Some(obs) = initial_observer {
            taps.push((next_tap_id, obs));
            next_tap_id += 1;
        }
        Self {
            inner: Mutex::new(HubInner {
                next_seq: 1,
                next_tap_id,
                events: VecDeque::new(),
                taps,
            }),
        }
    }

    fn emit(&self, mut ev: ScopeObservabilityEvent) {
        let observers: Vec<Arc<dyn ScopeObserver>> = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ev.seq = guard.next_seq;
            guard.next_seq = guard.next_seq.saturating_add(1);
            if guard.events.len() >= MAX_OBSERVABILITY_EVENTS {
                let _ = guard.events.pop_front();
            }
            guard.events.push_back(ev.clone());
            guard.taps.iter().map(|(_, o)| Arc::clone(o)).collect()
        };
        for obs in observers {
            obs.on_scope_event(&ev);
        }
    }

    fn tap(self: &Arc<Self>, observer: Arc<dyn ScopeObserver>, replay: bool) -> TapHandle {
        let (tap_id, history) = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let id = guard.next_tap_id;
            guard.next_tap_id = guard.next_tap_id.saturating_add(1);
            let hist = if replay {
                guard.events.iter().cloned().collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            guard.taps.push((id, Arc::clone(&observer)));
            (id, hist)
        };
        for ev in &history {
            observer.on_scope_event(ev);
        }
        TapHandle {
            tap_id,
            hub: Arc::downgrade(self),
        }
    }

    fn detach(&self, tap_id: u64) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.taps.retain(|(id, _)| *id != tap_id);
    }

    fn events(&self) -> Vec<ScopeObservabilityEvent> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .events
            .iter()
            .cloned()
            .collect()
    }
}

/// Handle returned by [`LiveScope::tap`] / [`LiveScope::tap_with_replay`].
/// Automatically detaches on drop so removed observers never leak.
pub struct TapHandle {
    tap_id: u64,
    hub: Weak<ObservabilityHub>,
}

impl TapHandle {
    pub fn detach(&self) {
        if let Some(hub) = self.hub.upgrade() {
            hub.detach(self.tap_id);
        }
    }
}

impl Drop for TapHandle {
    fn drop(&mut self) {
        self.detach();
    }
}

/// Observer, signer, and Merkle recorder bundle for [`LiveScope::boot_observed`].
pub struct BootHooks {
    pub initial_observer: Option<Arc<dyn ScopeObserver>>,
    pub signer: Arc<MlDsa87Signer>,
    pub recorder: Arc<Mutex<MerkleFlightRecorder>>,
}

fn scope_state_vector(lease: &ScopeLease) -> StateVector {
    let is_q = lease
        .cancel_record
        .as_ref()
        .is_some_and(CancelRecord::is_quarantine);
    let is_cancelled = lease.cancel_record.is_some();
    let anti_relations = if is_q {
        let reason = lease
            .cancel_record
            .as_ref()
            .map(|r| r.effective_cause.canonical_str())
            .unwrap_or_else(|| "quarantine".to_string());
        vec![AntiRelation {
            kind: AntiRelationKind::Invalidates,
            subject_id: lease.lease_id.clone(),
            target_id: lease.scope_urn.clone(),
            reason,
        }]
    } else {
        Vec::new()
    };
    StateVector {
        presence: Presence::Present,
        valence: if is_q || is_cancelled {
            Valence::Negative
        } else {
            Valence::Positive
        },
        coherence: if is_q {
            Coherence::Decoherent
        } else {
            Coherence::Coherent
        },
        evidence_status: if lease.readiness_receipt.is_some() || is_cancelled {
            EvidenceStatus::Verified
        } else {
            EvidenceStatus::Unverified
        },
        lifecycle: if is_q {
            LifecycleState::Quarantined
        } else if lease.phase == ScopePhase::Serving || lease.phase == ScopePhase::Ready {
            LifecycleState::VerifiedHermetic
        } else {
            LifecycleState::Draft
        },
        epoch: now_unix_s(),
        anti_relations,
    }
}

const MAX_ERROR_SUMMARY_BYTES: usize = 256;

fn build_obs_event(
    lease: &ScopeLease,
    deadline_remaining_ms: u64,
    channel: TruthChannel,
    invariant: Option<&str>,
    mut event: ScopeEventKind,
) -> ScopeObservabilityEvent {
    if let ScopeEventKind::ActionExecuted {
        error_summary: Some(summary),
        ..
    } = &mut event
        && summary.len() > MAX_ERROR_SUMMARY_BYTES
    {
        let truncated = truncate_utf8_prefix(summary, MAX_ERROR_SUMMARY_BYTES).to_string();
        *summary = truncated;
    }
    ScopeObservabilityEvent {
        seq: 0,
        timestamp_unix_ms: now_unix_ms(),
        channel,
        invariant: invariant.map(str::to_string),
        scope_urn: lease.scope_urn.clone(),
        parent_urn: lease.parent_urn.clone(),
        lease_id: lease.lease_id.clone(),
        kind: lease.kind,
        phase: lease.phase,
        trace: lease.trace.clone(),
        deadline_remaining_ms,
        budget_remaining: lease.budget_remaining,
        allowed_pool: lease.authority.allowed_pool,
        cancel_record: lease.cancel_record.clone(),
        state_vector: scope_state_vector(lease),
        event,
    }
}

fn derive_error_invariant(err: &DeriveError) -> &'static str {
    match err {
        DeriveError::AuthorityEscalation(_) => "I1",
        DeriveError::DeadlineExceeded(_) => "I2",
        DeriveError::BudgetExhausted(_) => "I3",
        DeriveError::Draining | DeriveError::Closed | DeriveError::NotServing(_) => "I4",
        DeriveError::Cancelled(_) => "I6",
        DeriveError::InvalidArgument(_) => "I1-I4",
    }
}

fn otlp_str_attr(key: &str, val: impl Into<String>) -> Value {
    json!({"key": key, "value": {"stringValue": val.into()}})
}

fn otlp_int_attr(key: &str, val: u64) -> Value {
    json!({"key": key, "value": {"intValue": val.to_string()}})
}

fn otlp_bool_attr(key: &str, val: bool) -> Value {
    json!({"key": key, "value": {"boolValue": val}})
}

/// Sealed adapter `EvidenceLease` detached from parent cancellation (I7–I8).
/// Exposes ONLY receipt-emission methods.
pub struct EvidenceLease {
    contract: EvidenceLeaseContract,
    started_at: Instant,
    signer: Arc<MlDsa87Signer>,
    recorder: Arc<Mutex<MerkleFlightRecorder>>,
    hub: Option<Arc<ObservabilityHub>>,
    meta_event: Option<ScopeObservabilityEvent>,
}

impl EvidenceLease {
    #[must_use]
    pub fn allowed_effects(&self) -> &'static [ScopeEffect] {
        self.contract.allowed_effects()
    }

    pub fn authorize_effect(&self, effect: ScopeEffect) -> Result<(), ScopeError> {
        self.contract.authorize_effect(effect)
    }

    #[must_use]
    pub fn deadline_remaining(&self) -> Duration {
        let budget = Duration::from_millis(self.contract.evidence_deadline_ms);
        budget.saturating_sub(self.started_at.elapsed())
    }

    fn sign_and_commit(
        &self,
        payload: ScopeReceiptPayload,
    ) -> Result<SignedScopeReceipt, ScopeError> {
        self.contract.authorize_effect(ScopeEffect::EmitReceipt)?;
        let budget = Duration::from_millis(self.contract.evidence_deadline_ms);
        if self.started_at.elapsed() > budget {
            return Err(ScopeError::EvidenceDeadlineExpired);
        }
        let receipt_kind = payload.kind_str().to_string();
        let scope_urn = payload.scope_urn().to_string();
        let lease_id = payload.lease_id().to_string();
        let receipt_sha384 = payload.receipt_sha384().to_string();
        let msg = format!("{receipt_kind}|{scope_urn}|{lease_id}|{receipt_sha384}");
        let sig = self
            .signer
            .sign_with_context(msg.as_bytes(), SCOPE_RECEIPT_CONTEXT)
            .map_err(ScopeError::Domain)?;

        let (merkle_leaf_index, merkle_root_sha384) = {
            let mut rec = self
                .recorder
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let leaf_bytes = format!("{msg}|{}", hex::encode(&sig)).into_bytes();
            let (idx, root) = rec.append(&leaf_bytes);
            (idx as u64, root)
        };

        let signed = SignedScopeReceipt {
            receipt_kind: receipt_kind.clone(),
            scope_urn,
            lease_id,
            receipt_sha384: receipt_sha384.clone(),
            merkle_leaf_index,
            merkle_root_sha384: merkle_root_sha384.clone(),
            algorithm: "ML-DSA-87".to_string(),
            verifying_key_hex: self.signer.verifying_key_hex(),
            signature_hex: hex::encode(sig),
            payload,
        };
        if let (Some(hub), Some(mut ev)) = (&self.hub, self.meta_event.clone()) {
            ev.timestamp_unix_ms = now_unix_ms();
            ev.channel = TruthChannel::Evidence;
            ev.invariant = Some("I7-I8".to_string());
            ev.event = ScopeEventKind::ReceiptEmitted {
                receipt_kind,
                receipt_sha384,
                merkle_leaf_index,
                merkle_root_sha384,
            };
            hub.emit(ev);
        }
        Ok(signed)
    }

    pub fn emit_readiness(
        &self,
        receipt: ReadinessReceipt,
    ) -> Result<SignedScopeReceipt, ScopeError> {
        self.sign_and_commit(ScopeReceiptPayload::Readiness(receipt))
    }

    pub fn emit_init_failed(
        &self,
        receipt: InitFailedReceipt,
    ) -> Result<SignedScopeReceipt, ScopeError> {
        self.sign_and_commit(ScopeReceiptPayload::InitFailed(receipt))
    }

    pub fn emit_cancelled_action(
        &self,
        operation_digest_sha384: &str,
        cancel_record: CancelRecord,
    ) -> Result<SignedScopeReceipt, ScopeError> {
        let receipt = self.contract.build_cancelled_action_receipt(
            operation_digest_sha384,
            cancel_record,
            now_unix_ms(),
        );
        self.sign_and_commit(ScopeReceiptPayload::CancelledAction(receipt))
    }

    pub fn emit_shutdown(
        &self,
        cancel_record: CancelRecord,
        child_outcomes: Vec<ChildOutcome>,
        released_dependencies_reverse: Vec<String>,
    ) -> Result<SignedScopeReceipt, ScopeError> {
        let receipt = self.contract.build_shutdown_receipt(
            cancel_record,
            child_outcomes,
            released_dependencies_reverse,
            now_unix_ms(),
        );
        self.sign_and_commit(ScopeReceiptPayload::Shutdown(receipt))
    }
}

type CancelHook = Box<dyn Fn(&CancelRecord) + Send + Sync>;

/// RAII guard unregistering a cancel hook registered via [`LiveScope::on_cancel_guarded`].
pub struct CancelHookGuard {
    hook_id: Option<u64>,
    node: Weak<ScopeNode>,
}

impl CancelHookGuard {
    /// Detaches the registered cancel hook immediately if it has not yet fired.
    pub fn detach(&mut self) {
        if let Some(id) = self.hook_id.take()
            && let Some(node) = self.node.upgrade()
        {
            let mut st = node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.cancel_hooks
                .retain(|(existing_id, _)| *existing_id != id);
        }
    }
}

impl Drop for CancelHookGuard {
    fn drop(&mut self) {
        self.detach();
    }
}

struct ScopeNodeState {
    lease: ScopeLease,
    heartbeat: HeartbeatTracker,
    active_tasks: usize,
    children: Vec<LiveScope>,
    next_hook_id: u64,
    cancel_hooks: Vec<(u64, CancelHook)>,
}

struct ScopeNode {
    state: Mutex<ScopeNodeState>,
    cv: Condvar,
    cancelled: Arc<AtomicBool>,
    created_at: Instant,
    deadline_at: Instant,
    signer: Arc<MlDsa87Signer>,
    recorder: Arc<Mutex<MerkleFlightRecorder>>,
    hub: Arc<ObservabilityHub>,
    parent: Option<Arc<ScopeNode>>,
}

/// RAII guard tracking an active in-flight operation for `Settle` and no-orphans (I11).
pub struct TaskGuard {
    node: Arc<ScopeNode>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        let mut st = self
            .node
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.active_tasks = st.active_tasks.saturating_sub(1);
        self.node.cv.notify_all();
    }
}

/// Synchronous, `std::sync`-backed Leased Scope supervision tree node (zero `tokio`).
#[derive(Clone)]
pub struct LiveScope {
    node: Arc<ScopeNode>,
}

fn validate_loopback_addr(addr: &str) -> Result<String, DomainError> {
    let trimmed = addr.trim();
    if has_crlf_or_nul(trimmed) {
        return Err(DomainError::InvalidArgument(
            "loopback HTTP address contains CRLF or NUL".to_string(),
        ));
    }
    let no_scheme = trimmed.strip_prefix("http://").unwrap_or(trimmed);
    let authority = no_scheme.split('/').next().unwrap_or("");
    let (host, port) = split_host_and_port(authority, 0)?;
    if port == 0 {
        return Err(DomainError::InvalidArgument(format!(
            "loopback HTTP address requires explicit non-zero port, got '{addr}'"
        )));
    }
    let norm = host.trim_start_matches('[').trim_end_matches(']');
    if !(norm == "127.0.0.1" || norm == "localhost" || norm == "::1") {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "loopback HTTP endpoint required, got '{addr}'"
        )));
    }
    Ok(format!("{host}:{port}"))
}

fn post_loopback_json(
    addr: &str,
    path: &str,
    payload: &Value,
) -> Result<(u16, Value), DomainError> {
    if has_crlf_or_nul(path) || !path.starts_with('/') {
        return Err(DomainError::InvalidArgument(format!(
            "invalid loopback HTTP path '{path}'"
        )));
    }
    let host_port = validate_loopback_addr(addr)?;
    let body = serde_json::to_vec(payload)
        .map_err(|e| DomainError::InvalidArgument(format!("serialize JSON: {e}")))?;
    let mut stream = TcpStream::connect(&host_port)
        .map_err(|e| DomainError::Io(format!("connect {host_port}: {e}")))?;
    let timeout = Duration::from_secs(5);
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| DomainError::Io(e.to_string()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| DomainError::Io(e.to_string()))?;
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nX-Ckodex-Studio: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    let (status, resp_body) =
        send_and_read_http1_response_bounded(&mut stream, &req, None, 1_048_576)?;
    let parsed = serde_json::from_str(&resp_body)
        .map_err(|e| DomainError::Io(format!("invalid JSON response: {e}")))?;
    Ok((status, parsed))
}

/// Handle returned by [`LiveScope::start_gate_heartbeat_loop`]. Stops and joins on drop.
pub struct HeartbeatLoopHandle {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl HeartbeatLoopHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take()
            && let Err(panic_payload) = h.join()
        {
            let msg = panic_payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| panic_payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("non-string panic payload");
            eprintln!("libdagger-adapters: heartbeat loop thread panicked: {msg}");
        }
    }
}

impl Drop for HeartbeatLoopHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl LiveScope {
    /// Executes 5-phase bounded informed boot (`Declared -> Resolving -> Verified -> Ready -> Serving`).
    /// On any failure (including I9 Quarantine refusal, cycle, timeout, dependency failure, or
    /// digest mismatch), releases already-acquired dependencies in reverse order and returns
    /// `(ScopeError, SignedScopeReceipt(InitFailed))`.
    pub fn boot(
        cfg: ScopeLeaseConfig,
        boot_inputs: BootInputs,
        signed_reset: Option<&SignedResetEvidence>,
        acquire_dep: impl FnMut(&str, Duration) -> Result<(), String>,
        release_dep: impl FnMut(&str),
        signer: Arc<MlDsa87Signer>,
        recorder: Arc<Mutex<MerkleFlightRecorder>>,
    ) -> Result<(Self, SignedScopeReceipt), Box<(ScopeError, SignedScopeReceipt)>> {
        Self::boot_observed(
            cfg,
            boot_inputs,
            signed_reset,
            acquire_dep,
            release_dep,
            BootHooks {
                initial_observer: None,
                signer,
                recorder,
            },
        )
    }

    /// Executes 5-phase bounded informed boot with an optional initial [`ScopeObserver`]
    /// attached before the first lifecycle/decision event fires.
    pub fn boot_observed(
        cfg: ScopeLeaseConfig,
        boot_inputs: BootInputs,
        signed_reset: Option<&SignedResetEvidence>,
        mut acquire_dep: impl FnMut(&str, Duration) -> Result<(), String>,
        mut release_dep: impl FnMut(&str),
        hooks: BootHooks,
    ) -> Result<(Self, SignedScopeReceipt), Box<(ScopeError, SignedScopeReceipt)>> {
        let BootHooks {
            initial_observer,
            signer,
            recorder,
        } = hooks;
        let hub = Arc::new(ObservabilityHub::new(initial_observer));
        let fallback_scope_urn = cfg.scope_urn.clone();
        let fallback_lease_id = cfg.lease_id.clone();
        let fallback_trace = cfg.trace.clone();
        let ev_deadline_ms = cfg.evidence_deadline_ms.max(1);
        let hb_interval_ms = cfg.heartbeat_interval_ms.max(1);
        let init_deadline_ms = boot_inputs.init_deadline_ms.max(1);
        let deadline_ms = cfg.deadline_remaining_ms;
        let now_ms = cfg.now_unix_ms;
        let now_s = now_unix_s();

        let mut lease = match ScopeLease::new_root(cfg, now_s) {
            Ok(l) => l,
            Err(err) => {
                let (ret_err, receipt) = match emit_fallback_init_failed(
                    FallbackInitCtx {
                        lease_id: &fallback_lease_id,
                        scope_urn: &fallback_scope_urn,
                        traceparent: fallback_trace.to_traceparent(),
                        failed_phase: ScopePhase::Declared,
                        reason: &err.to_string(),
                        cause: CancelCause::Deadline,
                        released_dependencies_reverse: Vec::new(),
                    },
                    &signer,
                    &recorder,
                ) {
                    Ok(r) => (err, r),
                    Err(boxed) => {
                        let (sig_err, unsigned) = *boxed;
                        (ScopeError::Domain(sig_err), unsigned)
                    }
                };
                return Err(Box::new((ret_err, receipt)));
            }
        };

        let make_err = |lease: &mut ScopeLease,
                        err: ScopeError,
                        cause: CancelCause,
                        release_dep: &mut dyn FnMut(&str)| {
            let init_failed = lease.fail_init_and_rollback(&err.to_string(), cause, now_unix_ms());
            for (idx, dep) in init_failed.released_dependencies_reverse.iter().enumerate() {
                release_dep(dep);
                hub.emit(build_obs_event(
                    lease,
                    lease.deadline_remaining_ms,
                    TruthChannel::Execution,
                    Some("I10"),
                    ScopeEventKind::DependencyReleased {
                        dep_id: dep.clone(),
                        reverse_order_index: idx,
                    },
                ));
            }
            let meta_event = build_obs_event(
                lease,
                lease.deadline_remaining_ms,
                TruthChannel::Evidence,
                Some("I7-I8"),
                ScopeEventKind::BootPhaseChanged {
                    from: init_failed.failed_phase,
                    to: ScopePhase::Closed,
                },
            );
            let (ret_err, receipt) = match lease
                .evidence_lease(ev_deadline_ms)
                .map(|c| EvidenceLease {
                    contract: c,
                    started_at: Instant::now(),
                    signer: Arc::clone(&signer),
                    recorder: Arc::clone(&recorder),
                    hub: Some(Arc::clone(&hub)),
                    meta_event: Some(meta_event),
                })
                .and_then(|ev| ev.emit_init_failed(init_failed.clone()))
            {
                Ok(sr) => (err, sr),
                Err(_) => match emit_fallback_init_failed(
                    FallbackInitCtx {
                        lease_id: &lease.lease_id,
                        scope_urn: &lease.scope_urn,
                        traceparent: lease.trace.to_traceparent(),
                        failed_phase: init_failed.failed_phase,
                        reason: &init_failed.reason,
                        cause: init_failed.cause.clone(),
                        released_dependencies_reverse: init_failed
                            .released_dependencies_reverse
                            .clone(),
                    },
                    &signer,
                    &recorder,
                ) {
                    Ok(sr) => (err, sr),
                    Err(boxed) => {
                        let (sig_err, unsigned) = *boxed;
                        (ScopeError::Domain(sig_err), unsigned)
                    }
                },
            };
            Box::new((ret_err, receipt))
        };

        // I9: Quarantine History Gate.
        let last_was_quarantined = boot_inputs
            .last_shutdown_receipt
            .as_ref()
            .is_some_and(|r| r.cancel_record.is_quarantine());
        let reset_present = signed_reset.is_some() || boot_inputs.reset_evidence.is_some();
        if let Some(last) = &boot_inputs.last_shutdown_receipt
            && last.cancel_record.is_quarantine()
        {
            match signed_reset {
                None => {
                    let err = ScopeError::QuarantineResetRequired {
                        scope_urn: lease.scope_urn.clone(),
                        quarantine_receipt_sha384: last.receipt_sha384.clone(),
                    };
                    hub.emit(build_obs_event(
                        &lease,
                        deadline_ms,
                        TruthChannel::Decision,
                        Some("I9"),
                        ScopeEventKind::HistoryGateEvaluated {
                            last_shutdown_quarantined: true,
                            reset_present: false,
                            admitted: false,
                            reason: err.to_string(),
                        },
                    ));
                    let cause = CancelCause::Quarantine {
                        trigger: "history-gate-unreset".to_string(),
                    };
                    return Err(make_err(&mut lease, err, cause, &mut release_dep));
                }
                Some(sr) => {
                    if let Err(err) = sr.verify(&lease.scope_urn, last) {
                        hub.emit(build_obs_event(
                            &lease,
                            deadline_ms,
                            TruthChannel::Decision,
                            Some("I9"),
                            ScopeEventKind::HistoryGateEvaluated {
                                last_shutdown_quarantined: true,
                                reset_present: true,
                                admitted: false,
                                reason: err.to_string(),
                            },
                        ));
                        let cause = CancelCause::Quarantine {
                            trigger: "history-gate-invalid-reset".to_string(),
                        };
                        return Err(make_err(&mut lease, err, cause, &mut release_dep));
                    }
                }
            }
        }
        if let Err(err) = ScopeLease::check_history_gate(
            &lease.scope_urn,
            boot_inputs.last_shutdown_receipt.as_ref(),
            boot_inputs.reset_evidence.as_ref(),
        ) {
            hub.emit(build_obs_event(
                &lease,
                deadline_ms,
                TruthChannel::Decision,
                Some("I9"),
                ScopeEventKind::HistoryGateEvaluated {
                    last_shutdown_quarantined: last_was_quarantined,
                    reset_present,
                    admitted: false,
                    reason: err.to_string(),
                },
            ));
            let cause = CancelCause::Quarantine {
                trigger: "history-gate".to_string(),
            };
            return Err(make_err(&mut lease, err, cause, &mut release_dep));
        }
        hub.emit(build_obs_event(
            &lease,
            deadline_ms,
            TruthChannel::Decision,
            Some("I9"),
            ScopeEventKind::HistoryGateEvaluated {
                last_shutdown_quarantined: last_was_quarantined,
                reset_present,
                admitted: true,
                reason: "history gate admitted".to_string(),
            },
        ));

        // Phase 2: Resolving (topological dependency order).
        if let Err(err) = lease.begin_resolving() {
            return Err(make_err(
                &mut lease,
                err,
                CancelCause::Deadline,
                &mut release_dep,
            ));
        }
        hub.emit(build_obs_event(
            &lease,
            deadline_ms,
            TruthChannel::Execution,
            Some("I10"),
            ScopeEventKind::BootPhaseChanged {
                from: ScopePhase::Declared,
                to: ScopePhase::Resolving,
            },
        ));
        let ordered_deps = match topological_order_deps(&boot_inputs.dependencies) {
            Ok(o) => o,
            Err(err) => {
                return Err(make_err(
                    &mut lease,
                    err,
                    CancelCause::Deadline,
                    &mut release_dep,
                ));
            }
        };

        let init_started = Instant::now();
        let init_budget = Duration::from_millis(init_deadline_ms);
        for dep_id in &ordered_deps {
            let remaining_init = init_budget.saturating_sub(init_started.elapsed());
            if remaining_init.is_zero() {
                let err = ScopeError::DependencyFailed {
                    dep_id: dep_id.clone(),
                    reason: "init deadline exhausted before acquiring dependency".to_string(),
                };
                return Err(make_err(
                    &mut lease,
                    err,
                    CancelCause::Deadline,
                    &mut release_dep,
                ));
            }
            let dep_budget = boot_inputs
                .dependencies
                .iter()
                .find(|d| &d.dep_id == dep_id)
                .map(|d| Duration::from_millis(d.init_deadline_ms.max(1)))
                .unwrap_or(remaining_init)
                .min(remaining_init);
            let dep_start = Instant::now();
            if let Err(reason) = acquire_dep(dep_id, dep_budget) {
                let err = ScopeError::DependencyFailed {
                    dep_id: dep_id.clone(),
                    reason,
                };
                return Err(make_err(
                    &mut lease,
                    err,
                    CancelCause::Deadline,
                    &mut release_dep,
                ));
            }
            let elapsed_ms = u64::try_from(dep_start.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Err(err) = lease.record_dependency_granted(dep_id.clone()) {
                release_dep(dep_id);
                return Err(make_err(
                    &mut lease,
                    err,
                    CancelCause::Deadline,
                    &mut release_dep,
                ));
            }
            hub.emit(build_obs_event(
                &lease,
                deadline_ms,
                TruthChannel::Execution,
                Some("I10"),
                ScopeEventKind::DependencyAcquired {
                    dep_id: dep_id.clone(),
                    elapsed_ms,
                },
            ));
        }

        // Phase 3: Verified (lock digest & policy bundle hash).
        if let Err(err) = lease.mark_verified(
            &boot_inputs.capability_lock_digest,
            &boot_inputs.expected_capability_lock_digest,
            &boot_inputs.policy_bundle_hash,
            &boot_inputs.expected_policy_bundle_hash,
        ) {
            return Err(make_err(
                &mut lease,
                err,
                CancelCause::Revoked {
                    by: "boot-digest-verifier".to_string(),
                },
                &mut release_dep,
            ));
        }
        hub.emit(build_obs_event(
            &lease,
            deadline_ms,
            TruthChannel::Execution,
            Some("I10"),
            ScopeEventKind::BootPhaseChanged {
                from: ScopePhase::Resolving,
                to: ScopePhase::Verified,
            },
        ));

        // Phase 4: Ready (emit ReadinessReceipt).
        let readiness = match lease.mark_ready(
            &ordered_deps,
            &boot_inputs.capability_lock_digest,
            &boot_inputs.policy_bundle_hash,
            now_unix_ms(),
        ) {
            Ok(r) => r,
            Err(err) => {
                return Err(make_err(
                    &mut lease,
                    err,
                    CancelCause::Deadline,
                    &mut release_dep,
                ));
            }
        };
        let ready_meta = build_obs_event(
            &lease,
            deadline_ms,
            TruthChannel::Evidence,
            Some("I7-I8"),
            ScopeEventKind::BootPhaseChanged {
                from: ScopePhase::Verified,
                to: ScopePhase::Ready,
            },
        );
        let signed_ready = match lease
            .evidence_lease(ev_deadline_ms)
            .map(|c| EvidenceLease {
                contract: c,
                started_at: Instant::now(),
                signer: Arc::clone(&signer),
                recorder: Arc::clone(&recorder),
                hub: Some(Arc::clone(&hub)),
                meta_event: Some(ready_meta),
            })
            .and_then(|ev| ev.emit_readiness(readiness))
        {
            Ok(sr) => sr,
            Err(err) => {
                return Err(make_err(
                    &mut lease,
                    err,
                    CancelCause::Deadline,
                    &mut release_dep,
                ));
            }
        };
        hub.emit(build_obs_event(
            &lease,
            deadline_ms,
            TruthChannel::Execution,
            Some("I10"),
            ScopeEventKind::BootPhaseChanged {
                from: ScopePhase::Verified,
                to: ScopePhase::Ready,
            },
        ));

        // Phase 5: Serving.
        if let Err(err) = lease.mark_serving() {
            return Err(make_err(
                &mut lease,
                err,
                CancelCause::Deadline,
                &mut release_dep,
            ));
        }
        hub.emit(build_obs_event(
            &lease,
            deadline_ms,
            TruthChannel::Execution,
            Some("I10"),
            ScopeEventKind::BootPhaseChanged {
                from: ScopePhase::Ready,
                to: ScopePhase::Serving,
            },
        ));

        let now_inst = Instant::now();
        let node = Arc::new(ScopeNode {
            state: Mutex::new(ScopeNodeState {
                lease,
                heartbeat: HeartbeatTracker::new(hb_interval_ms, now_ms),
                active_tasks: 0,
                children: Vec::new(),
                next_hook_id: 1,
                cancel_hooks: Vec::new(),
            }),
            cv: Condvar::new(),
            cancelled: Arc::new(AtomicBool::new(false)),
            created_at: now_inst,
            deadline_at: now_inst + Duration::from_millis(deadline_ms),
            signer,
            recorder,
            hub,
            parent: None,
        });

        Ok((Self { node }, signed_ready))
    }

    #[must_use]
    pub fn lease_id(&self) -> String {
        self.node
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lease
            .lease_id
            .clone()
    }

    #[must_use]
    pub fn scope_urn(&self) -> String {
        self.node
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lease
            .scope_urn
            .clone()
    }

    #[must_use]
    pub fn phase(&self) -> ScopePhase {
        self.node
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lease
            .phase
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.node.cancelled.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn cancel_flag(&self) -> CancelObserver {
        CancelObserver(Arc::clone(&self.node.cancelled))
    }

    #[must_use]
    pub fn deadline_instant(&self) -> Instant {
        self.node.deadline_at
    }

    #[must_use]
    pub fn cancel_record(&self) -> Option<CancelRecord> {
        self.node
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lease
            .cancel_record
            .clone()
    }

    #[must_use]
    pub fn deadline_remaining(&self) -> Duration {
        self.node
            .deadline_at
            .saturating_duration_since(Instant::now())
    }

    #[must_use]
    pub fn traceparent(&self) -> String {
        self.node
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lease
            .trace
            .to_traceparent()
    }

    /// Attaches a live [`ScopeObserver`] receiving all future events on this scope tree.
    pub fn tap(&self, observer: Arc<dyn ScopeObserver>) -> TapHandle {
        self.node.hub.tap(observer, false)
    }

    /// Attaches a live [`ScopeObserver`], replaying buffered history in sequence order first.
    pub fn tap_with_replay(&self, observer: Arc<dyn ScopeObserver>) -> TapHandle {
        self.node.hub.tap(observer, true)
    }

    /// Returns a snapshot copy of all buffered observability events on this scope tree.
    #[must_use]
    pub fn events(&self) -> Vec<ScopeObservabilityEvent> {
        self.node.hub.events()
    }

    /// Returns a read-only recursive [`ScopeSnapshot`] of this node and all children.
    #[must_use]
    pub fn snapshot(&self) -> ScopeSnapshot {
        let rem_ms = u64::try_from(self.deadline_remaining().as_millis()).unwrap_or(u64::MAX);
        let (
            lease_id,
            parent_urn,
            scope_urn,
            kind,
            phase,
            trace,
            evidence_deadline_ms,
            heartbeat_interval_ms,
            heartbeat_missed,
            budget_initial,
            budget_remaining,
            allowed_pool,
            allow_network,
            active_tasks,
            granted_dependencies,
            cancel_record,
            state_vector,
            children,
        ) = {
            let st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                st.lease.lease_id.clone(),
                st.lease.parent_urn.clone(),
                st.lease.scope_urn.clone(),
                st.lease.kind,
                st.lease.phase,
                st.lease.trace.clone(),
                st.lease.evidence_deadline_ms,
                st.lease.heartbeat_interval_ms,
                st.heartbeat.missed_count,
                st.lease.budget_initial,
                st.lease.budget_remaining,
                st.lease.authority.allowed_pool,
                st.lease.authority.allow_network,
                st.active_tasks,
                st.lease.granted_dependencies.clone(),
                st.lease.cancel_record.clone(),
                scope_state_vector(&st.lease),
                st.children.clone(),
            )
        };
        let child_snaps = children.iter().map(Self::snapshot).collect();
        ScopeSnapshot {
            lease_id,
            parent_urn,
            scope_urn,
            kind,
            phase,
            trace,
            deadline_remaining_ms: rem_ms,
            evidence_deadline_ms,
            heartbeat_interval_ms,
            heartbeat_missed,
            budget_initial,
            budget_remaining,
            allowed_pool,
            allow_network,
            active_tasks,
            granted_dependencies,
            cancel_record,
            state_vector,
            children: child_snaps,
        }
    }

    /// Records an executed action (e.g. GraphQL call) on the shared observability hub.
    pub fn record_action_event(
        &self,
        operation_digest_sha384: &str,
        status_ok: bool,
        duration_ms: u64,
        cancelled: bool,
        error_summary: Option<String>,
    ) {
        let rem_ms = u64::try_from(self.deadline_remaining().as_millis()).unwrap_or(u64::MAX);
        let ev = {
            let st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            build_obs_event(
                &st.lease,
                rem_ms,
                TruthChannel::Execution,
                if cancelled { Some("I8") } else { None },
                ScopeEventKind::ActionExecuted {
                    operation_digest_sha384: operation_digest_sha384.to_string(),
                    status_ok,
                    duration_ms,
                    cancelled,
                    error_summary,
                },
            )
        };
        self.node.hub.emit(ev);
    }

    /// Exports all buffered scope events into a [`TraceRunSnapshot`] bound to the
    /// live RFC 9162 SHA-384 Merkle root.
    #[must_use]
    pub fn export_trace_snapshot(&self, meta: &TraceExportMeta) -> TraceRunSnapshot {
        let events = self.events();
        let root_hex = {
            let rec = self
                .node
                .recorder
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rec.root_hex()
        };
        build_trace_run_snapshot(meta, &events, Some(root_hex))
    }

    /// Exports all buffered scope events as canonical OTLP/HTTP JSON `resourceSpans`
    /// carrying `ckx.scope.*` and `ckodex.*` attributes.
    #[must_use]
    pub fn export_otlp_json(&self, meta: &TraceExportMeta) -> Value {
        let events = self.events();
        let root_hex = {
            let rec = self
                .node
                .recorder
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rec.root_hex()
        };

        let mut spans = Vec::with_capacity(events.len());
        for ev in &events {
            let op = ev.event.operation_name();
            let start_ns = u128::from(ev.timestamp_unix_ms).saturating_mul(1_000_000);
            let end_ns = start_ns
                .saturating_add(u128::from(ev.event.duration_ms()).saturating_mul(1_000_000));
            let vertex =
                sha384_hex(format!("vertex|{}|{}|{}", ev.scope_urn, ev.lease_id, op).as_bytes());
            let input = match &ev.event {
                ScopeEventKind::ReceiptEmitted { receipt_sha384, .. } => receipt_sha384.clone(),
                ScopeEventKind::ActionExecuted {
                    operation_digest_sha384,
                    ..
                } => operation_digest_sha384.clone(),
                _ => sha384_hex(
                    format!(
                        "input|{}|{}|{}",
                        ev.seq,
                        ev.trace.to_traceparent(),
                        ev.channel.as_str()
                    )
                    .as_bytes(),
                ),
            };
            let mut attrs = vec![
                otlp_str_attr("ckodex.policy_epoch", &meta.policy_epoch),
                otlp_str_attr("ckodex.trust_epoch", &meta.trust_epoch),
                otlp_str_attr("ckodex.trust_tier", ev.allowed_pool.as_str()),
                otlp_str_attr("ckodex.vertex_sha384", vertex),
                otlp_str_attr("ckodex.input_sha384", input),
                otlp_str_attr("ckodex.evidence_merkle_root_sha384", &root_hex),
                otlp_bool_attr("dagger.cached", false),
                otlp_str_attr("ckx.scope.lease_id", &ev.lease_id),
                otlp_str_attr("ckx.scope.urn", &ev.scope_urn),
                otlp_str_attr("ckx.scope.kind", ev.kind.as_str()),
                otlp_str_attr("ckx.scope.phase", ev.phase.as_str()),
                otlp_str_attr("ckx.scope.truth_channel", ev.channel.as_str()),
                otlp_int_attr("ckx.scope.deadline_remaining_ms", ev.deadline_remaining_ms),
                otlp_int_attr(
                    "ckx.scope.budget_steps_remaining",
                    u64::from(ev.budget_remaining.steps),
                ),
            ];
            if let Some(parent) = &ev.parent_urn {
                attrs.push(otlp_str_attr("ckx.scope.parent_urn", parent));
            }
            if let Some(inv) = &ev.invariant {
                attrs.push(otlp_str_attr("ckx.scope.invariant", inv));
            }
            if let Some(rec) = &ev.cancel_record {
                attrs.push(otlp_str_attr(
                    "ckx.scope.first_cause",
                    rec.first_cause.canonical_str(),
                ));
                attrs.push(otlp_str_attr(
                    "ckx.scope.effective_cause",
                    rec.effective_cause.canonical_str(),
                ));
                attrs.push(otlp_str_attr("ckx.scope.cancel_level", rec.level.as_str()));
            }
            if let ScopeEventKind::ReceiptEmitted {
                receipt_kind,
                receipt_sha384,
                merkle_leaf_index,
                ..
            } = &ev.event
            {
                attrs.push(otlp_str_attr("ckx.scope.receipt_kind", receipt_kind));
                attrs.push(otlp_str_attr("ckx.scope.receipt_sha384", receipt_sha384));
                attrs.push(otlp_int_attr(
                    "ckx.scope.merkle_leaf_index",
                    *merkle_leaf_index,
                ));
            }
            let status_code = if ev.event.status_ok() { 1 } else { 2 };
            let status_msg = ev.event.error_summary().unwrap_or_default();
            spans.push(json!({
                "traceId": ev.trace.trace_id,
                "spanId": format!("{}-{}", ev.trace.span_id, ev.seq),
                "parentSpanId": ev.trace.parent_span_id.clone().unwrap_or_default(),
                "name": op,
                "startTimeUnixNano": start_ns.to_string(),
                "endTimeUnixNano": end_ns.to_string(),
                "status": {
                    "code": status_code,
                    "message": status_msg,
                },
                "attributes": attrs,
            }));
        }

        json!({
            "run_id": meta.run_id,
            "workspace": meta.workspace,
            "evidence_merkle_root_sha384": root_hex,
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        otlp_str_attr("service.name", "ckx-leased-scope"),
                        otlp_str_attr("ckodex.policy_epoch", &meta.policy_epoch),
                        otlp_str_attr("ckodex.trust_epoch", &meta.trust_epoch),
                        otlp_str_attr("ckodex.evidence_merkle_root_sha384", &root_hex),
                    ],
                },
                "scopeSpans": [{
                    "scope": { "name": "ckodex.leased_scope", "version": "1.0" },
                    "spans": spans,
                }],
            }],
        })
    }

    /// Pushes exported OTLP/HTTP JSON to a loopback `ckx-dagger studio` collector (`POST /v1/traces`).
    /// Strictly refuses non-loopback hosts per CNSA 2.0 plaintext policy.
    pub fn push_to_studio(
        &self,
        studio_addr: &str,
        meta: &TraceExportMeta,
    ) -> Result<Value, DomainError> {
        let (status, val) =
            post_loopback_json(studio_addr, "/v1/traces", &self.export_otlp_json(meta))?;
        if !(200..300).contains(&status) {
            return Err(DomainError::Io(format!(
                "studio /v1/traces returned HTTP {status}: {val}"
            )));
        }
        Ok(val)
    }

    /// Registers this scope with a loopback `ckodex-gate` (`POST /v1/scope/register`).
    pub fn register_with_gate(&self, gate_addr: &str) -> Result<Value, DomainError> {
        let rem_ms = u64::try_from(self.deadline_remaining().as_millis()).unwrap_or(u64::MAX);
        let parent_lease_id = self.node.parent.as_ref().map(|p| {
            p.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .lease
                .lease_id
                .clone()
        });
        let payload = {
            let st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            json!({
                "lease_id": st.lease.lease_id,
                "parent_lease_id": parent_lease_id,
                "scope_urn": st.lease.scope_urn,
                "subject_spiffe_id": st.lease.authority.subject_spiffe_id,
                "revocable_by": st.lease.revocable_by,
                "heartbeat_interval_ms": st.lease.heartbeat_interval_ms,
                "deadline_remaining_ms": rem_ms,
                "traceparent": st.lease.trace.to_traceparent(),
            })
        };
        let (status, val) = post_loopback_json(gate_addr, "/v1/scope/register", &payload)?;
        if !(200..300).contains(&status) {
            return Err(DomainError::Io(format!(
                "gate /v1/scope/register returned HTTP {status}: {val}"
            )));
        }
        Ok(val)
    }

    /// Polls `ckodex-gate` `POST /v1/scope/heartbeat`.
    /// - Returns `Ok(true)` when alive.
    /// - Returns `Ok(false)` and cancels the scope (cascading to children) on revocation/quarantine.
    /// - Records a missed heartbeat tick on network/non-200 error (`missed > 3` trips I5 cancel).
    pub fn poll_gate_heartbeat(&self, gate_addr: &str) -> Result<bool, DomainError> {
        let lease_id = self.lease_id();
        let (status, val) = match post_loopback_json(
            gate_addr,
            "/v1/scope/heartbeat",
            &json!({ "lease_id": lease_id }),
        ) {
            Ok(pair) => pair,
            Err(err) => {
                if let Some(cancel_rec) = self.record_heartbeat(false, false) {
                    self.record_action_event(
                        &sha384_hex(b"gate.heartbeat.io_error"),
                        false,
                        0,
                        true,
                        Some(format!(
                            "gate heartbeat error tripped {}: {err}",
                            cancel_rec.effective_cause.canonical_str()
                        )),
                    );
                } else {
                    self.record_action_event(
                        &sha384_hex(b"gate.heartbeat.io_error"),
                        false,
                        0,
                        false,
                        Some(format!("gate heartbeat error recorded: {err}")),
                    );
                }
                return Err(err);
            }
        };
        if status != 200 {
            if let Some(cancel_rec) = self.record_heartbeat(false, false) {
                self.record_action_event(
                    &sha384_hex(b"gate.heartbeat.http_status"),
                    false,
                    0,
                    true,
                    Some(format!(
                        "gate heartbeat HTTP {status} tripped {}",
                        cancel_rec.effective_cause.canonical_str()
                    )),
                );
            } else {
                self.record_action_event(
                    &sha384_hex(b"gate.heartbeat.http_status"),
                    false,
                    0,
                    false,
                    Some(format!("gate heartbeat returned HTTP {status}")),
                );
            }
            return Err(DomainError::Io(format!(
                "gate /v1/scope/heartbeat returned HTTP {status}: {val}"
            )));
        }
        let revoked = val.get("revoked").and_then(Value::as_bool).unwrap_or(false);
        if revoked {
            let is_q = val
                .get("quarantined")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let cause_str = val
                .get("effective_cause")
                .and_then(Value::as_str)
                .unwrap_or("remote-revoked");
            let by = val
                .get("revoked_by")
                .and_then(Value::as_str)
                .unwrap_or("ckodex-gate");
            let cause = if is_q {
                CancelCause::Quarantine {
                    trigger: cause_str.to_string(),
                }
            } else {
                CancelCause::Revoked {
                    by: format!("{by}:{cause_str}"),
                }
            };
            self.cancel(cause, CancelLevel::Hard);
            let hb_cancel = self.record_heartbeat(false, true);
            let detail = hb_cancel.as_ref().map_or_else(
                || "gate heartbeat revocation recorded".to_string(),
                |rec| {
                    format!(
                        "gate heartbeat revocation recorded: {}",
                        rec.effective_cause.canonical_str()
                    )
                },
            );
            self.record_action_event(
                &sha384_hex(b"gate.heartbeat.revoked"),
                false,
                0,
                true,
                Some(detail),
            );
            return Ok(false);
        }
        if let Some(cancel_rec) = self.record_heartbeat(true, false) {
            self.record_action_event(
                &sha384_hex(b"gate.heartbeat.acked_cancelled"),
                false,
                0,
                true,
                Some(format!(
                    "gate heartbeat ack observed active cancel: {}",
                    cancel_rec.effective_cause.canonical_str()
                )),
            );
            return Ok(false);
        }
        Ok(true)
    }

    /// Starts a background polling loop against `ckodex-gate` `POST /v1/scope/heartbeat`.
    pub fn start_gate_heartbeat_loop(
        &self,
        gate_addr: &str,
        interval: Duration,
    ) -> Result<HeartbeatLoopHandle, DomainError> {
        let host_port = validate_loopback_addr(gate_addr)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let scope = self.clone();
        let step = Duration::from_millis(20).min(interval.max(Duration::from_millis(1)));
        let handle = thread::Builder::new()
            .name("ckx-scope-hb".to_string())
            .spawn(move || {
                let mut elapsed = Duration::ZERO;
                while !stop_bg.load(Ordering::SeqCst)
                    && !scope.is_cancelled()
                    && scope.phase() != ScopePhase::Closed
                {
                    thread::sleep(step);
                    elapsed = elapsed.saturating_add(step);
                    if elapsed >= interval {
                        elapsed = Duration::ZERO;
                        match scope.poll_gate_heartbeat(&host_port) {
                            Ok(true) => {}
                            Ok(false) => break,
                            Err(err) => {
                                scope.record_action_event(
                                    &sha384_hex(b"gate.heartbeat.poll_error"),
                                    false,
                                    0,
                                    scope.is_cancelled(),
                                    Some(format!("background gate heartbeat poll failed: {err}")),
                                );
                            }
                        }
                    }
                }
            })
            .map_err(|e| DomainError::Io(format!("spawn heartbeat thread: {e}")))?;
        Ok(HeartbeatLoopHandle {
            stop,
            handle: Some(handle),
        })
    }

    /// Derives a child [`LiveScope`] bounded by `self` (I1–I4).
    pub fn derive(&self, att: ScopeAttenuation) -> Result<Self, DeriveError> {
        let elapsed_ms =
            u64::try_from(self.node.created_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let rem_ms = u64::try_from(self.deadline_remaining().as_millis()).unwrap_or(u64::MAX);
        let (child_node, ev) = {
            let mut st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let child_lease = match st.lease.derive(&att, now_unix_s(), elapsed_ms) {
                Ok(cl) => cl,
                Err(err) => {
                    let denied_ev = build_obs_event(
                        &st.lease,
                        rem_ms,
                        TruthChannel::Decision,
                        Some(derive_error_invariant(&err)),
                        ScopeEventKind::DeriveDenied {
                            child_lease_id: att.child_lease_id.clone(),
                            invariant: derive_error_invariant(&err).to_string(),
                            reason: err.to_string(),
                        },
                    );
                    drop(st);
                    self.node.hub.emit(denied_ev);
                    return Err(err);
                }
            };
            let now_inst = Instant::now();
            let req_deadline = now_inst + Duration::from_millis(child_lease.deadline_remaining_ms);
            let deadline_at = req_deadline.min(self.node.deadline_at);
            let hb_interval = child_lease.heartbeat_interval_ms;
            let derived_ev = build_obs_event(
                &st.lease,
                rem_ms,
                TruthChannel::Decision,
                Some("I1-I3"),
                ScopeEventKind::ChildDerived {
                    child_lease_id: child_lease.lease_id.clone(),
                    child_scope_urn: child_lease.scope_urn.clone(),
                    child_span_id: child_lease.trace.span_id.clone(),
                    child_deadline_ms: child_lease.deadline_remaining_ms,
                    carved_budget: child_lease.budget_initial,
                },
            );
            let cn = Arc::new(ScopeNode {
                state: Mutex::new(ScopeNodeState {
                    lease: child_lease,
                    heartbeat: HeartbeatTracker::new(hb_interval, now_unix_ms()),
                    active_tasks: 0,
                    children: Vec::new(),
                    next_hook_id: 1,
                    cancel_hooks: Vec::new(),
                }),
                cv: Condvar::new(),
                cancelled: Arc::new(AtomicBool::new(false)),
                created_at: now_inst,
                deadline_at,
                signer: Arc::clone(&self.node.signer),
                recorder: Arc::clone(&self.node.recorder),
                hub: Arc::clone(&self.node.hub),
                parent: Some(Arc::clone(&self.node)),
            });
            st.children.push(Self {
                node: Arc::clone(&cn),
            });
            (cn, derived_ev)
        };
        self.node.hub.emit(ev);
        Ok(Self { node: child_node })
    }

    /// Registers a hook executed when cancellation fires (or immediately if already cancelled).
    pub fn on_cancel(&self, hook: CancelHook) {
        let immediate = {
            let mut st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(rec) = st.lease.cancel_record.clone() {
                Some(rec)
            } else {
                let id = st.next_hook_id;
                st.next_hook_id = st.next_hook_id.saturating_add(1);
                st.cancel_hooks.push((id, hook));
                return;
            }
        };
        if let Some(rec) = immediate {
            hook(&rec);
        }
    }

    /// Registers a cancellation hook returning an RAII [`CancelHookGuard`] that unregisters
    /// the hook on drop so completed per-request tokens never leak.
    #[must_use]
    pub fn on_cancel_guarded(&self, hook: CancelHook) -> CancelHookGuard {
        let immediate = {
            let mut st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(rec) = st.lease.cancel_record.clone() {
                Some(rec)
            } else {
                let id = st.next_hook_id;
                st.next_hook_id = st.next_hook_id.saturating_add(1);
                st.cancel_hooks.push((id, hook));
                return CancelHookGuard {
                    hook_id: Some(id),
                    node: Arc::downgrade(&self.node),
                };
            }
        };
        if let Some(rec) = immediate {
            hook(&rec);
        }
        CancelHookGuard {
            hook_id: None,
            node: Weak::new(),
        }
    }

    /// Explicitly removes a previously registered cancel hook by identifier.
    pub fn remove_cancel_hook(&self, hook_id: u64) {
        let mut st = self
            .node
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.cancel_hooks.retain(|(id, _)| *id != hook_id);
    }

    /// Cancels this scope, invokes local cancel hooks, and cascades down the child tree (I5–I6).
    /// When `cause` is `Quarantine`, children receive the `Quarantine` cause directly so I9 holds
    /// across the subtree; otherwise children receive `ParentCancelled(self.lease_id)`.
    pub fn cancel(&self, cause: CancelCause, level: CancelLevel) {
        self.cancel_internal(cause, level, false);
    }

    fn cancel_internal(&self, cause: CancelCause, level: CancelLevel, cascaded: bool) {
        let rem_ms = u64::try_from(self.deadline_remaining().as_millis()).unwrap_or(u64::MAX);
        let (record, hooks, children, parent_id, ev) = {
            let mut st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let prev_rank = st
                .lease
                .cancel_record
                .as_ref()
                .map_or(0, |r| r.effective_cause.severity_rank());
            let id = st.lease.lease_id.clone();
            st.lease.cancel(cause.clone(), level);
            self.node.cancelled.store(true, Ordering::SeqCst);
            let rec = st
                .lease
                .cancel_record
                .clone()
                .unwrap_or_else(|| CancelRecord::new(cause.clone(), level));
            let escalated = prev_rank > 0 && rec.effective_cause.severity_rank() > prev_rank;
            let cancel_ev = build_obs_event(
                &st.lease,
                rem_ms,
                TruthChannel::Decision,
                Some("I6"),
                ScopeEventKind::Cancelled {
                    first_cause: rec.first_cause.clone(),
                    effective_cause: rec.effective_cause.clone(),
                    level: rec.level,
                    escalated,
                    cascaded_from_parent: cascaded,
                },
            );
            let hooks = std::mem::take(&mut st.cancel_hooks);
            let children = st.children.clone();
            self.node.cv.notify_all();
            (rec, hooks, children, id, cancel_ev)
        };

        self.node.hub.emit(ev);

        for (_, hook) in hooks {
            hook(&record);
        }

        let child_cause = if cause.is_quarantine() {
            cause
        } else {
            CancelCause::ParentCancelled(parent_id)
        };
        for child in children {
            child.cancel_internal(child_cause.clone(), level, true);
        }
    }

    /// Enters a tracked in-flight operation bound to `Settle` and no-orphans (I11).
    pub fn enter_task(&self) -> Result<TaskGuard, ScopeError> {
        let mut st = self
            .node
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.lease.phase != ScopePhase::Serving {
            return Err(ScopeError::InvalidPhaseTransition {
                from: st.lease.phase,
                to: ScopePhase::Serving,
            });
        }
        if st.lease.is_cancelled() || self.node.cancelled.load(Ordering::SeqCst) {
            return Err(ScopeError::Domain(DomainError::Cancelled));
        }
        if Instant::now() >= self.node.deadline_at {
            drop(st);
            self.cancel(CancelCause::Deadline, CancelLevel::Hard);
            return Err(ScopeError::Domain(DomainError::Cancelled));
        }
        st.active_tasks = st.active_tasks.saturating_add(1);
        Ok(TaskGuard {
            node: Arc::clone(&self.node),
        })
    }

    /// Spawns a tracked OS thread owned by this scope (no `tokio` runtime required).
    pub fn spawn_tracked<F>(&self, name: &str, f: F) -> Result<JoinHandle<()>, ScopeError>
    where
        F: FnOnce(LiveScope) + Send + 'static,
    {
        let guard = self.enter_task()?;
        let scope_clone = self.clone();
        thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                let _task_guard = guard;
                f(scope_clone);
            })
            .map_err(|e| ScopeError::Domain(DomainError::Io(format!("spawn thread: {e}"))))
    }

    /// Records a heartbeat tick; trips hard cancellation on remote revocation or `missed > 3` (I5).
    pub fn record_heartbeat(&self, acked: bool, remote_revoked: bool) -> Option<CancelRecord> {
        let rem_ms = u64::try_from(self.deadline_remaining().as_millis()).unwrap_or(u64::MAX);
        let (cause, ev) = {
            let mut st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let c = st
                .heartbeat
                .record_tick(now_unix_ms(), acked, remote_revoked);
            let missed_count = st.heartbeat.missed_count;
            let hb_ev = build_obs_event(
                &st.lease,
                rem_ms,
                TruthChannel::Telemetry,
                if c.is_some() { Some("I5") } else { None },
                ScopeEventKind::HeartbeatTick {
                    acked,
                    missed_count,
                    remote_revoked,
                },
            );
            (c, hb_ev)
        };
        self.node.hub.emit(ev);
        if let Some(c) = cause {
            self.cancel(c, CancelLevel::Hard);
            return self.cancel_record();
        }
        None
    }

    /// Mints a detached [`EvidenceLease`] surviving parent cancellation (I7–I8).
    pub fn evidence_lease(&self, deadline: Duration) -> Result<EvidenceLease, ScopeError> {
        let ms = u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX);
        let rem_ms = u64::try_from(self.deadline_remaining().as_millis()).unwrap_or(u64::MAX);
        let (contract, meta_event) = {
            let st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let c = st.lease.evidence_lease(ms)?;
            let meta = build_obs_event(
                &st.lease,
                rem_ms,
                TruthChannel::Evidence,
                Some("I7-I8"),
                ScopeEventKind::BootPhaseChanged {
                    from: st.lease.phase,
                    to: st.lease.phase,
                },
            );
            (c, meta)
        };
        Ok(EvidenceLease {
            contract,
            started_at: Instant::now(),
            signer: Arc::clone(&self.node.signer),
            recorder: Arc::clone(&self.node.recorder),
            hub: Some(Arc::clone(&self.node.hub)),
            meta_event: Some(meta_event),
        })
    }

    /// Signs a [`SignedScopeLeaseToken`] with remaining duration for wire propagation.
    pub fn signed_wire_token(&self) -> Result<SignedScopeLeaseToken, DomainError> {
        let rem_ms = u64::try_from(self.deadline_remaining().as_millis()).unwrap_or(u64::MAX);
        let st = self
            .node
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        SignedScopeLeaseToken::sign(&self.node.signer, &st.lease, rem_ms)
    }

    /// Builds sanitized HTTP/1.1 wire headers carrying remaining duration & signed token.
    pub fn wire_headers(&self) -> Result<WireScopeHeaders, DomainError> {
        let tok = self.signed_wire_token()?;
        let tok_b64 = tok.encode_wire_header()?;
        Ok(WireScopeHeaders {
            traceparent: tok.traceparent.clone(),
            lease_id: tok.lease_id.clone(),
            deadline_remaining_ms: tok.deadline_remaining_ms,
            lease_token_b64: Some(tok_b64),
        })
    }

    /// Executes 6-phase reverse-order graceful shutdown:
    /// `Drain -> Settle -> Cancel -> Abort -> Finalize -> Release` (I8, I11, I12).
    pub fn shutdown(
        &self,
        plan: ShutdownPlan,
        mut release_dep: impl FnMut(&str),
    ) -> Result<SignedScopeReceipt, ScopeError> {
        self.shutdown_inner(plan, &mut release_dep)
    }

    fn shutdown_inner(
        &self,
        plan: ShutdownPlan,
        release_dep: &mut dyn FnMut(&str),
    ) -> Result<SignedScopeReceipt, ScopeError> {
        plan.validate()?;

        // Phase 1: Drain (blocks new derivations and task admissions).
        let (children, drain_ev) = {
            let mut st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.lease.begin_drain();
            self.node.cv.notify_all();
            let ev = build_obs_event(
                &st.lease,
                u64::try_from(self.deadline_remaining().as_millis()).unwrap_or(u64::MAX),
                TruthChannel::Execution,
                Some("I4"),
                ScopeEventKind::ShutdownPhaseEntered {
                    shutdown_phase: ShutdownPhase::Drain,
                    active_tasks: st.active_tasks,
                    open_children: st.children.len(),
                },
            );
            (st.children.clone(), ev)
        };
        self.node.hub.emit(drain_ev);

        // Phase 2: Settle (wait up to plan.settle_ms for tasks and children).
        let all_settled = self.wait_quiescent(Duration::from_millis(plan.settle_ms));

        if !all_settled {
            // Phase 3: Cancel (soft-cancel stragglers).
            self.cancel(
                CancelCause::Shutdown(ShutdownPhase::Cancel),
                CancelLevel::Soft,
            );
            let settled_after_cancel = self.wait_quiescent(Duration::from_millis(plan.cancel_ms));
            if !settled_after_cancel {
                // Phase 4: Abort (hard-cancel remaining stragglers).
                self.cancel(
                    CancelCause::Shutdown(ShutdownPhase::Abort),
                    CancelLevel::Hard,
                );
                let settled_after_abort = self.wait_quiescent(Duration::from_millis(plan.abort_ms));
                if !settled_after_abort {
                    let ev = {
                        let st = self
                            .node
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        build_obs_event(
                            &st.lease,
                            u64::try_from(self.deadline_remaining().as_millis())
                                .unwrap_or(u64::MAX),
                            TruthChannel::Decision,
                            Some("I11-I12"),
                            ScopeEventKind::ActionExecuted {
                                operation_digest_sha384: sha384_hex(
                                    b"scope.shutdown.abort_quiesce_timeout",
                                ),
                                status_ok: false,
                                duration_ms: plan.abort_ms,
                                cancelled: true,
                                error_summary: Some(format!(
                                    "shutdown abort quiesce timed out after {}ms (active_tasks={}, open_children={})",
                                    plan.abort_ms,
                                    st.active_tasks,
                                    st.children.len()
                                )),
                            },
                        )
                    };
                    self.node.hub.emit(ev);
                }
            }
        }

        // Recursively close every child scope so I11 (no orphans) holds by construction.
        let mut child_outcomes = Vec::with_capacity(children.len());
        for child in &children {
            let child_phase = child.phase();
            let mut child_shutdown_ok = true;
            if child_phase != ScopePhase::Closed {
                let child_plan = ShutdownPlan {
                    shutdown_deadline_ms: plan.shutdown_deadline_ms,
                    settle_ms: 0,
                    cancel_ms: 0,
                    abort_ms: 0,
                    finalize_ms: plan.finalize_ms,
                    release_ms: 0,
                };
                let mut noop = |_: &str| {};
                if let Err(err) = child.shutdown_inner(child_plan, &mut noop) {
                    child_shutdown_ok = false;
                    let ev = {
                        let st = self
                            .node
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        build_obs_event(
                            &st.lease,
                            u64::try_from(self.deadline_remaining().as_millis())
                                .unwrap_or(u64::MAX),
                            TruthChannel::Decision,
                            Some("I11"),
                            ScopeEventKind::ActionExecuted {
                                operation_digest_sha384: sha384_hex(b"scope.shutdown.child_error"),
                                status_ok: false,
                                duration_ms: 0,
                                cancelled: true,
                                error_summary: Some(format!(
                                    "child scope {} shutdown failed: {err}",
                                    child.lease_id()
                                )),
                            },
                        )
                    };
                    self.node.hub.emit(ev);
                }
            }
            let (child_id, child_urn, child_rec, final_phase) = {
                let cst = child
                    .node
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    cst.lease.lease_id.clone(),
                    cst.lease.scope_urn.clone(),
                    cst.lease.cancel_record.clone(),
                    cst.lease.phase,
                )
            };
            let clean = child_shutdown_ok
                && (child_rec.is_none()
                    || matches!(
                        child_rec.as_ref().map(|r| &r.effective_cause),
                        Some(CancelCause::Shutdown(_))
                    ));
            child_outcomes.push(ChildOutcome {
                child_lease_id: child_id.clone(),
                scope_urn: child_urn,
                final_phase,
                cancel_record: child_rec,
                completed_cleanly: clean,
            });
            let mut st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.lease.record_child_closed(&child_id);
        }

        let (cancel_record, released_rev) = {
            let st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rec = st.lease.cancel_record.clone().unwrap_or_else(|| {
                CancelRecord::new(
                    CancelCause::Shutdown(ShutdownPhase::Finalize),
                    CancelLevel::Soft,
                )
            });
            let mut rev = st.lease.granted_dependencies.clone();
            rev.reverse();
            (rec, rev)
        };

        // Phase 5: Finalize (detached EvidenceLease guarantees ShutdownReceipt even after Abort).
        let ev = self.evidence_lease(Duration::from_millis(plan.finalize_ms))?;
        let signed_receipt =
            ev.emit_shutdown(cancel_record, child_outcomes, released_rev.clone())?;

        // Phase 6: Release dependencies in reverse topological order and transition to Closed.
        for (idx, dep) in released_rev.iter().enumerate() {
            release_dep(dep);
            let rel_ev = {
                let st = self
                    .node
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                build_obs_event(
                    &st.lease,
                    u64::try_from(self.deadline_remaining().as_millis()).unwrap_or(u64::MAX),
                    TruthChannel::Execution,
                    Some("I11-I12"),
                    ScopeEventKind::DependencyReleased {
                        dep_id: dep.clone(),
                        reverse_order_index: idx,
                    },
                )
            };
            self.node.hub.emit(rel_ev);
        }
        let (my_id, close_ev, close_mismatch_ev) = {
            let mut st = self
                .node
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let closed_released_rev = st.lease.complete_close(&plan)?;
            self.node.cv.notify_all();
            let rem_ms = u64::try_from(self.deadline_remaining().as_millis()).unwrap_or(u64::MAX);
            let mismatch_ev = (closed_released_rev != released_rev).then(|| {
                build_obs_event(
                    &st.lease,
                    rem_ms,
                    TruthChannel::Decision,
                    Some("I11-I12"),
                    ScopeEventKind::ActionExecuted {
                        operation_digest_sha384: sha384_hex(
                            b"scope.shutdown.release_order_mismatch",
                        ),
                        status_ok: false,
                        duration_ms: 0,
                        cancelled: false,
                        error_summary: Some(format!(
                            "complete_close returned {} deps in release order, expected {}",
                            closed_released_rev.len(),
                            released_rev.len()
                        )),
                    },
                )
            });
            let ev = build_obs_event(
                &st.lease,
                rem_ms,
                TruthChannel::Execution,
                Some("I11"),
                ScopeEventKind::ShutdownPhaseEntered {
                    shutdown_phase: ShutdownPhase::Release,
                    active_tasks: st.active_tasks,
                    open_children: 0,
                },
            );
            (st.lease.lease_id.clone(), ev, mismatch_ev)
        };
        if let Some(mismatch_ev) = close_mismatch_ev {
            self.node.hub.emit(mismatch_ev);
        }
        self.node.hub.emit(close_ev);
        if let Some(parent) = &self.node.parent {
            let mut pst = parent
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pst.lease.record_child_closed(&my_id);
            parent.cv.notify_all();
        }
        Ok(signed_receipt)
    }

    fn wait_quiescent(&self, timeout: Duration) -> bool {
        let start = Instant::now();
        let mut st = self
            .node
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            let children_closed = st.children.iter().all(|c| {
                let cst = c
                    .node
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cst.active_tasks == 0
                    && matches!(cst.lease.phase, ScopePhase::Closed | ScopePhase::Draining)
            });
            if st.active_tasks == 0 && (st.children.is_empty() || children_closed) {
                return true;
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return false;
            }
            let (next_st, wait_res) = self
                .node
                .cv
                .wait_timeout(st, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st = next_st;
            if wait_res.timed_out() {
                return st.active_tasks == 0
                    && (st.children.is_empty()
                        || st.children.iter().all(|c| {
                            let cst = c
                                .node
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            cst.active_tasks == 0
                        }));
            }
        }
    }
}

struct FallbackInitCtx<'a> {
    lease_id: &'a str,
    scope_urn: &'a str,
    traceparent: String,
    failed_phase: ScopePhase,
    reason: &'a str,
    cause: CancelCause,
    released_dependencies_reverse: Vec<String>,
}

fn emit_fallback_init_failed(
    ctx: FallbackInitCtx<'_>,
    signer: &MlDsa87Signer,
    recorder: &Mutex<MerkleFlightRecorder>,
) -> Result<SignedScopeReceipt, Box<(DomainError, SignedScopeReceipt)>> {
    let mut inner = InitFailedReceipt {
        scope_urn: ctx.scope_urn.to_string(),
        lease_id: ctx.lease_id.to_string(),
        failed_phase: ctx.failed_phase,
        reason: ctx.reason.to_string(),
        cause: ctx.cause,
        released_dependencies_reverse: ctx.released_dependencies_reverse,
        traceparent: ctx.traceparent,
        emitted_at_unix_ms: now_unix_ms(),
        receipt_sha384: String::new(),
        state_vector: libdagger_domain::StateVector {
            presence: libdagger_domain::Presence::Present,
            valence: libdagger_domain::Valence::Negative,
            coherence: libdagger_domain::Coherence::Decoherent,
            evidence_status: libdagger_domain::EvidenceStatus::Verified,
            lifecycle: libdagger_domain::LifecycleState::Draft,
            epoch: now_unix_s(),
            anti_relations: Vec::new(),
        },
    };
    inner.receipt_sha384 = inner.canonical_digest_sha384();
    let msg = format!(
        "init_failed|{}|{}|{}",
        inner.scope_urn, inner.lease_id, inner.receipt_sha384
    );
    let sig = match signer.sign_with_context(msg.as_bytes(), SCOPE_RECEIPT_CONTEXT) {
        Ok(s) => s,
        Err(sig_err) => {
            let root = recorder
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .root_hex();
            let unsigned = SignedScopeReceipt {
                receipt_kind: "init_failed".to_string(),
                scope_urn: inner.scope_urn.clone(),
                lease_id: inner.lease_id.clone(),
                receipt_sha384: inner.receipt_sha384.clone(),
                merkle_leaf_index: 0,
                merkle_root_sha384: root,
                algorithm: "ML-DSA-87-SIGN-FAILED".to_string(),
                verifying_key_hex: signer.verifying_key_hex(),
                signature_hex: String::new(),
                payload: ScopeReceiptPayload::InitFailed(inner),
            };
            return Err(Box::new((sig_err, unsigned)));
        }
    };
    let sig_hex = hex::encode(&sig);
    let leaf_bytes = format!("{msg}|{sig_hex}").into_bytes();
    let (merkle_leaf_index, merkle_root_sha384) = {
        let mut rec = recorder
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (idx, root) = rec.append(&leaf_bytes);
        (idx as u64, root)
    };
    Ok(SignedScopeReceipt {
        receipt_kind: "init_failed".to_string(),
        scope_urn: inner.scope_urn.clone(),
        lease_id: inner.lease_id.clone(),
        receipt_sha384: inner.receipt_sha384.clone(),
        merkle_leaf_index,
        merkle_root_sha384,
        algorithm: "ML-DSA-87".to_string(),
        verifying_key_hex: signer.verifying_key_hex(),
        signature_hex: sig_hex,
        payload: ScopeReceiptPayload::InitFailed(inner),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::LoopbackSessionClient;
    use libdagger_domain::{
        CacheTrustTier, CapabilityLease, DependencyGrant, LeaseKind, ScopeBudget, TraceContext,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn test_signer() -> Arc<MlDsa87Signer> {
        Arc::new(MlDsa87Signer::from_seed([0x5a; 32]))
    }

    fn test_recorder() -> Arc<Mutex<MerkleFlightRecorder>> {
        Arc::new(Mutex::new(MerkleFlightRecorder::new()))
    }

    fn test_cfg(id: &str) -> ScopeLeaseConfig {
        let now_s = now_unix_s();
        ScopeLeaseConfig {
            lease_id: id.to_string(),
            scope_urn: format!("urn:ckx:scope:{id}"),
            kind: LeaseKind::Context,
            authority: CapabilityLease {
                lease_id: format!("cap-{id}"),
                issuer_spiffe_id: "spiffe://ckodex.internal/ci/protected/issuer".to_string(),
                subject_spiffe_id: "spiffe://ckodex.internal/ci/protected/runner".to_string(),
                allowed_pool: CacheTrustTier::ProtectedRw,
                allowed_secret_schemes: vec!["vault://".to_string(), "env://".to_string()],
                allow_network: true,
                allowed_mounts: vec!["/workspace/".to_string()],
                issued_at_unix_s: now_s.saturating_sub(10),
                expires_at_unix_s: now_s + 3_600,
                parent_lease_sha384: None,
            },
            deadline_remaining_ms: 30_000,
            evidence_deadline_ms: 2_000,
            heartbeat_interval_ms: 100,
            revocable_by: vec!["spiffe://ckodex.internal/gate".to_string()],
            budget: ScopeBudget {
                steps: 50,
                wall_ms: 30_000,
                checkpoints: 20,
                branches: 4,
                output_bytes: 1_048_576,
                cpu_millicores: 2_000,
                memory_mib: 2_048,
            },
            trace: TraceContext::new_root(id),
            now_unix_ms: now_unix_ms(),
        }
    }

    fn test_boot_inputs(
        deps: Vec<DependencyGrant>,
        last: Option<ShutdownReceipt>,
        reset: Option<ResetEvidence>,
    ) -> BootInputs {
        BootInputs {
            capability_lock_digest: "lock-v1".to_string(),
            expected_capability_lock_digest: "lock-v1".to_string(),
            policy_bundle_hash: "pol-v1".to_string(),
            expected_policy_bundle_hash: "pol-v1".to_string(),
            last_shutdown_receipt: last,
            reset_evidence: reset,
            init_deadline_ms: 5_000,
            dependencies: deps,
        }
    }

    fn test_child_att(id: &str) -> ScopeAttenuation {
        let now_s = now_unix_s();
        ScopeAttenuation {
            child_lease_id: id.to_string(),
            child_scope_urn: format!("urn:ckx:scope:{id}"),
            kind: LeaseKind::Capability,
            authority: CapabilityLease {
                lease_id: format!("cap-{id}"),
                issuer_spiffe_id: "spiffe://ckodex.internal/ci/protected/issuer".to_string(),
                subject_spiffe_id: "spiffe://ckodex.internal/ci/protected/runner".to_string(),
                allowed_pool: CacheTrustTier::IsolatedPrRo,
                allowed_secret_schemes: vec!["vault://".to_string()],
                allow_network: false,
                allowed_mounts: vec!["/workspace/sub".to_string()],
                issued_at_unix_s: now_s.saturating_sub(5),
                expires_at_unix_s: now_s + 1_800,
                parent_lease_sha384: None,
            },
            requested_deadline_ms: 10_000,
            budget: ScopeBudget {
                steps: 10,
                wall_ms: 5_000,
                checkpoints: 5,
                branches: 1,
                output_bytes: 65_536,
                cpu_millicores: 500,
                memory_mib: 512,
            },
            evidence_deadline_ms: 1_500,
            revocable_by: vec!["spiffe://ckodex.internal/gate".to_string()],
        }
    }

    #[test]
    fn signed_wire_token_roundtrip_and_tamper_rejection() {
        let signer = test_signer();
        let rec = test_recorder();
        let (scope, ready) = LiveScope::boot(
            test_cfg("wire-1"),
            test_boot_inputs(Vec::new(), None, None),
            None,
            |_, _| Ok(()),
            |_| {},
            Arc::clone(&signer),
            Arc::clone(&rec),
        )
        .unwrap();
        ready.verify().unwrap();

        let tok = scope.signed_wire_token().unwrap();
        let b64 = tok.encode_wire_header().unwrap();
        let decoded = SignedScopeLeaseToken::decode_wire_header(&b64).unwrap();
        assert_eq!(decoded.lease_id, "wire-1");
        assert!(decoded.deadline_remaining_ms > 0);

        let mut bad_alg = tok.clone();
        bad_alg.algorithm = "RSA-2048".to_string();
        assert!(matches!(
            bad_alg.verify(),
            Err(DomainError::CryptoPolicyViolation(_))
        ));

        let mut tampered = tok;
        tampered.deadline_remaining_ms += 999_999;
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn boot_mid_failure_rolls_back_deps_reverse_and_emits_init_failed_receipt() {
        let signer = test_signer();
        let rec = test_recorder();
        let deps = vec![
            DependencyGrant {
                dep_id: "dep-1".to_string(),
                lease_id: "l1".to_string(),
                depends_on: Vec::new(),
                init_deadline_ms: 500,
            },
            DependencyGrant {
                dep_id: "dep-2".to_string(),
                lease_id: "l2".to_string(),
                depends_on: vec!["dep-1".to_string()],
                init_deadline_ms: 500,
            },
            DependencyGrant {
                dep_id: "dep-3".to_string(),
                lease_id: "l3".to_string(),
                depends_on: vec!["dep-2".to_string()],
                init_deadline_ms: 500,
            },
        ];
        let mut released = Vec::new();
        let res = LiveScope::boot(
            test_cfg("boot-fail"),
            test_boot_inputs(deps, None, None),
            None,
            |dep, _| {
                if dep == "dep-3" {
                    Err("offline".to_string())
                } else {
                    Ok(())
                }
            },
            |dep| released.push(dep.to_string()),
            signer,
            rec,
        );
        let (err, receipt) = match res {
            Ok(_) => panic!("expected boot failure"),
            Err(pair) => *pair,
        };
        assert!(matches!(err, ScopeError::DependencyFailed { .. }));
        assert_eq!(released, vec!["dep-2", "dep-1"]);
        receipt.verify().unwrap();
        let init_failed = receipt.as_init_failed().unwrap();
        assert_eq!(
            init_failed.released_dependencies_reverse,
            vec!["dep-2", "dep-1"]
        );
    }

    #[test]
    fn quarantine_history_gate_requires_signed_reset_evidence() {
        let signer = test_signer();
        let rec = test_recorder();
        let (scope, _) = LiveScope::boot(
            test_cfg("q-gate"),
            test_boot_inputs(Vec::new(), None, None),
            None,
            |_, _| Ok(()),
            |_| {},
            Arc::clone(&signer),
            Arc::clone(&rec),
        )
        .unwrap();
        scope.cancel(
            CancelCause::Quarantine {
                trigger: "sec-alert".to_string(),
            },
            CancelLevel::Hard,
        );
        let sd = scope
            .shutdown(ShutdownPlan::default_standard(), |_| {})
            .unwrap();
        sd.verify().unwrap();
        let sd_inner = sd.as_shutdown().unwrap().clone();

        // Reboot without reset evidence fails closed (I9)
        let denied = LiveScope::boot(
            test_cfg("q-gate"),
            test_boot_inputs(Vec::new(), Some(sd_inner.clone()), None),
            None,
            |_, _| Ok(()),
            |_| {},
            Arc::clone(&signer),
            Arc::clone(&rec),
        );
        assert!(matches!(
            denied,
            Err(ref b) if matches!(b.as_ref(), (ScopeError::QuarantineResetRequired { .. }, _))
        ));

        // Reboot with ML-DSA-87 signed ResetEvidence succeeds
        let reset = ResetEvidence::new(
            "urn:ckx:scope:q-gate",
            &sd_inner.receipt_sha384,
            "human:secops",
            "cleared after incident review",
            now_unix_ms(),
        )
        .unwrap();
        let signed_reset = SignedResetEvidence::sign(&signer, reset.clone()).unwrap();
        let (rebooted, ready) = LiveScope::boot(
            test_cfg("q-gate"),
            test_boot_inputs(Vec::new(), Some(sd_inner), Some(reset)),
            Some(&signed_reset),
            |_, _| Ok(()),
            |_| {},
            signer,
            rec,
        )
        .unwrap();
        ready.verify().unwrap();
        assert_eq!(rebooted.phase(), ScopePhase::Serving);
    }

    #[test]
    fn tree_cancellation_heartbeat_and_straggler_shutdown_emit_merkle_receipt() {
        let signer = test_signer();
        let rec = test_recorder();
        let (parent, _) = LiveScope::boot(
            test_cfg("tree-root"),
            test_boot_inputs(Vec::new(), None, None),
            None,
            |_, _| Ok(()),
            |_| {},
            Arc::clone(&signer),
            Arc::clone(&rec),
        )
        .unwrap();
        let child = parent.derive(test_child_att("child-1")).unwrap();

        let hook_fired = Arc::new(AtomicBool::new(false));
        let hf = Arc::clone(&hook_fired);
        child.on_cancel(Box::new(move |_| {
            hf.store(true, Ordering::SeqCst);
        }));

        // 4 missed heartbeats trip hard cancel on child
        assert!(child.record_heartbeat(false, false).is_none());
        assert!(child.record_heartbeat(false, false).is_none());
        assert!(child.record_heartbeat(false, false).is_none());
        assert!(child.record_heartbeat(false, false).is_some());
        assert!(child.is_cancelled());
        assert!(hook_fired.load(Ordering::SeqCst));

        // Guarded cancel hook unregisters cleanly on drop without firing
        let guarded_fired = Arc::new(AtomicBool::new(false));
        let gf = Arc::clone(&guarded_fired);
        let guard = parent.on_cancel_guarded(Box::new(move |_| {
            gf.store(true, Ordering::SeqCst);
        }));
        drop(guard);

        // Fast-path shutdown succeeds and anchors signed ShutdownReceipt in Merkle tree
        let sd = parent
            .shutdown(
                ShutdownPlan {
                    shutdown_deadline_ms: 1_000,
                    settle_ms: 100,
                    cancel_ms: 100,
                    abort_ms: 100,
                    finalize_ms: 500,
                    release_ms: 100,
                },
                |_| {},
            )
            .unwrap();
        sd.verify().unwrap();
        assert_eq!(parent.phase(), ScopePhase::Closed);
        assert_eq!(child.phase(), ScopePhase::Closed);
        assert_eq!(sd.as_shutdown().unwrap().child_outcomes.len(), 1);
        assert!(!guarded_fired.load(Ordering::SeqCst));
        assert!(rec.lock().unwrap().len() >= 2);
    }

    #[test]
    fn loopback_scoped_request_propagates_headers_and_traceparent() {
        let signer = test_signer();
        let rec = test_recorder();
        let (root, _) = LiveScope::boot(
            test_cfg("wire-http"),
            test_boot_inputs(Vec::new(), None, None),
            None,
            |_, _| Ok(()),
            |_| {},
            signer,
            rec,
        )
        .unwrap();
        let child = root.derive(test_child_att("http-child")).unwrap();
        let hdrs = child.wire_headers().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_tp = hdrs.traceparent.clone();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut raw_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = sock.read(&mut tmp).unwrap();
                if n == 0 {
                    break raw_buf.len();
                }
                raw_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&raw_buf[..header_end]).into_owned();
            let cl = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                .and_then(|l| l.split_once(':'))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while raw_buf.len().saturating_sub(header_end) < cl {
                let n = sock.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                raw_buf.extend_from_slice(&tmp[..n]);
            }
            let raw = String::from_utf8_lossy(&raw_buf);
            assert!(raw.contains(&format!("traceparent: {expected_tp}\r\n")));
            assert!(raw.contains("x-ckx-lease-id: http-child\r\n"));
            assert!(raw.contains("x-ckx-lease-deadline-ms: "));
            assert!(raw.contains("x-ckx-lease-token: "));
            let body = r#"{"data":{"scoped":"ok"}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 256];
            let _ = sock.read(&mut drain);
        });

        let client =
            LoopbackSessionClient::from_http_uri(&format!("http://{addr}/query"), "tok").unwrap();
        let resp = client
            .execute_graphql_scoped("{scoped}", &hdrs, None)
            .unwrap();
        assert_eq!(resp, r#"{"data":{"scoped":"ok"}}"#);
        srv.join().unwrap();
    }

    #[test]
    fn four_channel_observability_tap_replay_snapshot_and_otlp_export() {
        struct CollectObserver(Mutex<Vec<ScopeObservabilityEvent>>);
        impl ScopeObserver for CollectObserver {
            fn on_scope_event(&self, event: &ScopeObservabilityEvent) {
                self.0.lock().unwrap().push(event.clone());
            }
        }

        let live_obs = Arc::new(CollectObserver(Mutex::new(Vec::new())));
        let signer = test_signer();
        let rec = test_recorder();
        let (root, _) = LiveScope::boot_observed(
            test_cfg("obs-root"),
            test_boot_inputs(Vec::new(), None, None),
            None,
            |_, _| Ok(()),
            |_| {},
            BootHooks {
                initial_observer: Some(Arc::clone(&live_obs) as Arc<dyn ScopeObserver>),
                signer,
                recorder: rec,
            },
        )
        .unwrap();

        let child = root.derive(test_child_att("obs-child")).unwrap();
        let _ = child.record_heartbeat(true, false);
        child.record_action_event(&sha384_hex(b"{version}"), true, 12, false, None);
        root.cancel(CancelCause::Deadline, CancelLevel::Soft);
        root.cancel(
            CancelCause::Quarantine {
                trigger: "obs-quarantine".to_string(),
            },
            CancelLevel::Hard,
        );
        let _ = root
            .shutdown(ShutdownPlan::default_standard(), |_| {})
            .unwrap();

        let replay_obs = Arc::new(CollectObserver(Mutex::new(Vec::new())));
        let _handle = root.tap_with_replay(Arc::clone(&replay_obs) as Arc<dyn ScopeObserver>);

        let seen = live_obs.0.lock().unwrap();
        let replayed = replay_obs.0.lock().unwrap();
        assert_eq!(seen.len(), replayed.len());
        assert!(seen.iter().any(|e| e.channel == TruthChannel::Telemetry));
        assert!(seen.iter().any(|e| e.channel == TruthChannel::Execution));
        assert!(seen.iter().any(|e| e.channel == TruthChannel::Decision));
        assert!(seen.iter().any(|e| e.channel == TruthChannel::Evidence));

        let snap = root.snapshot();
        assert_eq!(snap.phase, ScopePhase::Closed);
        assert_eq!(snap.children.len(), 1);
        assert_eq!(snap.children[0].lease_id, "obs-child");

        let meta = TraceExportMeta {
            run_id: "obs-adapter-run".to_string(),
            workspace: "dagger-stack".to_string(),
            policy_epoch: "epoch-2026-04".to_string(),
            trust_epoch: "trust-2026-04".to_string(),
        };
        let trace_snap = root.export_trace_snapshot(&meta);
        assert!(libdagger_domain::analyze_trace_critical_path(&trace_snap).is_ok());

        let otlp = root.export_otlp_json(&meta);
        assert!(otlp["evidence_merkle_root_sha384"].as_str().unwrap().len() == 96);
        assert!(
            otlp["resourceSpans"][0]["scopeSpans"][0]["spans"]
                .as_array()
                .unwrap()
                .len()
                >= 5
        );
    }

    #[test]
    fn remote_quarantine_heartbeat_preserves_first_cause() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut tmp = [0u8; 2048];
            let header_end = loop {
                match sock.read(&mut tmp) {
                    Ok(0) | Err(_) => break raw.len(),
                    Ok(k) => {
                        raw.extend_from_slice(&tmp[..k]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    }
                }
            };
            let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            let cl = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                .and_then(|l| l.split_once(':'))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while raw.len().saturating_sub(header_end) < cl {
                match sock.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => raw.extend_from_slice(&tmp[..k]),
                }
            }
            let body = r#"{"alive":false,"revoked":true,"quarantined":true,"effective_cause":"bad-digest","revoked_by":"secops"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 256];
            let _ = sock.read(&mut drain);
        });

        let signer = test_signer();
        let rec = test_recorder();
        let (scope, _) = LiveScope::boot(
            test_cfg("hb-quarantine"),
            test_boot_inputs(Vec::new(), None, None),
            None,
            |_, _| Ok(()),
            |_| {},
            signer,
            rec,
        )
        .unwrap();

        let alive = scope.poll_gate_heartbeat(&addr.to_string()).unwrap();
        assert!(!alive);
        let cancel_rec = scope.cancel_record().unwrap();
        assert!(matches!(
            cancel_rec.first_cause,
            CancelCause::Quarantine { .. }
        ));
        assert!(matches!(
            cancel_rec.effective_cause,
            CancelCause::Quarantine { .. }
        ));
        srv.join().unwrap();
    }

    #[test]
    fn build_obs_event_truncates_oversized_action_error_summary() {
        let lease = ScopeLease::new_root(test_cfg("obs-trunc"), now_unix_s()).unwrap();
        let long_ascii = "x".repeat(MAX_ERROR_SUMMARY_BYTES + 128);
        let ev_ascii = build_obs_event(
            &lease,
            100,
            TruthChannel::Decision,
            Some("I11-I12"),
            ScopeEventKind::ActionExecuted {
                operation_digest_sha384: sha384_hex(b"scope.shutdown.test"),
                status_ok: false,
                duration_ms: 1,
                cancelled: true,
                error_summary: Some(long_ascii),
            },
        );
        match ev_ascii.event {
            ScopeEventKind::ActionExecuted {
                error_summary: Some(summary),
                ..
            } => {
                assert_eq!(summary.len(), MAX_ERROR_SUMMARY_BYTES);
            }
            other => panic!("unexpected event variant: {other:?}"),
        }

        // Multi-byte UTF-8 boundary check: 4-byte emoji repeated so byte 256 falls inside a codepoint.
        let long_utf8 = format!("a{}", "🚀".repeat(80));
        assert!(long_utf8.len() > MAX_ERROR_SUMMARY_BYTES);
        let expected_prefix = long_utf8[..253].to_string();
        let ev_utf8 = build_obs_event(
            &lease,
            100,
            TruthChannel::Decision,
            Some("I11"),
            ScopeEventKind::ActionExecuted {
                operation_digest_sha384: sha384_hex(b"scope.shutdown.test.utf8"),
                status_ok: false,
                duration_ms: 1,
                cancelled: true,
                error_summary: Some(long_utf8),
            },
        );
        match ev_utf8.event {
            ScopeEventKind::ActionExecuted {
                error_summary: Some(summary),
                ..
            } => {
                assert_eq!(summary.len(), 253);
                assert_eq!(summary, expected_prefix);
                assert!(summary.is_char_boundary(summary.len()));
            }
            other => panic!("unexpected event variant: {other:?}"),
        }
    }
}
