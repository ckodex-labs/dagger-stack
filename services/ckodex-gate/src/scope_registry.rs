#![forbid(unsafe_code)]
//! Bounded cross-process **Leased Scope** registry for `ckodex-gate`.
//!
//! Coordinates:
//! - `POST /v1/scope/register`: register a scope tree node (enforces I9 Quarantine History Gate)
//! - `POST /v1/scope/heartbeat`: pull-based liveness & ancestor-chain revocation check (I5)
//! - `POST /v1/scope/revoke`: authorized revocation / quarantine cascading to descendants (I6)
//! - `POST /v1/scope/reset`: human/secops-only `ML-DSA-87` `ResetEvidence` issuance (I9)
//! - `GET /v1/scope/status` & `GET /v1/scope/status/<lease_id>`: live tree status introspection

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use libdagger_adapters::{MlDsa87Signer, RESET_EVIDENCE_CONTEXT, SignedResetEvidence};
use libdagger_domain::{ResetEvidence, sha384_hex};
use serde::{Deserialize, Serialize};

use crate::{GATE_SCOPE_EVENT_CONTEXT, GateFlightRecorder};

/// Bounded registry ceiling (CKODEX §31).
pub const MAX_REGISTERED_SCOPES: usize = 2_048;

/// Maximum ancestor traversal depth for cycle protection.
const MAX_ANCESTOR_DEPTH: usize = 64;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn cause_severity(kind: &str) -> u8 {
    match kind {
        "deadline" => 1,
        "parent_cancelled" => 2,
        "shutdown" => 3,
        "budget_exhausted" => 4,
        "drift" => 5,
        "revoked" => 6,
        "quarantine" => 7,
        _ => 0,
    }
}

fn format_cause(kind: &str, detail: &str) -> String {
    if kind == "deadline" || detail.is_empty() {
        kind.to_string()
    } else {
        format!("{kind}:{detail}")
    }
}

fn is_human_or_secops(actor: &str) -> bool {
    actor.starts_with("human:") || actor.starts_with("spiffe://ckodex.internal/secops/")
}

/// Wire representation of `ML-DSA-87` signed [`ResetEvidence`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedResetEvidenceDto {
    pub scope_urn: String,
    pub quarantined_receipt_sha384: String,
    pub approved_by_actor: String,
    pub reason: String,
    pub issued_at_unix_ms: u64,
    pub reset_sha384: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl SignedResetEvidenceDto {
    fn from_signed(s: &SignedResetEvidence) -> Self {
        Self {
            scope_urn: s.evidence.scope_urn.clone(),
            quarantined_receipt_sha384: s.evidence.quarantined_receipt_sha384.clone(),
            approved_by_actor: s.evidence.approved_by_actor.clone(),
            reason: s.evidence.reason.clone(),
            issued_at_unix_ms: s.evidence.issued_at_unix_ms,
            reset_sha384: s.evidence.reset_sha384.clone(),
            algorithm: s.algorithm.clone(),
            verifying_key_hex: s.verifying_key_hex.clone(),
            signature_hex: s.signature_hex.clone(),
        }
    }

    pub fn verify_for(
        &self,
        expected_scope_urn: &str,
        expected_q_sha: &str,
        authorized_reset_keys: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        if self.algorithm != "ML-DSA-87" {
            return Err(format!(
                "reset evidence algorithm must be ML-DSA-87, got '{}'",
                self.algorithm
            ));
        }
        if !is_human_or_secops(&self.approved_by_actor) {
            return Err("reset evidence actor must be human:* or secops/*".to_string());
        }
        if self.scope_urn != expected_scope_urn {
            return Err(format!(
                "reset scope '{}' != '{expected_scope_urn}'",
                self.scope_urn
            ));
        }
        if self.quarantined_receipt_sha384 != expected_q_sha {
            return Err(
                "reset evidence does not match active quarantine_receipt_sha384".to_string(),
            );
        }
        let recomputed = ResetEvidence {
            scope_urn: self.scope_urn.clone(),
            quarantined_receipt_sha384: self.quarantined_receipt_sha384.clone(),
            approved_by_actor: self.approved_by_actor.clone(),
            reason: self.reason.clone(),
            issued_at_unix_ms: self.issued_at_unix_ms,
            reset_sha384: self.reset_sha384.clone(),
        }
        .canonical_digest_sha384();
        if recomputed != self.reset_sha384 {
            return Err("reset_sha384 digest tampered".to_string());
        }
        let pk = hex::decode(&self.verifying_key_hex)
            .map_err(|e| format!("bad reset verifying_key_hex: {e}"))?;
        let pk_sha384 = sha384_hex(&pk);
        let pinned = authorized_reset_keys
            .get(&self.approved_by_actor)
            .is_some_and(|exp| exp.eq_ignore_ascii_case(&pk_sha384));
        if !pinned {
            return Err(format!(
                "reset signer key sha384:{pk_sha384} is not pinned in resetAuthorities for actor '{}'",
                self.approved_by_actor
            ));
        }
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| format!("bad reset signature_hex: {e}"))?;
        let payload = format!(
            "reset|{}|{}|{}",
            self.scope_urn, self.quarantined_receipt_sha384, self.reset_sha384
        );
        MlDsa87Signer::verify_with_context(&pk, payload.as_bytes(), RESET_EVIDENCE_CONTEXT, &sig)
            .map_err(|e| e.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRegisterRequest {
    pub lease_id: String,
    #[serde(default)]
    pub parent_lease_id: Option<String>,
    pub scope_urn: String,
    pub subject_spiffe_id: String,
    #[serde(default)]
    pub revocable_by: Vec<String>,
    #[serde(default)]
    pub heartbeat_interval_ms: u64,
    #[serde(default)]
    pub deadline_remaining_ms: u64,
    #[serde(default)]
    pub traceparent: String,
    #[serde(default)]
    pub reset_evidence: Option<SignedResetEvidenceDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRegisterResponse {
    pub admitted: bool,
    pub lease_id: String,
    pub scope_urn: String,
    pub state: String,
    #[serde(default)]
    pub error: Option<String>,
    pub merkle_leaf_index: usize,
    pub merkle_root_sha384: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeHeartbeatRequest {
    pub lease_id: String,
    #[serde(default)]
    pub now_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeHeartbeatResponse {
    pub lease_id: String,
    pub alive: bool,
    pub revoked: bool,
    pub quarantined: bool,
    #[serde(default)]
    pub effective_cause: Option<String>,
    #[serde(default)]
    pub revoked_by: Option<String>,
    pub remaining_ms: u64,
    pub merkle_root_sha384: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRevokeRequest {
    pub lease_id: String,
    pub actor_spiffe_id: String,
    pub cause_kind: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub level: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRevokeResponse {
    pub revoked: bool,
    pub lease_id: String,
    pub scope_urn: String,
    pub cascaded_descendants: Vec<String>,
    #[serde(default)]
    pub first_cause: Option<String>,
    #[serde(default)]
    pub effective_cause: Option<String>,
    pub quarantined: bool,
    #[serde(default)]
    pub quarantine_receipt_sha384: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridge_notified_cell_ids: Vec<String>,
    pub merkle_leaf_index: usize,
    pub merkle_root_sha384: String,
    pub algorithm: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeResetRequest {
    pub scope_urn: String,
    pub quarantined_receipt_sha384: String,
    pub approved_by_actor: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeResetResponse {
    pub cleared: bool,
    #[serde(default)]
    pub reset_evidence: Option<SignedResetEvidenceDto>,
    #[serde(default)]
    pub error: Option<String>,
    pub merkle_leaf_index: usize,
    pub merkle_root_sha384: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeStatusSummary {
    pub lease_id: String,
    pub parent_lease_id: Option<String>,
    pub scope_urn: String,
    pub subject_spiffe_id: String,
    pub traceparent: String,
    pub deadline_remaining_ms: u64,
    pub last_heartbeat_unix_ms: u64,
    pub revoked: bool,
    pub quarantined: bool,
    pub first_cause: Option<String>,
    pub effective_cause: Option<String>,
    pub revoked_by: Option<String>,
    pub quarantine_receipt_sha384: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeStatusListResponse {
    pub count: usize,
    pub merkle_root_sha384: String,
    pub quarantined_urns: BTreeMap<String, String>,
    pub scopes: Vec<ScopeStatusSummary>,
}

#[derive(Debug, Clone)]
pub struct RegisteredScopeRecord {
    pub lease_id: String,
    pub parent_lease_id: Option<String>,
    pub scope_urn: String,
    pub subject_spiffe_id: String,
    pub revocable_by: Vec<String>,
    pub heartbeat_interval_ms: u64,
    pub deadline_remaining_ms: u64,
    pub traceparent: String,
    pub registered_at_unix_ms: u64,
    pub last_heartbeat_unix_ms: u64,
    pub revoked: bool,
    pub quarantined: bool,
    pub first_cause: Option<String>,
    pub effective_cause: Option<String>,
    pub effective_severity: u8,
    pub cancel_level: Option<String>,
    pub revoked_by: Option<String>,
    pub quarantine_receipt_sha384: Option<String>,
}

impl RegisteredScopeRecord {
    fn to_summary(&self) -> ScopeStatusSummary {
        ScopeStatusSummary {
            lease_id: self.lease_id.clone(),
            parent_lease_id: self.parent_lease_id.clone(),
            scope_urn: self.scope_urn.clone(),
            subject_spiffe_id: self.subject_spiffe_id.clone(),
            traceparent: self.traceparent.clone(),
            deadline_remaining_ms: self.deadline_remaining_ms,
            last_heartbeat_unix_ms: self.last_heartbeat_unix_ms,
            revoked: self.revoked,
            quarantined: self.quarantined,
            first_cause: self.first_cause.clone(),
            effective_cause: self.effective_cause.clone(),
            revoked_by: self.revoked_by.clone(),
            quarantine_receipt_sha384: self.quarantine_receipt_sha384.clone(),
        }
    }

    fn apply_cause(&mut self, cause_kind: &str, detail: &str, level: &str, by: &str) {
        let formatted = format_cause(cause_kind, detail);
        let sev = cause_severity(cause_kind);
        self.revoked = true;
        if self.first_cause.is_none() {
            self.first_cause = Some(formatted.clone());
        }
        if sev > self.effective_severity {
            self.effective_severity = sev;
            self.effective_cause = Some(formatted);
        }
        if cause_kind == "quarantine" {
            self.quarantined = true;
        }
        if level == "hard" || self.cancel_level.is_none() {
            self.cancel_level = Some(level.to_string());
        }
        if self.revoked_by.is_none() || cause_kind == "quarantine" {
            self.revoked_by = Some(by.to_string());
        }
    }
}

fn sign_scope_msg(signer: &MlDsa87Signer, payload: &str) -> String {
    signer
        .sign_with_context(payload.as_bytes(), GATE_SCOPE_EVENT_CONTEXT)
        .map(hex::encode)
        .unwrap_or_default()
}

/// Thread-safe registry of live cross-process Leased Scopes backed by `GateFlightRecorder`.
#[derive(Default)]
pub struct ScopeRegistry {
    scopes: BTreeMap<String, RegisteredScopeRecord>,
    quarantined_urns: BTreeMap<String, String>,
    authorized_reset_keys: BTreeMap<String, String>,
}

impl ScopeRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_authorized_reset_keys(mut self, keys: BTreeMap<String, String>) -> Self {
        self.authorized_reset_keys = keys;
        self
    }

    pub fn authorize_reset_key(&mut self, actor: impl Into<String>, vk_sha384: impl Into<String>) {
        self.authorized_reset_keys
            .insert(actor.into(), vk_sha384.into().to_ascii_lowercase());
    }

    fn has_ancestor(&self, lease_id: &str, target_ancestor: &str) -> bool {
        let mut cur = self
            .scopes
            .get(lease_id)
            .and_then(|r| r.parent_lease_id.as_deref());
        for _ in 0..MAX_ANCESTOR_DEPTH {
            let Some(pid) = cur else {
                return false;
            };
            if pid == target_ancestor {
                return true;
            }
            cur = self
                .scopes
                .get(pid)
                .and_then(|r| r.parent_lease_id.as_deref());
        }
        false
    }

    /// Checks whether `lease_id` or any ancestor is revoked or quarantined.
    pub fn check_scope_active(&self, lease_id: &str) -> Result<(), (bool, String)> {
        let mut cur: Option<&str> = Some(lease_id);
        for _ in 0..MAX_ANCESTOR_DEPTH {
            let Some(id) = cur else {
                return Ok(());
            };
            let Some(rec) = self.scopes.get(id) else {
                return Err((
                    false,
                    format!("unknown or unregistered leased scope '{id}'"),
                ));
            };
            if rec.quarantined {
                let reason = rec
                    .effective_cause
                    .clone()
                    .unwrap_or_else(|| "quarantine".to_string());
                return Err((true, reason));
            }
            if rec.revoked {
                let reason = rec
                    .effective_cause
                    .clone()
                    .unwrap_or_else(|| "revoked".to_string());
                return Err((false, reason));
            }
            cur = rec.parent_lease_id.as_deref();
        }
        Ok(())
    }

    pub fn register(
        &mut self,
        req: &ScopeRegisterRequest,
        signer: &MlDsa87Signer,
        recorder: &mut GateFlightRecorder,
    ) -> (&'static str, ScopeRegisterResponse) {
        let now_ms = now_unix_ms();
        let deny = |rec: &mut GateFlightRecorder, msg: String| {
            let payload = format!(
                "scope.register.deny|{}|{}|{msg}",
                req.lease_id, req.scope_urn
            );
            let (idx, root) = rec.record_raw_leaf(payload.as_bytes());
            let sig = sign_scope_msg(signer, &payload);
            (
                "403 Forbidden",
                ScopeRegisterResponse {
                    admitted: false,
                    lease_id: req.lease_id.clone(),
                    scope_urn: req.scope_urn.clone(),
                    state: "DENIED".to_string(),
                    error: Some(msg),
                    merkle_leaf_index: idx,
                    merkle_root_sha384: root,
                    algorithm: "ML-DSA-87".to_string(),
                    verifying_key_hex: signer.verifying_key_hex(),
                    signature_hex: sig,
                },
            )
        };

        if req.lease_id.trim().is_empty() || req.scope_urn.trim().is_empty() {
            return deny(
                recorder,
                "lease_id and scope_urn must be non-empty".to_string(),
            );
        }
        if !req
            .subject_spiffe_id
            .starts_with("spiffe://ckodex.internal/")
        {
            return deny(
                recorder,
                "subject_spiffe_id must be under spiffe://ckodex.internal/".to_string(),
            );
        }
        if req.parent_lease_id.as_deref() == Some(req.lease_id.as_str()) {
            return deny(recorder, "scope cannot be its own parent".to_string());
        }
        if !self.scopes.contains_key(&req.lease_id) && self.scopes.len() >= MAX_REGISTERED_SCOPES {
            return deny(recorder, "scope registry capacity reached".to_string());
        }

        // I9: Quarantine History Gate on scope_urn.
        if let Some(q_sha) = self.quarantined_urns.get(&req.scope_urn).cloned() {
            let Some(reset_dto) = &req.reset_evidence else {
                return deny(
                    recorder,
                    format!(
                        "QUARANTINE_RESET_REQUIRED: scope '{}' requires signed reset evidence for {q_sha}",
                        req.scope_urn
                    ),
                );
            };
            if let Err(err) =
                reset_dto.verify_for(&req.scope_urn, &q_sha, &self.authorized_reset_keys)
            {
                return deny(recorder, format!("QUARANTINE_RESET_INVALID: {err}"));
            }
            self.quarantined_urns.remove(&req.scope_urn);
        }

        // Reject registration under a revoked or quarantined parent.
        if let Some(parent_id) = &req.parent_lease_id
            && let Err((is_q, reason)) = self.check_scope_active(parent_id)
        {
            let tag = if is_q { "QUARANTINED" } else { "REVOKED" };
            return deny(
                recorder,
                format!("parent scope '{parent_id}' is {tag}: {reason}"),
            );
        }

        let hb_ms = if req.heartbeat_interval_ms == 0 {
            500
        } else {
            req.heartbeat_interval_ms
        };
        let dl_ms = if req.deadline_remaining_ms == 0 {
            30_000
        } else {
            req.deadline_remaining_ms
        };

        self.scopes.insert(
            req.lease_id.clone(),
            RegisteredScopeRecord {
                lease_id: req.lease_id.clone(),
                parent_lease_id: req.parent_lease_id.clone(),
                scope_urn: req.scope_urn.clone(),
                subject_spiffe_id: req.subject_spiffe_id.clone(),
                revocable_by: req.revocable_by.clone(),
                heartbeat_interval_ms: hb_ms,
                deadline_remaining_ms: dl_ms,
                traceparent: req.traceparent.clone(),
                registered_at_unix_ms: now_ms,
                last_heartbeat_unix_ms: now_ms,
                revoked: false,
                quarantined: false,
                first_cause: None,
                effective_cause: None,
                effective_severity: 0,
                cancel_level: None,
                revoked_by: None,
                quarantine_receipt_sha384: None,
            },
        );

        let payload = format!(
            "scope.register.ok|{}|{}|parent={}|tp={}",
            req.lease_id,
            req.scope_urn,
            req.parent_lease_id.as_deref().unwrap_or("ROOT"),
            req.traceparent
        );
        let (idx, root) = recorder.record_raw_leaf(payload.as_bytes());
        let sig = sign_scope_msg(signer, &payload);
        (
            "200 OK",
            ScopeRegisterResponse {
                admitted: true,
                lease_id: req.lease_id.clone(),
                scope_urn: req.scope_urn.clone(),
                state: "ACTIVE".to_string(),
                error: None,
                merkle_leaf_index: idx,
                merkle_root_sha384: root,
                algorithm: "ML-DSA-87".to_string(),
                verifying_key_hex: signer.verifying_key_hex(),
                signature_hex: sig,
            },
        )
    }

    pub fn heartbeat(
        &mut self,
        req: &ScopeHeartbeatRequest,
        signer: &MlDsa87Signer,
        recorder: &GateFlightRecorder,
    ) -> (&'static str, ScopeHeartbeatResponse) {
        let now_ms = req.now_unix_ms.unwrap_or_else(now_unix_ms);
        let merkle_root = recorder.root_hex();
        if !self.scopes.contains_key(&req.lease_id) {
            let payload = format!("scope.hb.missing|{}|{now_ms}", req.lease_id);
            return (
                "404 Not Found",
                ScopeHeartbeatResponse {
                    lease_id: req.lease_id.clone(),
                    alive: false,
                    revoked: true,
                    quarantined: false,
                    effective_cause: Some("not_found".to_string()),
                    revoked_by: None,
                    remaining_ms: 0,
                    merkle_root_sha384: merkle_root,
                    algorithm: "ML-DSA-87".to_string(),
                    verifying_key_hex: signer.verifying_key_hex(),
                    signature_hex: sign_scope_msg(signer, &payload),
                },
            );
        }

        if let Err((is_q, reason)) = self.check_scope_active(&req.lease_id) {
            let revoked_by = self
                .scopes
                .get(&req.lease_id)
                .and_then(|r| r.revoked_by.clone());
            let payload = format!("scope.hb.revoked|{}|{is_q}|{reason}", req.lease_id);
            return (
                "200 OK",
                ScopeHeartbeatResponse {
                    lease_id: req.lease_id.clone(),
                    alive: false,
                    revoked: true,
                    quarantined: is_q,
                    effective_cause: Some(reason),
                    revoked_by,
                    remaining_ms: 0,
                    merkle_root_sha384: merkle_root,
                    algorithm: "ML-DSA-87".to_string(),
                    verifying_key_hex: signer.verifying_key_hex(),
                    signature_hex: sign_scope_msg(signer, &payload),
                },
            );
        }

        let Some(rec) = self.scopes.get_mut(&req.lease_id) else {
            let payload = format!("scope.hb.missing|{}|{now_ms}", req.lease_id);
            return (
                "404 Not Found",
                ScopeHeartbeatResponse {
                    lease_id: req.lease_id.clone(),
                    alive: false,
                    revoked: true,
                    quarantined: false,
                    effective_cause: Some("not_found".to_string()),
                    revoked_by: None,
                    remaining_ms: 0,
                    merkle_root_sha384: merkle_root,
                    algorithm: "ML-DSA-87".to_string(),
                    verifying_key_hex: signer.verifying_key_hex(),
                    signature_hex: sign_scope_msg(signer, &payload),
                },
            );
        };

        let elapsed = now_ms.saturating_sub(rec.registered_at_unix_ms);
        if elapsed >= rec.deadline_remaining_ms {
            rec.apply_cause("deadline", "", "hard", "gate-deadline");
            let payload = format!("scope.hb.expired|{}|{elapsed}", req.lease_id);
            return (
                "200 OK",
                ScopeHeartbeatResponse {
                    lease_id: req.lease_id.clone(),
                    alive: false,
                    revoked: true,
                    quarantined: rec.quarantined,
                    effective_cause: rec.effective_cause.clone(),
                    revoked_by: rec.revoked_by.clone(),
                    remaining_ms: 0,
                    merkle_root_sha384: merkle_root,
                    algorithm: "ML-DSA-87".to_string(),
                    verifying_key_hex: signer.verifying_key_hex(),
                    signature_hex: sign_scope_msg(signer, &payload),
                },
            );
        }

        rec.last_heartbeat_unix_ms = now_ms;
        let rem = rec.deadline_remaining_ms.saturating_sub(elapsed);
        let payload = format!("scope.hb.alive|{}|{rem}", req.lease_id);
        (
            "200 OK",
            ScopeHeartbeatResponse {
                lease_id: req.lease_id.clone(),
                alive: true,
                revoked: false,
                quarantined: false,
                effective_cause: None,
                revoked_by: None,
                remaining_ms: rem,
                merkle_root_sha384: merkle_root,
                algorithm: "ML-DSA-87".to_string(),
                verifying_key_hex: signer.verifying_key_hex(),
                signature_hex: sign_scope_msg(signer, &payload),
            },
        )
    }

    pub fn revoke(
        &mut self,
        req: &ScopeRevokeRequest,
        signer: &MlDsa87Signer,
        recorder: &mut GateFlightRecorder,
    ) -> (&'static str, ScopeRevokeResponse) {
        let now_ms = now_unix_ms();
        let deny = |rec: &mut GateFlightRecorder, status: &'static str, msg: String| {
            let payload = format!(
                "scope.revoke.deny|{}|{}|{msg}",
                req.lease_id, req.actor_spiffe_id
            );
            let (idx, root) = rec.record_raw_leaf(payload.as_bytes());
            (
                status,
                ScopeRevokeResponse {
                    revoked: false,
                    lease_id: req.lease_id.clone(),
                    scope_urn: String::new(),
                    cascaded_descendants: Vec::new(),
                    first_cause: None,
                    effective_cause: None,
                    quarantined: false,
                    quarantine_receipt_sha384: None,
                    error: Some(msg),
                    bridge_notified_cell_ids: Vec::new(),
                    merkle_leaf_index: idx,
                    merkle_root_sha384: root,
                    algorithm: "ML-DSA-87".to_string(),
                    verifying_key_hex: signer.verifying_key_hex(),
                    signature_hex: sign_scope_msg(signer, &payload),
                },
            )
        };

        if !req.actor_spiffe_id.starts_with("spiffe://ckodex.internal/") {
            return deny(
                recorder,
                "403 Forbidden",
                "actor_spiffe_id must be under spiffe://ckodex.internal/".to_string(),
            );
        }
        let Some(target) = self.scopes.get(&req.lease_id).cloned() else {
            return deny(
                recorder,
                "404 Not Found",
                "unknown scope lease_id".to_string(),
            );
        };
        let authorized = target
            .revocable_by
            .iter()
            .any(|a| a == &req.actor_spiffe_id)
            || req.actor_spiffe_id == "spiffe://ckodex.internal/services/ckodex-gate"
            || req
                .actor_spiffe_id
                .starts_with("spiffe://ckodex.internal/secops/");
        if !authorized {
            return deny(
                recorder,
                "403 Forbidden",
                format!(
                    "actor '{}' is not authorized to revoke scope '{}'",
                    req.actor_spiffe_id, req.lease_id
                ),
            );
        }

        let cause_kind = req.cause_kind.trim().to_ascii_lowercase();
        if cause_severity(&cause_kind) == 0 {
            return deny(
                recorder,
                "400 Bad Request",
                format!("unknown cause_kind '{}'", req.cause_kind),
            );
        }
        let level = req.level.as_deref().unwrap_or("hard");
        let is_q = cause_kind == "quarantine";
        let q_sha = if is_q {
            Some(sha384_hex(
                format!(
                    "quarantine|{}|{}|{}|{now_ms}",
                    target.lease_id, target.scope_urn, req.detail
                )
                .as_bytes(),
            ))
        } else {
            None
        };

        let descendants: Vec<String> = self
            .scopes
            .keys()
            .filter(|id| *id != &req.lease_id && self.has_ancestor(id, &req.lease_id))
            .cloned()
            .collect();

        if let Some(rec) = self.scopes.get_mut(&req.lease_id) {
            rec.apply_cause(&cause_kind, &req.detail, level, &req.actor_spiffe_id);
            if let Some(ref q) = q_sha {
                rec.quarantine_receipt_sha384 = Some(q.clone());
                self.quarantined_urns
                    .insert(rec.scope_urn.clone(), q.clone());
            }
        }

        for desc_id in &descendants {
            if let Some(drec) = self.scopes.get_mut(desc_id) {
                if is_q {
                    drec.apply_cause("quarantine", &req.detail, level, &req.actor_spiffe_id);
                    if let Some(ref q) = q_sha {
                        drec.quarantine_receipt_sha384 = Some(q.clone());
                        self.quarantined_urns
                            .insert(drec.scope_urn.clone(), q.clone());
                    }
                } else {
                    drec.apply_cause(
                        "parent_cancelled",
                        &req.lease_id,
                        level,
                        &req.actor_spiffe_id,
                    );
                }
            }
        }

        let (scope_urn, first_cause, effective_cause, quarantined) = self
            .scopes
            .get(&req.lease_id)
            .map(|r| {
                (
                    r.scope_urn.clone(),
                    r.first_cause.clone(),
                    r.effective_cause.clone(),
                    r.quarantined,
                )
            })
            .unwrap_or_default();

        let payload = format!(
            "scope.revoke.ok|{}|{}|q={quarantined}|eff={}|cascaded={}",
            req.lease_id,
            scope_urn,
            effective_cause.as_deref().unwrap_or(""),
            descendants.join(",")
        );
        let (idx, root) = recorder.record_raw_leaf(payload.as_bytes());
        let sig = sign_scope_msg(signer, &payload);
        (
            "200 OK",
            ScopeRevokeResponse {
                revoked: true,
                lease_id: req.lease_id.clone(),
                scope_urn,
                cascaded_descendants: descendants,
                first_cause,
                effective_cause,
                quarantined,
                quarantine_receipt_sha384: q_sha,
                error: None,
                bridge_notified_cell_ids: Vec::new(),
                merkle_leaf_index: idx,
                merkle_root_sha384: root,
                algorithm: "ML-DSA-87".to_string(),
                verifying_key_hex: signer.verifying_key_hex(),
                signature_hex: sig,
            },
        )
    }

    pub fn reset(
        &mut self,
        req: &ScopeResetRequest,
        signer: &MlDsa87Signer,
        recorder: &mut GateFlightRecorder,
    ) -> (&'static str, ScopeResetResponse) {
        let deny = |rec: &mut GateFlightRecorder, msg: String| {
            let payload = format!(
                "scope.reset.deny|{}|{}|{msg}",
                req.scope_urn, req.approved_by_actor
            );
            let (idx, root) = rec.record_raw_leaf(payload.as_bytes());
            (
                "403 Forbidden",
                ScopeResetResponse {
                    cleared: false,
                    reset_evidence: None,
                    error: Some(msg),
                    merkle_leaf_index: idx,
                    merkle_root_sha384: root,
                },
            )
        };

        if !is_human_or_secops(&req.approved_by_actor) {
            return deny(
                recorder,
                "only human:* or spiffe://ckodex.internal/secops/* may issue Quarantine reset evidence (I9)".to_string(),
            );
        }
        let Some(expected_q) = self.quarantined_urns.get(&req.scope_urn) else {
            return deny(
                recorder,
                format!(
                    "scope '{}' is not currently quarantined (I9)",
                    req.scope_urn
                ),
            );
        };
        if expected_q != &req.quarantined_receipt_sha384 {
            return deny(
                recorder,
                format!(
                    "quarantined_receipt_sha384 mismatch for '{}': expected {expected_q}",
                    req.scope_urn
                ),
            );
        }

        let evidence = match ResetEvidence::new(
            &req.scope_urn,
            &req.quarantined_receipt_sha384,
            &req.approved_by_actor,
            &req.reason,
            now_unix_ms(),
        ) {
            Ok(ev) => ev,
            Err(e) => return deny(recorder, e.to_string()),
        };
        let signed = match SignedResetEvidence::sign(signer, evidence) {
            Ok(s) => s,
            Err(e) => return deny(recorder, e.to_string()),
        };

        self.quarantined_urns.remove(&req.scope_urn);
        let payload = format!(
            "scope.reset.ok|{}|{}|{}",
            req.scope_urn, req.approved_by_actor, signed.evidence.reset_sha384
        );
        let (idx, root) = recorder.record_raw_leaf(payload.as_bytes());
        (
            "200 OK",
            ScopeResetResponse {
                cleared: true,
                reset_evidence: Some(SignedResetEvidenceDto::from_signed(&signed)),
                error: None,
                merkle_leaf_index: idx,
                merkle_root_sha384: root,
            },
        )
    }

    #[must_use]
    pub fn list_status(&self, merkle_root_sha384: String) -> ScopeStatusListResponse {
        let scopes: Vec<ScopeStatusSummary> = self
            .scopes
            .values()
            .map(RegisteredScopeRecord::to_summary)
            .collect();
        ScopeStatusListResponse {
            count: scopes.len(),
            merkle_root_sha384,
            quarantined_urns: self.quarantined_urns.clone(),
            scopes,
        }
    }

    #[must_use]
    pub fn get_status(&self, lease_id: &str) -> Option<ScopeStatusSummary> {
        self.scopes
            .get(lease_id)
            .map(RegisteredScopeRecord::to_summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_mldsa87_reset_evidence_rejected_without_pin() {
        let rogue = MlDsa87Signer::from_seed([0xAB; 32]);
        let ev = ResetEvidence::new(
            "urn:ckx:scope:q-test",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "human:x",
            "self-signed bypass attempt",
            1_765_000_000_000,
        )
        .unwrap();
        let signed = SignedResetEvidence::sign(&rogue, ev).unwrap();
        let dto = SignedResetEvidenceDto::from_signed(&signed);
        let empty = BTreeMap::new();
        assert!(
            dto.verify_for(
                "urn:ckx:scope:q-test",
                &signed.evidence.quarantined_receipt_sha384,
                &empty
            )
            .is_err()
        );

        let authorized = MlDsa87Signer::from_seed([0x5E; 32]);
        let mut pinned = BTreeMap::new();
        let auth_sha = sha384_hex(&hex::decode(authorized.verifying_key_hex()).unwrap());
        pinned.insert("human:secops".to_string(), auth_sha);
        // Valid signature from unpinned rogue key still rejected even when map non-empty
        assert!(
            dto.verify_for(
                "urn:ckx:scope:q-test",
                &signed.evidence.quarantined_receipt_sha384,
                &pinned
            )
            .is_err()
        );
    }
}
