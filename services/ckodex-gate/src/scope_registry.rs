#![forbid(unsafe_code)]
//! Bounded cross-process **Leased Scope** registry for `ckodex-gate`.
//!
//! Coordinates:
//! - `POST /v1/scope/register`: register a scope tree node (enforces I9 Quarantine History Gate)
//! - `POST /v1/scope/heartbeat`: pull-based liveness & ancestor-chain revocation check (I5)
//! - `POST /v1/scope/revoke`: authorized revocation / quarantine cascading to descendants (I6)
//! - `POST /v1/scope/reset`: human/secops-only `ML-DSA-87` `ResetEvidence` issuance (I9)
//! - `GET /v1/scope/status` & `GET /v1/scope/status/<lease_id>`: live tree status introspection

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use libdagger_adapters::{MlDsa87Signer, RESET_EVIDENCE_CONTEXT, SignedResetEvidence};
use libdagger_domain::{ResetEvidence, sha384_hex};
use serde::{Deserialize, Serialize};

use crate::{GATE_SCOPE_EVENT_CONTEXT, GateFlightRecorder};

/// Bounded registry ceiling (CKODEX §31).
pub const MAX_REGISTERED_SCOPES: usize = 2_048;

/// Bounded quarantine history ceiling (I9).
pub const MAX_QUARANTINED_URNS: usize = 2_048;

/// Maximum ancestor traversal depth for cycle protection.
const MAX_ANCESTOR_DEPTH: usize = 64;

/// Strict charset & length check for scope `lease_id` identifiers.
#[must_use]
pub fn is_valid_lease_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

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

fn is_valid_actor_suffix(actor: &str, prefix: &str) -> bool {
    let Some(suffix) = actor.strip_prefix(prefix) else {
        return false;
    };
    !suffix.is_empty() && suffix.trim() == suffix && !actor.bytes().any(|b| b.is_ascii_control())
}

fn is_human_or_secops(actor: &str) -> bool {
    is_valid_actor_suffix(actor, "human:")
        || is_valid_actor_suffix(actor, "secops/")
        || is_valid_actor_suffix(actor, "spiffe://ckodex.internal/secops/")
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
    #[must_use]
    pub fn from_signed(s: &SignedResetEvidence) -> Self {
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
            return Err(
                "reset evidence actor must be human:<id>, secops/<id>, or spiffe://ckodex.internal/secops/<id>"
                    .to_string(),
            );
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
    #[cfg(test)]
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
    pub reset_evidence: SignedResetEvidenceDto,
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
    pub registered_mono: Instant,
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
    fn elapsed_mono_ms(&self) -> u64 {
        u64::try_from(self.registered_mono.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn is_expired(&self) -> bool {
        self.elapsed_mono_ms() >= self.deadline_remaining_ms
    }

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

fn sign_scope_msg(signer: &MlDsa87Signer, payload: &[u8]) -> Result<String, String> {
    signer
        .sign_with_context(payload, GATE_SCOPE_EVENT_CONTEXT)
        .map(hex::encode)
        .map_err(|e| format!("ML-DSA-87 scope event signing failed: {e}"))
}

/// Thread-safe registry of live cross-process Leased Scopes backed by `GateFlightRecorder`.
#[derive(Default)]
pub struct ScopeRegistry {
    scopes: BTreeMap<String, RegisteredScopeRecord>,
    quarantined_urns: BTreeMap<String, String>,
    authorized_reset_keys: BTreeMap<String, String>,
    quarantine_overflow: bool,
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

    #[must_use]
    pub fn quarantined_urn_count(&self) -> usize {
        self.quarantined_urns.len()
    }

    #[must_use]
    pub fn is_quarantine_overflowed(&self) -> bool {
        self.quarantine_overflow
    }

    fn has_ancestor(&self, lease_id: &str, target_ancestor: &str) -> Result<bool, String> {
        let mut visited = BTreeSet::new();
        visited.insert(lease_id);
        let mut cur = self
            .scopes
            .get(lease_id)
            .and_then(|r| r.parent_lease_id.as_deref());
        for _ in 0..MAX_ANCESTOR_DEPTH {
            let Some(pid) = cur else {
                return Ok(false);
            };
            if !visited.insert(pid) {
                return Err(format!("ancestor cycle detected at scope '{pid}'"));
            }
            if pid == target_ancestor {
                return Ok(true);
            }
            cur = self
                .scopes
                .get(pid)
                .and_then(|r| r.parent_lease_id.as_deref());
        }
        if cur.is_some() {
            return Err(format!(
                "ancestor depth exceeded MAX_ANCESTOR_DEPTH ({MAX_ANCESTOR_DEPTH})"
            ));
        }
        Ok(false)
    }

    fn chain_depth(&self, lease_id: &str) -> Result<usize, String> {
        let mut visited = BTreeSet::new();
        let mut cur: Option<&str> = Some(lease_id);
        let mut depth = 0usize;
        for _ in 0..MAX_ANCESTOR_DEPTH {
            let Some(id) = cur else {
                return Ok(depth);
            };
            if !visited.insert(id) {
                return Err(format!("ancestor cycle detected at scope '{id}'"));
            }
            let Some(rec) = self.scopes.get(id) else {
                return Err(format!("unknown or unregistered leased scope '{id}'"));
            };
            depth += 1;
            cur = rec.parent_lease_id.as_deref();
        }
        if cur.is_some() {
            return Err(format!(
                "ancestor depth exceeded MAX_ANCESTOR_DEPTH ({MAX_ANCESTOR_DEPTH})"
            ));
        }
        Ok(depth)
    }

    /// Reaps expired non-quarantined leaf scopes to free registry capacity.
    fn reap_expired_leaf_scopes(&mut self) -> usize {
        let parents: BTreeSet<String> = self
            .scopes
            .values()
            .filter_map(|r| r.parent_lease_id.clone())
            .collect();
        let expired_leaves: Vec<String> = self
            .scopes
            .iter()
            .filter(|(id, rec)| !rec.quarantined && rec.is_expired() && !parents.contains(*id))
            .map(|(id, _)| id.clone())
            .collect();
        let count = expired_leaves.len();
        for id in expired_leaves {
            self.scopes.remove(&id);
        }
        count
    }

    fn record_quarantined_urn(&mut self, scope_urn: &str, receipt_sha384: &str) {
        if self.quarantined_urns.contains_key(scope_urn) {
            return;
        }
        if self.quarantined_urns.len() >= MAX_QUARANTINED_URNS {
            self.quarantine_overflow = true;
            return;
        }
        self.quarantined_urns
            .insert(scope_urn.to_string(), receipt_sha384.to_string());
    }

    /// Checks whether `lease_id` or any ancestor is revoked, quarantined, expired, cyclic, or too deep.
    pub fn check_scope_active(&self, lease_id: &str) -> Result<(), (bool, String)> {
        if !is_valid_lease_id(lease_id) {
            return Err((false, format!("invalid leased scope id '{lease_id}'")));
        }
        let mut visited = BTreeSet::new();
        let mut cur: Option<&str> = Some(lease_id);
        for _ in 0..MAX_ANCESTOR_DEPTH {
            let Some(id) = cur else {
                return Ok(());
            };
            if !visited.insert(id) {
                return Err((true, format!("ancestor cycle detected at scope '{id}'")));
            }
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
            if rec.is_expired() {
                return Err((false, format!("leased scope '{id}' deadline expired")));
            }
            cur = rec.parent_lease_id.as_deref();
        }
        if cur.is_some() {
            return Err((
                true,
                format!("ancestor depth exceeded MAX_ANCESTOR_DEPTH ({MAX_ANCESTOR_DEPTH})"),
            ));
        }
        Ok(())
    }

    pub fn register(
        &mut self,
        req: &ScopeRegisterRequest,
        signer: &MlDsa87Signer,
        recorder: &mut GateFlightRecorder,
    ) -> Result<(&'static str, ScopeRegisterResponse), String> {
        let now_ms = now_unix_ms();
        let now_mono = Instant::now();
        let deny = |rec: &mut GateFlightRecorder,
                    msg: String|
         -> Result<(&'static str, ScopeRegisterResponse), String> {
            let payload = serde_json::json!({
                "event": "scope.register.deny",
                "lease_id": req.lease_id,
                "reason": msg,
                "scope_urn": req.scope_urn,
            })
            .to_string();
            let (idx, root) = rec.record_raw_leaf(payload.as_bytes());
            let sig = sign_scope_msg(signer, payload.as_bytes())?;
            Ok((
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
            ))
        };

        if !is_valid_lease_id(&req.lease_id) || req.scope_urn.trim().is_empty() {
            return deny(
                recorder,
                "lease_id must match [A-Za-z0-9._:-]{1,128} and scope_urn must be non-empty"
                    .to_string(),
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
        if let Some(ref pid) = req.parent_lease_id {
            if !is_valid_lease_id(pid) {
                return deny(
                    recorder,
                    "parent_lease_id must match [A-Za-z0-9._:-]{1,128}".to_string(),
                );
            }
            if pid == &req.lease_id {
                return deny(recorder, "scope cannot be its own parent".to_string());
            }
        }
        if self.scopes.contains_key(&req.lease_id) {
            return deny(
                recorder,
                format!("lease_id '{}' already registered", req.lease_id),
            );
        }
        if self.quarantine_overflow {
            return deny(
                recorder,
                "quarantined URN registry overflowed; fail-closed until reset".to_string(),
            );
        }
        if self.scopes.len() >= MAX_REGISTERED_SCOPES {
            self.reap_expired_leaf_scopes();
            if self.scopes.len() >= MAX_REGISTERED_SCOPES {
                return deny(recorder, "scope registry capacity reached".to_string());
            }
        }
        if self.quarantined_urns.len() >= MAX_QUARANTINED_URNS
            && !self.quarantined_urns.contains_key(&req.scope_urn)
        {
            return deny(
                recorder,
                "quarantined URN capacity reached; secops reset required".to_string(),
            );
        }

        // Reject registration under an inactive, revoked, quarantined, cyclic, or too-deep parent
        // before mutating quarantine state for req.scope_urn.
        if let Some(parent_id) = &req.parent_lease_id {
            if let Err((is_q, reason)) = self.check_scope_active(parent_id) {
                let tag = if is_q { "QUARANTINED" } else { "REVOKED" };
                return deny(
                    recorder,
                    format!("parent scope '{parent_id}' is {tag}: {reason}"),
                );
            }
            let parent_depth = match self.chain_depth(parent_id) {
                Ok(d) => d,
                Err(e) => return deny(recorder, format!("invalid parent chain: {e}")),
            };
            if parent_depth >= MAX_ANCESTOR_DEPTH {
                return deny(
                    recorder,
                    format!("scope ancestor depth would exceed {MAX_ANCESTOR_DEPTH}"),
                );
            }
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
                registered_mono: now_mono,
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

        let payload = serde_json::json!({
            "event": "scope.register.ok",
            "lease_id": req.lease_id,
            "parent_lease_id": req.parent_lease_id.as_deref().unwrap_or("ROOT"),
            "scope_urn": req.scope_urn,
            "traceparent": req.traceparent,
        })
        .to_string();
        let (idx, root) = recorder.record_raw_leaf(payload.as_bytes());
        let sig = sign_scope_msg(signer, payload.as_bytes())?;
        Ok((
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
        ))
    }

    pub fn heartbeat(
        &mut self,
        req: &ScopeHeartbeatRequest,
        signer: &MlDsa87Signer,
        recorder: &GateFlightRecorder,
    ) -> Result<(&'static str, ScopeHeartbeatResponse), String> {
        #[cfg(test)]
        let now_ms = req.now_unix_ms.unwrap_or_else(now_unix_ms);
        #[cfg(not(test))]
        let now_ms = now_unix_ms();
        let merkle_root = recorder.root_hex();
        if !is_valid_lease_id(&req.lease_id) || !self.scopes.contains_key(&req.lease_id) {
            let payload = serde_json::json!({
                "event": "scope.hb.missing",
                "lease_id": req.lease_id,
                "now_ms": now_ms,
            })
            .to_string();
            let sig = sign_scope_msg(signer, payload.as_bytes())?;
            return Ok((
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
                    signature_hex: sig,
                },
            ));
        }

        // Check target's own deadline first so expiry transitions the record atomically.
        let (target_expired, elapsed) = match self.scopes.get(&req.lease_id) {
            Some(rec) => {
                #[cfg(test)]
                let el = if let Some(override_ms) = req.now_unix_ms {
                    override_ms.saturating_sub(rec.registered_at_unix_ms)
                } else {
                    rec.elapsed_mono_ms()
                };
                #[cfg(not(test))]
                let el = rec.elapsed_mono_ms();
                (el >= rec.deadline_remaining_ms, el)
            }
            None => (false, 0),
        };
        if target_expired
            && let Some(rec) = self.scopes.get_mut(&req.lease_id)
            && !rec.quarantined
            && !rec.revoked
        {
            rec.apply_cause("deadline", "", "hard", "gate-deadline");
        }

        if let Err((is_q, reason)) = self.check_scope_active(&req.lease_id) {
            let revoked_by = self
                .scopes
                .get(&req.lease_id)
                .and_then(|r| r.revoked_by.clone());
            let payload = serde_json::json!({
                "event": "scope.hb.revoked",
                "lease_id": req.lease_id,
                "quarantined": is_q,
                "reason": reason,
            })
            .to_string();
            let sig = sign_scope_msg(signer, payload.as_bytes())?;
            return Ok((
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
                    signature_hex: sig,
                },
            ));
        }

        let Some(rec) = self.scopes.get_mut(&req.lease_id) else {
            return Err("scope record vanished during heartbeat".to_string());
        };

        rec.last_heartbeat_unix_ms = now_ms;
        let rem = rec.deadline_remaining_ms.saturating_sub(elapsed);
        let payload = serde_json::json!({
            "event": "scope.hb.alive",
            "lease_id": req.lease_id,
            "remaining_ms": rem,
        })
        .to_string();
        let sig = sign_scope_msg(signer, payload.as_bytes())?;
        Ok((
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
                signature_hex: sig,
            },
        ))
    }

    pub fn revoke(
        &mut self,
        req: &ScopeRevokeRequest,
        signer: &MlDsa87Signer,
        recorder: &mut GateFlightRecorder,
    ) -> Result<(&'static str, ScopeRevokeResponse), String> {
        let now_ms = now_unix_ms();
        let deny = |rec: &mut GateFlightRecorder,
                    status: &'static str,
                    msg: String|
         -> Result<(&'static str, ScopeRevokeResponse), String> {
            let payload = serde_json::json!({
                "actor": req.actor_spiffe_id,
                "event": "scope.revoke.deny",
                "lease_id": req.lease_id,
                "reason": msg,
            })
            .to_string();
            let (idx, root) = rec.record_raw_leaf(payload.as_bytes());
            let sig = sign_scope_msg(signer, payload.as_bytes())?;
            Ok((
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
                    signature_hex: sig,
                },
            ))
        };

        if !req.actor_spiffe_id.starts_with("spiffe://ckodex.internal/") {
            return deny(
                recorder,
                "403 Forbidden",
                "actor_spiffe_id must be under spiffe://ckodex.internal/".to_string(),
            );
        }
        if !is_valid_lease_id(&req.lease_id) {
            return deny(
                recorder,
                "400 Bad Request",
                "invalid scope lease_id".to_string(),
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
        if level != "soft" && level != "hard" {
            return deny(
                recorder,
                "400 Bad Request",
                format!("invalid cancel level '{level}' (expected 'soft' or 'hard')"),
            );
        }
        let is_q = cause_kind == "quarantine";
        let q_sha = if is_q {
            if let Some(existing) = target.quarantine_receipt_sha384.clone() {
                Some(existing)
            } else {
                Some(sha384_hex(
                    serde_json::json!({
                        "detail": req.detail,
                        "kind": "quarantine",
                        "lease_id": target.lease_id,
                        "scope_urn": target.scope_urn,
                        "ts_ms": now_ms,
                    })
                    .to_string()
                    .as_bytes(),
                ))
            }
        } else {
            None
        };

        let mut descendants = Vec::new();
        for id in self.scopes.keys() {
            if id == &req.lease_id {
                continue;
            }
            match self.has_ancestor(id, &req.lease_id) {
                Ok(true) => descendants.push(id.clone()),
                Ok(false) => {}
                Err(err) => {
                    return deny(
                        recorder,
                        "500 Internal Server Error",
                        format!("scope ancestor graph corrupted: {err}"),
                    );
                }
            }
        }

        let mut target_urn_to_record: Option<(String, String)> = None;
        if let Some(rec) = self.scopes.get_mut(&req.lease_id) {
            rec.apply_cause(&cause_kind, &req.detail, level, &req.actor_spiffe_id);
            if let Some(ref q) = q_sha {
                if rec.quarantine_receipt_sha384.is_none() {
                    rec.quarantine_receipt_sha384 = Some(q.clone());
                }
                let active_q = rec
                    .quarantine_receipt_sha384
                    .clone()
                    .unwrap_or_else(|| q.clone());
                target_urn_to_record = Some((rec.scope_urn.clone(), active_q));
            }
        }
        if let Some((urn, q)) = target_urn_to_record {
            self.record_quarantined_urn(&urn, &q);
        }

        let mut desc_urns_to_record: Vec<(String, String)> = Vec::new();
        for desc_id in &descendants {
            if let Some(drec) = self.scopes.get_mut(desc_id) {
                if is_q {
                    drec.apply_cause("quarantine", &req.detail, level, &req.actor_spiffe_id);
                    if let Some(ref q) = q_sha {
                        // Never overwrite an already-distinct descendant quarantine receipt SHA-384.
                        if drec.quarantine_receipt_sha384.is_none() {
                            drec.quarantine_receipt_sha384 = Some(q.clone());
                        }
                        if let Some(ref dq) = drec.quarantine_receipt_sha384 {
                            desc_urns_to_record.push((drec.scope_urn.clone(), dq.clone()));
                        }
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
        for (urn, q) in desc_urns_to_record {
            self.record_quarantined_urn(&urn, &q);
        }

        let (scope_urn, first_cause, effective_cause, quarantined, active_q_sha) = self
            .scopes
            .get(&req.lease_id)
            .map(|r| {
                (
                    r.scope_urn.clone(),
                    r.first_cause.clone(),
                    r.effective_cause.clone(),
                    r.quarantined,
                    r.quarantine_receipt_sha384.clone(),
                )
            })
            .unwrap_or_default();

        let payload = serde_json::json!({
            "cascaded_descendants": descendants,
            "effective_cause": effective_cause.as_deref().unwrap_or(""),
            "event": "scope.revoke.ok",
            "lease_id": req.lease_id,
            "quarantine_overflow": self.quarantine_overflow,
            "quarantined": quarantined,
            "scope_urn": scope_urn,
        })
        .to_string();
        let (idx, root) = recorder.record_raw_leaf(payload.as_bytes());
        let sig = sign_scope_msg(signer, payload.as_bytes())?;
        Ok((
            "200 OK",
            ScopeRevokeResponse {
                revoked: true,
                lease_id: req.lease_id.clone(),
                scope_urn,
                cascaded_descendants: descendants,
                first_cause,
                effective_cause,
                quarantined,
                quarantine_receipt_sha384: if is_q { active_q_sha } else { None },
                error: None,
                bridge_notified_cell_ids: Vec::new(),
                merkle_leaf_index: idx,
                merkle_root_sha384: root,
                algorithm: "ML-DSA-87".to_string(),
                verifying_key_hex: signer.verifying_key_hex(),
                signature_hex: sig,
            },
        ))
    }

    pub fn reset(
        &mut self,
        req: &ScopeResetRequest,
        recorder: &mut GateFlightRecorder,
    ) -> Result<(&'static str, ScopeResetResponse), String> {
        let deny = |rec: &mut GateFlightRecorder,
                    msg: String|
         -> Result<(&'static str, ScopeResetResponse), String> {
            let payload = serde_json::json!({
                "actor": req.approved_by_actor,
                "event": "scope.reset.deny",
                "reason": msg,
                "scope_urn": req.scope_urn,
            })
            .to_string();
            let (idx, root) = rec.record_raw_leaf(payload.as_bytes());
            Ok((
                "403 Forbidden",
                ScopeResetResponse {
                    cleared: false,
                    reset_evidence: None,
                    error: Some(msg),
                    merkle_leaf_index: idx,
                    merkle_root_sha384: root,
                },
            ))
        };

        if !is_human_or_secops(&req.approved_by_actor) {
            return deny(
                recorder,
                "only human:<id>, secops/<id>, or spiffe://ckodex.internal/secops/<id> may issue Quarantine reset evidence (I9)".to_string(),
            );
        }
        let Some(expected_q) = self.quarantined_urns.get(&req.scope_urn).cloned() else {
            return deny(
                recorder,
                format!(
                    "scope '{}' is not currently quarantined (I9)",
                    req.scope_urn
                ),
            );
        };
        if expected_q != req.quarantined_receipt_sha384 {
            return deny(
                recorder,
                format!(
                    "quarantined_receipt_sha384 mismatch for '{}': expected {expected_q}",
                    req.scope_urn
                ),
            );
        }
        if req.reset_evidence.approved_by_actor != req.approved_by_actor
            || req.reset_evidence.reason != req.reason
        {
            return deny(
                recorder,
                "reset_evidence actor/reason does not match request".to_string(),
            );
        }
        if let Err(err) =
            req.reset_evidence
                .verify_for(&req.scope_urn, &expected_q, &self.authorized_reset_keys)
        {
            return deny(recorder, format!("QUARANTINE_RESET_INVALID: {err}"));
        }

        self.quarantined_urns.remove(&req.scope_urn);
        let payload = serde_json::json!({
            "actor": req.approved_by_actor,
            "event": "scope.reset.ok",
            "reset_sha384": req.reset_evidence.reset_sha384,
            "scope_urn": req.scope_urn,
        })
        .to_string();
        let (idx, root) = recorder.record_raw_leaf(payload.as_bytes());
        Ok((
            "200 OK",
            ScopeResetResponse {
                cleared: true,
                reset_evidence: Some(req.reset_evidence.clone()),
                error: None,
                merkle_leaf_index: idx,
                merkle_root_sha384: root,
            },
        ))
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

    #[test]
    fn reset_actor_contract_matches_rego_policy() {
        for ok in [
            "human:operator",
            "secops/oncall-1",
            "spiffe://ckodex.internal/secops/oncall-1",
        ] {
            assert!(is_human_or_secops(ok), "expected valid actor {ok:?}");
        }
        for bad in [
            "",
            "human:",
            "secops/",
            "spiffe://ckodex.internal/secops/",
            "human:   ",
            "human: op",
            "secops/oncall ",
            "spiffe://ckodex.internal/secops/  ",
            "human:operator\n",
            "human:operator\r",
            "secops/oncall\x00",
            "spiffe://ckodex.internal/secops/oncall\x1f",
            "human:op\x7f",
            "bot:operator",
            "fake-human:operator",
        ] {
            assert!(!is_human_or_secops(bad), "expected rejected actor {bad:?}");
        }
    }

    #[test]
    fn detects_ancestor_cycles_depth_exhaustion_and_reaps_expired_leaves() {
        let signer = MlDsa87Signer::from_seed([0x77; 32]);
        let mut rec = GateFlightRecorder::new();
        let mut reg = ScopeRegistry::new();

        // Inject synthetic 2-node cycle into private map and confirm check_scope_active & revoke fail closed
        let mk = |id: &str, parent: Option<&str>, urn: &str, dl_ms: u64| RegisteredScopeRecord {
            lease_id: id.to_string(),
            parent_lease_id: parent.map(str::to_string),
            scope_urn: urn.to_string(),
            subject_spiffe_id: "spiffe://ckodex.internal/agents/a".to_string(),
            revocable_by: vec!["spiffe://ckodex.internal/secops/s".to_string()],
            heartbeat_interval_ms: 100,
            deadline_remaining_ms: dl_ms,
            traceparent: String::new(),
            registered_at_unix_ms: now_unix_ms(),
            registered_mono: Instant::now(),
            last_heartbeat_unix_ms: now_unix_ms(),
            revoked: false,
            quarantined: false,
            first_cause: None,
            effective_cause: None,
            effective_severity: 0,
            cancel_level: None,
            revoked_by: None,
            quarantine_receipt_sha384: None,
        };
        reg.scopes.insert(
            "cyc-a".to_string(),
            mk("cyc-a", Some("cyc-b"), "urn:a", 60_000),
        );
        reg.scopes.insert(
            "cyc-b".to_string(),
            mk("cyc-b", Some("cyc-a"), "urn:b", 60_000),
        );
        reg.scopes
            .insert("node-c".to_string(), mk("node-c", None, "urn:c", 60_000));
        assert!(reg.check_scope_active("cyc-a").is_err());
        assert!(reg.has_ancestor("cyc-a", "missing").is_err());
        let (st, resp) = reg
            .revoke(
                &ScopeRevokeRequest {
                    lease_id: "node-c".to_string(),
                    actor_spiffe_id: "spiffe://ckodex.internal/secops/s".to_string(),
                    cause_kind: "revoked".to_string(),
                    detail: "test".to_string(),
                    level: Some("hard".to_string()),
                },
                &signer,
                &mut rec,
            )
            .unwrap();
        assert_eq!(st, "500 Internal Server Error");
        assert!(!resp.revoked);

        // Chain exceeding MAX_ANCESTOR_DEPTH must fail closed (never Ok(()))
        let mut deep = ScopeRegistry::new();
        for i in 0..=MAX_ANCESTOR_DEPTH {
            let parent = if i == 0 {
                None
            } else {
                Some(format!("d-{}", i - 1))
            };
            let id = format!("d-{i}");
            deep.scopes.insert(
                id.clone(),
                mk(&id, parent.as_deref(), &format!("urn:d:{i}"), 60_000),
            );
        }
        assert!(
            deep.check_scope_active(&format!("d-{MAX_ANCESTOR_DEPTH}"))
                .is_err()
        );
        assert!(
            deep.chain_depth(&format!("d-{MAX_ANCESTOR_DEPTH}"))
                .is_err()
        );

        // Reaping removes only expired non-quarantined leaves
        let mut cap = ScopeRegistry::new();
        let mut expired_leaf = mk("exp-leaf", Some("live-parent"), "urn:exp", 0);
        expired_leaf.deadline_remaining_ms = 0;
        let mut expired_q_leaf = mk("exp-q-leaf", None, "urn:exp-q", 0);
        expired_q_leaf.quarantined = true;
        cap.scopes.insert(
            "live-parent".to_string(),
            mk("live-parent", None, "urn:lp", 60_000),
        );
        cap.scopes.insert("exp-leaf".to_string(), expired_leaf);
        cap.scopes.insert("exp-q-leaf".to_string(), expired_q_leaf);
        assert_eq!(cap.reap_expired_leaf_scopes(), 1);
        assert!(!cap.scopes.contains_key("exp-leaf"));
        assert!(cap.scopes.contains_key("live-parent"));
        assert!(cap.scopes.contains_key("exp-q-leaf"));
    }

    #[test]
    fn quarantine_overflow_flag_and_distinct_descendant_receipt_preserved() {
        let signer = MlDsa87Signer::from_seed([0x88; 32]);
        let mut rec = GateFlightRecorder::new();
        let mut reg = ScopeRegistry::new();

        // Register parent + child
        let _ = reg
            .register(
                &ScopeRegisterRequest {
                    lease_id: "p-q".to_string(),
                    parent_lease_id: None,
                    scope_urn: "urn:ckx:p-q".to_string(),
                    subject_spiffe_id: "spiffe://ckodex.internal/agents/p".to_string(),
                    revocable_by: vec!["spiffe://ckodex.internal/secops/s".to_string()],
                    heartbeat_interval_ms: 100,
                    deadline_remaining_ms: 60_000,
                    traceparent: String::new(),
                    reset_evidence: None,
                },
                &signer,
                &mut rec,
            )
            .unwrap();
        let _ = reg
            .register(
                &ScopeRegisterRequest {
                    lease_id: "c-q".to_string(),
                    parent_lease_id: Some("p-q".to_string()),
                    scope_urn: "urn:ckx:c-q".to_string(),
                    subject_spiffe_id: "spiffe://ckodex.internal/agents/c".to_string(),
                    revocable_by: vec!["spiffe://ckodex.internal/secops/s".to_string()],
                    heartbeat_interval_ms: 100,
                    deadline_remaining_ms: 60_000,
                    traceparent: String::new(),
                    reset_evidence: None,
                },
                &signer,
                &mut rec,
            )
            .unwrap();

        // Quarantine child first so it gets its own distinct receipt SHA-384
        let (_, child_rev) = reg
            .revoke(
                &ScopeRevokeRequest {
                    lease_id: "c-q".to_string(),
                    actor_spiffe_id: "spiffe://ckodex.internal/secops/s".to_string(),
                    cause_kind: "quarantine".to_string(),
                    detail: "child-incident".to_string(),
                    level: Some("hard".to_string()),
                },
                &signer,
                &mut rec,
            )
            .unwrap();
        let child_q_sha = child_rev.quarantine_receipt_sha384.unwrap();

        // Now quarantine parent; child's distinct receipt SHA-384 must NOT be overwritten
        let (_, parent_rev) = reg
            .revoke(
                &ScopeRevokeRequest {
                    lease_id: "p-q".to_string(),
                    actor_spiffe_id: "spiffe://ckodex.internal/secops/s".to_string(),
                    cause_kind: "quarantine".to_string(),
                    detail: "parent-incident".to_string(),
                    level: Some("hard".to_string()),
                },
                &signer,
                &mut rec,
            )
            .unwrap();
        let parent_q_sha = parent_rev.quarantine_receipt_sha384.unwrap();
        assert_ne!(child_q_sha, parent_q_sha);
        assert_eq!(
            reg.get_status("c-q")
                .and_then(|s| s.quarantine_receipt_sha384),
            Some(child_q_sha.clone())
        );
        assert_eq!(reg.quarantined_urns.get("urn:ckx:c-q"), Some(&child_q_sha));
        assert_eq!(reg.quarantined_urns.get("urn:ckx:p-q"), Some(&parent_q_sha));

        // Fill quarantined_urns to MAX_QUARANTINED_URNS and confirm overflow fails closed
        for i in reg.quarantined_urns.len()..MAX_QUARANTINED_URNS {
            reg.record_quarantined_urn(&format!("urn:fill:{i}"), "aa");
        }
        assert!(!reg.is_quarantine_overflowed());
        reg.record_quarantined_urn("urn:overflow", "bb");
        assert!(reg.is_quarantine_overflowed());
        let (st, over_resp) = reg
            .register(
                &ScopeRegisterRequest {
                    lease_id: "after-overflow".to_string(),
                    parent_lease_id: None,
                    scope_urn: "urn:ckx:new".to_string(),
                    subject_spiffe_id: "spiffe://ckodex.internal/agents/p".to_string(),
                    revocable_by: vec![],
                    heartbeat_interval_ms: 100,
                    deadline_remaining_ms: 60_000,
                    traceparent: String::new(),
                    reset_evidence: None,
                },
                &signer,
                &mut rec,
            )
            .unwrap();
        assert_eq!(st, "403 Forbidden");
        assert!(!over_resp.admitted);
    }
}
