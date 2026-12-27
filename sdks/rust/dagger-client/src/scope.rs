#![forbid(unsafe_code)]
//! Ergonomic **Leased Scope** wrapper for [`crate::DaggerClient`].
//!
//! Binds every GraphQL execution to a live supervision scope so that:
//! - Scope cancellation / deadline / heartbeat revocation cancels the underlying
//!   C11 FFI `CancelToken` immediately
//! - Cancelled operations still emit an `ML-DSA-87` signed `CancelledActionReceipt`
//!   via the detached `EvidenceLease` (I7–I8)
//! - Child clients derive attenuated authority, clamped deadlines, carved budgets,
//!   and child W3C `traceparent` spans (I1–I4)
//! - Shutdown executes `Drain -> Settle -> Cancel -> Abort -> Finalize -> Release`
//!   with zero orphaned children (I11–I12)

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use libdagger_adapters::{
    BootHooks, EvidenceLease, HeartbeatLoopHandle, LiveScope, MlDsa87Signer,
    RESET_EVIDENCE_CONTEXT, SCOPE_LEASE_TOKEN_CONTEXT, SCOPE_RECEIPT_CONTEXT, ScopeReceiptPayload,
    SignedResetEvidence, SignedScopeLeaseToken, SignedScopeReceipt, TapHandle, TaskGuard,
    WireScopeHeaders,
};
pub use libdagger_domain::{
    BootInputs, BudgetDimension, CacheTrustTier, CancelCause, CancelLevel, CancelRecord,
    CancelledActionReceipt, CapabilityLease, ChildOutcome, DependencyGrant, DeriveError,
    EvidenceLeaseContract, HeartbeatTracker, InitFailedReceipt, LeaseKind, MerkleFlightRecorder,
    ReadinessReceipt, ResetEvidence, ScopeAttenuation, ScopeBudget, ScopeEffect, ScopeError,
    ScopeEventKind, ScopeLease, ScopeLeaseConfig, ScopeObservabilityEvent, ScopeObserver,
    ScopePhase, ScopeSnapshot, ShutdownPhase, ShutdownPlan, ShutdownReceipt, TraceContext,
    TraceExportMeta, TraceRunSnapshot, TraceSpanRecord, TruthChannel, sha384_hex,
};

use crate::{CancelToken, DaggerClient, SdkError};

const ERR_CANCELLED_STATUS: i32 = 11;

/// Result of a scoped GraphQL execution carrying propagated trace & remaining deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedQueryResult {
    pub response: String,
    pub traceparent: String,
    pub deadline_remaining_ms: u64,
    pub receipt: Option<SignedScopeReceipt>,
}

/// Errors produced by [`ScopedDaggerClient`] operations.
#[derive(Debug)]
pub enum ScopedClientError {
    Sdk(SdkError),
    Scope(ScopeError),
    Derive(DeriveError),
    Cancelled {
        record: Box<CancelRecord>,
        receipt: Box<SignedScopeReceipt>,
    },
}

impl fmt::Display for ScopedClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sdk(e) => write!(f, "{e}"),
            Self::Scope(e) => write!(f, "{e}"),
            Self::Derive(e) => write!(f, "{e}"),
            Self::Cancelled { record, receipt } => write!(
                f,
                "scoped execution cancelled ({}) [receipt={}]",
                record.canonical_str(),
                &receipt.receipt_sha384[..receipt.receipt_sha384.len().min(16)]
            ),
        }
    }
}

impl std::error::Error for ScopedClientError {}

impl From<SdkError> for ScopedClientError {
    fn from(value: SdkError) -> Self {
        Self::Sdk(value)
    }
}

impl From<ScopeError> for ScopedClientError {
    fn from(value: ScopeError) -> Self {
        Self::Scope(value)
    }
}

impl From<DeriveError> for ScopedClientError {
    fn from(value: DeriveError) -> Self {
        Self::Derive(value)
    }
}

/// Thin [`DaggerClient`] handle bound to a [`LiveScope`] tree node.
pub struct ScopedDaggerClient<'a> {
    client: &'a DaggerClient,
    scope: LiveScope,
}

impl<'a> ScopedDaggerClient<'a> {
    #[must_use]
    pub fn new(client: &'a DaggerClient, scope: LiveScope) -> Self {
        Self { client, scope }
    }

    #[must_use]
    pub fn scope(&self) -> &LiveScope {
        &self.scope
    }

    pub fn tap(&self, observer: Arc<dyn ScopeObserver>) -> TapHandle {
        self.scope.tap(observer)
    }

    pub fn tap_with_replay(&self, observer: Arc<dyn ScopeObserver>) -> TapHandle {
        self.scope.tap_with_replay(observer)
    }

    #[must_use]
    pub fn events(&self) -> Vec<ScopeObservabilityEvent> {
        self.scope.events()
    }

    #[must_use]
    pub fn snapshot(&self) -> ScopeSnapshot {
        self.scope.snapshot()
    }

    #[must_use]
    pub fn export_trace_snapshot(&self, meta: &TraceExportMeta) -> TraceRunSnapshot {
        self.scope.export_trace_snapshot(meta)
    }

    #[must_use]
    pub fn export_otlp_json(&self, meta: &TraceExportMeta) -> String {
        self.scope.export_otlp_json(meta).to_string()
    }

    pub fn push_to_studio(
        &self,
        studio_addr: &str,
        meta: &TraceExportMeta,
    ) -> Result<String, ScopeError> {
        self.scope
            .push_to_studio(studio_addr, meta)
            .map(|v| v.to_string())
            .map_err(ScopeError::Domain)
    }

    pub fn register_with_gate(&self, gate_addr: &str) -> Result<String, ScopeError> {
        self.scope
            .register_with_gate(gate_addr)
            .map(|v| v.to_string())
            .map_err(ScopeError::Domain)
    }

    pub fn poll_gate_heartbeat(&self, gate_addr: &str) -> Result<bool, ScopeError> {
        self.scope
            .poll_gate_heartbeat(gate_addr)
            .map_err(ScopeError::Domain)
    }

    pub fn start_gate_heartbeat_loop(
        &self,
        gate_addr: &str,
        interval: Duration,
    ) -> Result<HeartbeatLoopHandle, ScopeError> {
        self.scope
            .start_gate_heartbeat_loop(gate_addr, interval)
            .map_err(ScopeError::Domain)
    }

    /// Derives a child [`ScopedDaggerClient`] sharing the underlying session (I1–I4).
    pub fn derive_child(&self, att: ScopeAttenuation) -> Result<Self, DeriveError> {
        let child_scope = self.scope.derive(att)?;
        Ok(Self {
            client: self.client,
            scope: child_scope,
        })
    }

    fn emit_cancel_receipt(
        &self,
        op_digest: &str,
        fallback_cause: CancelCause,
    ) -> Result<(Box<CancelRecord>, Box<SignedScopeReceipt>), ScopedClientError> {
        let rec = self
            .scope
            .cancel_record()
            .unwrap_or_else(|| CancelRecord::new(fallback_cause, CancelLevel::Hard));
        let ev = self.scope.evidence_lease(Duration::from_millis(1_500))?;
        let receipt = ev.emit_cancelled_action(op_digest, rec.clone())?;
        Ok((Box::new(rec), Box::new(receipt)))
    }

    /// Executes a GraphQL query under the bound scope, linking cancellation to a fresh
    /// FFI [`CancelToken`] and emitting a signed `CancelledActionReceipt` on cancel (I8).
    pub fn execute_graphql(&self, query: &str) -> Result<ScopedQueryResult, ScopedClientError> {
        let op_digest = sha384_hex(query.as_bytes());
        let started = Instant::now();
        let rem = self.scope.deadline_remaining();
        if rem.is_zero() {
            self.scope.cancel(CancelCause::Deadline, CancelLevel::Hard);
            let (record, receipt) = self.emit_cancel_receipt(&op_digest, CancelCause::Deadline)?;
            self.scope.record_action_event(
                &op_digest,
                false,
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                true,
                Some(record.effective_cause.canonical_str()),
            );
            return Err(ScopedClientError::Cancelled { record, receipt });
        }
        if self.scope.is_cancelled() {
            let (record, receipt) = self.emit_cancel_receipt(&op_digest, CancelCause::Deadline)?;
            self.scope.record_action_event(
                &op_digest,
                false,
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                true,
                Some(record.effective_cause.canonical_str()),
            );
            return Err(ScopedClientError::Cancelled { record, receipt });
        }

        let _task_guard = self.scope.enter_task()?;
        let tok = Arc::new(CancelToken::new()?);
        let tok_hook = Arc::clone(&tok);
        let _cancel_guard = self.scope.on_cancel_guarded(Box::new(move |_| {
            tok_hook.cancel();
        }));

        let traceparent = self.scope.traceparent();
        let deadline_remaining_ms = u64::try_from(rem.as_millis()).unwrap_or(u64::MAX);

        match self.client.execute_graphql(query, Some(&tok)) {
            Ok(response) => {
                let dur_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                if self.scope.is_cancelled() {
                    let (record, receipt) =
                        self.emit_cancel_receipt(&op_digest, CancelCause::Deadline)?;
                    self.scope.record_action_event(
                        &op_digest,
                        false,
                        dur_ms,
                        true,
                        Some(record.effective_cause.canonical_str()),
                    );
                    return Err(ScopedClientError::Cancelled { record, receipt });
                }
                self.scope
                    .record_action_event(&op_digest, true, dur_ms, false, None);
                Ok(ScopedQueryResult {
                    response,
                    traceparent,
                    deadline_remaining_ms,
                    receipt: None,
                })
            }
            Err(sdk_err) if sdk_err.code == ERR_CANCELLED_STATUS || self.scope.is_cancelled() => {
                let dur_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                let (record, receipt) =
                    self.emit_cancel_receipt(&op_digest, CancelCause::Deadline)?;
                self.scope.record_action_event(
                    &op_digest,
                    false,
                    dur_ms,
                    true,
                    Some(record.effective_cause.canonical_str()),
                );
                Err(ScopedClientError::Cancelled { record, receipt })
            }
            Err(sdk_err) => {
                let dur_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                self.scope.record_action_event(
                    &op_digest,
                    false,
                    dur_ms,
                    false,
                    Some(sdk_err.to_string()),
                );
                Err(ScopedClientError::Sdk(sdk_err))
            }
        }
    }

    /// Executes 6-phase reverse-order graceful shutdown on the bound scope (I11–I12).
    pub fn shutdown(
        &self,
        plan: ShutdownPlan,
        release_dep: impl FnMut(&str),
    ) -> Result<SignedScopeReceipt, ScopeError> {
        self.scope.shutdown(plan, release_dep)
    }
}
