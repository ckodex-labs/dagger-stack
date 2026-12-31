#![forbid(unsafe_code)]
//! Pure IO-free Semantic Kernel for **Leased Scope** (invariants I1–I12).
//!
//! Augments [`CapabilityLease`] into a tree node uniting:
//! - Structured concurrency lifetime & cancellation propagation
//! - Capability attenuation (object-capability narrowing only)
//! - Atomic budget carving (`Σ children ≤ parent_remaining`)
//! - W3C trace span derivation (`child.trace = span_of(parent.trace)`)
//! - Supervised bounded boot with Quarantine history gate (I9–I10)
//! - Six-phase reverse-order graceful shutdown with no-orphans guarantee (I11–I12)
//! - Sealed `EvidenceLeaseContract` restricted strictly to `{EmitReceipt}` (I7–I8)
//!
//! Uses dual-cause [`CancelRecord`] tracking: `first_cause` is immutable for
//! forensic timeline ordering while `effective_cause` monotonically escalates
//! by severity rank (`Quarantine > Revoked > Drift > BudgetExhausted > Shutdown
//! > ParentCancelled > Deadline`) so a `Quarantine` event can never be masked.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use crate::{
    AgentBudget, AntiRelation, AntiRelationKind, CacheTrustTier, CapabilityLease, Coherence,
    DomainError, EvidenceStatus, LifecycleState, Presence, StateVector, TraceRunSnapshot,
    TraceSpanRecord, Valence, attenuate_capability_lease, sha384_hex, validate_capability_lease,
};

/// Maximum number of cause transitions retained in a [`CancelRecord`].
pub const MAX_CANCEL_HISTORY: usize = 32;

/// Maximum number of observability events retained in a scope ring buffer (CKODEX §31).
pub const MAX_OBSERVABILITY_EVENTS: usize = 1_024;

/// CKODEX Four Truth Channels for correlated, non-collapsed observability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TruthChannel {
    Telemetry,
    Execution,
    Decision,
    Evidence,
}

impl TruthChannel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Telemetry => "telemetry",
            Self::Execution => "execution",
            Self::Decision => "decision",
            Self::Evidence => "evidence",
        }
    }
}

/// Typed lifecycle/governance event emitted across the Four Truth Channels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeEventKind {
    BootPhaseChanged {
        from: ScopePhase,
        to: ScopePhase,
    },
    HistoryGateEvaluated {
        last_shutdown_quarantined: bool,
        reset_present: bool,
        admitted: bool,
        reason: String,
    },
    DependencyAcquired {
        dep_id: String,
        elapsed_ms: u64,
    },
    DependencyReleased {
        dep_id: String,
        reverse_order_index: usize,
    },
    ChildDerived {
        child_lease_id: String,
        child_scope_urn: String,
        child_span_id: String,
        child_deadline_ms: u64,
        carved_budget: ScopeBudget,
    },
    DeriveDenied {
        child_lease_id: String,
        invariant: String,
        reason: String,
    },
    HeartbeatTick {
        acked: bool,
        missed_count: u32,
        remote_revoked: bool,
    },
    Cancelled {
        first_cause: CancelCause,
        effective_cause: CancelCause,
        level: CancelLevel,
        escalated: bool,
        cascaded_from_parent: bool,
    },
    ShutdownPhaseEntered {
        shutdown_phase: ShutdownPhase,
        active_tasks: usize,
        open_children: usize,
    },
    ReceiptEmitted {
        receipt_kind: String,
        receipt_sha384: String,
        merkle_leaf_index: u64,
        merkle_root_sha384: String,
    },
    ActionExecuted {
        operation_digest_sha384: String,
        status_ok: bool,
        duration_ms: u64,
        cancelled: bool,
        error_summary: Option<String>,
    },
}

impl ScopeEventKind {
    #[must_use]
    pub fn operation_name(&self) -> String {
        match self {
            Self::BootPhaseChanged { .. } => "scope.boot.phase".to_string(),
            Self::HistoryGateEvaluated { .. } => "scope.history_gate".to_string(),
            Self::DependencyAcquired { .. } => "scope.dep.acquire".to_string(),
            Self::DependencyReleased { .. } => "scope.dep.release".to_string(),
            Self::ChildDerived { .. } => "scope.derive".to_string(),
            Self::DeriveDenied { .. } => "scope.derive.denied".to_string(),
            Self::HeartbeatTick { .. } => "scope.heartbeat".to_string(),
            Self::Cancelled { .. } => "scope.cancel".to_string(),
            Self::ShutdownPhaseEntered { shutdown_phase, .. } => {
                format!("scope.shutdown.{}", shutdown_phase.as_str())
            }
            Self::ReceiptEmitted { receipt_kind, .. } => {
                format!("scope.receipt.{receipt_kind}")
            }
            Self::ActionExecuted { .. } => "scope.action".to_string(),
        }
    }

    #[must_use]
    pub fn status_ok(&self) -> bool {
        match self {
            Self::HistoryGateEvaluated { admitted, .. } => *admitted,
            Self::DeriveDenied { .. } | Self::Cancelled { .. } => false,
            Self::HeartbeatTick {
                acked,
                remote_revoked,
                ..
            } => *acked && !*remote_revoked,
            Self::ActionExecuted {
                status_ok,
                cancelled,
                ..
            } => *status_ok && !*cancelled,
            _ => true,
        }
    }

    #[must_use]
    pub fn duration_ms(&self) -> u64 {
        match self {
            Self::DependencyAcquired { elapsed_ms, .. } => *elapsed_ms,
            Self::ActionExecuted { duration_ms, .. } => *duration_ms,
            _ => 0,
        }
    }

    #[must_use]
    pub fn error_summary(&self) -> Option<String> {
        match self {
            Self::HistoryGateEvaluated {
                admitted: false,
                reason,
                ..
            } => Some(reason.clone()),
            Self::DeriveDenied { reason, .. } => Some(reason.clone()),
            Self::HeartbeatTick {
                remote_revoked: true,
                ..
            } => Some("remote heartbeat revocation".to_string()),
            Self::HeartbeatTick {
                acked: false,
                missed_count,
                ..
            } if *missed_count > 3 => Some(format!("heartbeat missed {missed_count} times")),
            Self::Cancelled {
                effective_cause, ..
            } => Some(effective_cause.canonical_str()),
            Self::ActionExecuted { error_summary, .. } => error_summary.clone(),
            _ => None,
        }
    }
}

/// Complete correlated observability record emitted on the Four Truth Channels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeObservabilityEvent {
    pub seq: u64,
    pub timestamp_unix_ms: u64,
    pub channel: TruthChannel,
    pub invariant: Option<String>,
    pub scope_urn: String,
    pub parent_urn: Option<String>,
    pub lease_id: String,
    pub kind: LeaseKind,
    pub phase: ScopePhase,
    pub trace: TraceContext,
    pub deadline_remaining_ms: u64,
    pub budget_remaining: ScopeBudget,
    pub allowed_pool: CacheTrustTier,
    pub cancel_record: Option<CancelRecord>,
    pub state_vector: StateVector,
    pub event: ScopeEventKind,
}

/// Hexagonal port for live in-process tap-in consumers (CLI, Studio, SIEM, tests).
pub trait ScopeObserver: Send + Sync {
    fn on_scope_event(&self, event: &ScopeObservabilityEvent);
}

/// Read-only recursive snapshot of a live Leased Scope supervision tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeSnapshot {
    pub lease_id: String,
    pub parent_urn: Option<String>,
    pub scope_urn: String,
    pub kind: LeaseKind,
    pub phase: ScopePhase,
    pub trace: TraceContext,
    pub deadline_remaining_ms: u64,
    pub evidence_deadline_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub heartbeat_missed: u32,
    pub budget_initial: ScopeBudget,
    pub budget_remaining: ScopeBudget,
    pub allowed_pool: CacheTrustTier,
    pub allow_network: bool,
    pub active_tasks: usize,
    pub granted_dependencies: Vec<String>,
    pub cancel_record: Option<CancelRecord>,
    pub state_vector: StateVector,
    pub children: Vec<ScopeSnapshot>,
}

/// Metadata required to export scope events into a [`TraceRunSnapshot`] or OTLP JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceExportMeta {
    pub run_id: String,
    pub workspace: String,
    pub policy_epoch: String,
    pub trust_epoch: String,
}

/// Converts recorded [`ScopeObservabilityEvent`]s into a canonical [`TraceRunSnapshot`]
/// compatible with `analyze_trace_critical_path` and `diff_trace_runs`.
#[must_use]
pub fn build_trace_run_snapshot(
    meta: &TraceExportMeta,
    events: &[ScopeObservabilityEvent],
    evidence_merkle_root_sha384: Option<String>,
) -> TraceRunSnapshot {
    let trace_id = events
        .first()
        .map(|e| e.trace.trace_id.clone())
        .unwrap_or_else(|| meta.run_id.clone());

    let spans: Vec<TraceSpanRecord> = events
        .iter()
        .map(|ev| {
            let op = ev.event.operation_name();
            let dur = ev.event.duration_ms();
            let start_ms = ev.timestamp_unix_ms;
            let end_ms = start_ms.saturating_add(dur);
            let merkle_leaf_index = match &ev.event {
                ScopeEventKind::ReceiptEmitted {
                    merkle_leaf_index, ..
                } => usize::try_from(*merkle_leaf_index).ok(),
                _ => None,
            };
            let vertex_digest_sha384 =
                sha384_hex(format!("vertex|{}|{}|{}", ev.scope_urn, ev.lease_id, op).as_bytes());
            let input_digest_sha384 = match &ev.event {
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
            TraceSpanRecord {
                span_id: format!("{}-{}", ev.trace.span_id, ev.seq),
                parent_span_id: ev.trace.parent_span_id.clone(),
                operation: op,
                vertex_digest_sha384,
                input_digest_sha384,
                policy_epoch: meta.policy_epoch.clone(),
                trust_epoch: meta.trust_epoch.clone(),
                trust_tier: ev.allowed_pool,
                cached: false,
                start_ms,
                end_ms,
                status_ok: ev.event.status_ok(),
                error_summary: ev.event.error_summary(),
                merkle_leaf_index,
            }
        })
        .collect();

    TraceRunSnapshot {
        run_id: meta.run_id.clone(),
        trace_id,
        workspace: meta.workspace.clone(),
        policy_epoch: meta.policy_epoch.clone(),
        trust_epoch: meta.trust_epoch.clone(),
        spans,
        evidence_merkle_root_sha384,
    }
}

/// §12 lease kind discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeaseKind {
    Context,
    Skill,
    Capability,
    Branch,
    Dependency,
    Snapshot,
}

impl LeaseKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Context => "context",
            Self::Skill => "skill",
            Self::Capability => "capability",
            Self::Branch => "branch",
            Self::Dependency => "dependency",
            Self::Snapshot => "snapshot",
        }
    }

    pub fn parse(s: &str) -> Result<Self, ScopeError> {
        match s {
            "context" => Ok(Self::Context),
            "skill" => Ok(Self::Skill),
            "capability" => Ok(Self::Capability),
            "branch" => Ok(Self::Branch),
            "dependency" => Ok(Self::Dependency),
            "snapshot" => Ok(Self::Snapshot),
            other => Err(ScopeError::InvalidArgument(format!(
                "unknown LeaseKind '{other}'"
            ))),
        }
    }
}

/// Seven-phase lifecycle of a Leased Scope (§12 schema delta).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScopePhase {
    Declared,
    Resolving,
    Verified,
    Ready,
    Serving,
    Draining,
    Closed,
}

impl ScopePhase {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Resolving => "resolving",
            Self::Verified => "verified",
            Self::Ready => "ready",
            Self::Serving => "serving",
            Self::Draining => "draining",
            Self::Closed => "closed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, ScopeError> {
        match s {
            "declared" => Ok(Self::Declared),
            "resolving" => Ok(Self::Resolving),
            "verified" => Ok(Self::Verified),
            "ready" => Ok(Self::Ready),
            "serving" => Ok(Self::Serving),
            "draining" => Ok(Self::Draining),
            "closed" => Ok(Self::Closed),
            other => Err(ScopeError::InvalidArgument(format!(
                "unknown ScopePhase '{other}'"
            ))),
        }
    }
}

/// Cancellation intensity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CancelLevel {
    /// Stop admitting new work, allow current step to finish.
    Soft,
    /// Abort in-flight work immediately.
    Hard,
}

impl CancelLevel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Soft => "soft",
            Self::Hard => "hard",
        }
    }

    #[must_use]
    pub fn escalate(self, other: Self) -> Self {
        match (self, other) {
            (Self::Hard, _) | (_, Self::Hard) => Self::Hard,
            _ => Self::Soft,
        }
    }
}

/// Six-phase graceful shutdown sequence (init in reverse).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShutdownPhase {
    Drain,
    Settle,
    Cancel,
    Abort,
    Finalize,
    Release,
}

impl ShutdownPhase {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Drain => "drain",
            Self::Settle => "settle",
            Self::Cancel => "cancel",
            Self::Abort => "abort",
            Self::Finalize => "finalize",
            Self::Release => "release",
        }
    }
}

/// Carvable budget dimension identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BudgetDimension {
    Steps,
    WallMs,
    Checkpoints,
    Branches,
    OutputBytes,
    CpuMillicores,
    MemoryMib,
}

impl BudgetDimension {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Steps => "steps",
            Self::WallMs => "wall_ms",
            Self::Checkpoints => "checkpoints",
            Self::Branches => "branches",
            Self::OutputBytes => "output_bytes",
            Self::CpuMillicores => "cpu_millicores",
            Self::MemoryMib => "memory_mib",
        }
    }
}

/// Declared effect classes for leased-scope effect restriction (I7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScopeEffect {
    EmitReceipt,
    DeriveChild,
    ExecuteQuery,
    AcquireDependency,
    MutateState,
}

impl ScopeEffect {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmitReceipt => "emit_receipt",
            Self::DeriveChild => "derive_child",
            Self::ExecuteQuery => "execute_query",
            Self::AcquireDependency => "acquire_dependency",
            Self::MutateState => "mutate_state",
        }
    }
}

/// Typed cancellation cause recorded for forensics and history-gate enforcement (I6, I9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelCause {
    Deadline,
    ParentCancelled(String),
    Shutdown(ShutdownPhase),
    BudgetExhausted(BudgetDimension),
    /// Drift score encoded in integer basis points (`0..=10_000`, zero floats).
    Drift {
        score_bps: u32,
    },
    Revoked {
        by: String,
    },
    Quarantine {
        trigger: String,
    },
}

impl CancelCause {
    /// Strict severity ordering (`Quarantine` highest, `Deadline` lowest).
    #[must_use]
    pub fn severity_rank(&self) -> u8 {
        match self {
            Self::Deadline => 1,
            Self::ParentCancelled(_) => 2,
            Self::Shutdown(_) => 3,
            Self::BudgetExhausted(_) => 4,
            Self::Drift { .. } => 5,
            Self::Revoked { .. } => 6,
            Self::Quarantine { .. } => 7,
        }
    }

    #[must_use]
    pub fn is_quarantine(&self) -> bool {
        matches!(self, Self::Quarantine { .. })
    }

    #[must_use]
    pub fn canonical_str(&self) -> String {
        match self {
            Self::Deadline => "deadline".to_string(),
            Self::ParentCancelled(id) => format!("parent_cancelled:{id}"),
            Self::Shutdown(phase) => format!("shutdown:{}", phase.as_str()),
            Self::BudgetExhausted(dim) => format!("budget_exhausted:{}", dim.as_str()),
            Self::Drift { score_bps } => format!("drift_bps:{score_bps}"),
            Self::Revoked { by } => format!("revoked:{by}"),
            Self::Quarantine { trigger } => format!("quarantine:{trigger}"),
        }
    }
}

impl fmt::Display for CancelCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical_str())
    }
}

/// Dual-cause cancellation record preserving `first_cause` and escalating `effective_cause`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelRecord {
    pub first_cause: CancelCause,
    pub effective_cause: CancelCause,
    pub level: CancelLevel,
    pub history: Vec<CancelCause>,
}

impl CancelRecord {
    #[must_use]
    pub fn new(cause: CancelCause, level: CancelLevel) -> Self {
        Self {
            first_cause: cause.clone(),
            effective_cause: cause.clone(),
            level,
            history: vec![cause],
        }
    }

    /// Records an additional cancellation cause:
    /// - `first_cause` remains immutable for forensic timeline reconstruction.
    /// - `effective_cause` escalates when `cause.severity_rank() > effective_cause.severity_rank()`.
    /// - `level` escalates to `Hard` if either is `Hard`.
    pub fn record(&mut self, cause: CancelCause, level: CancelLevel) {
        if cause.severity_rank() > self.effective_cause.severity_rank() {
            self.effective_cause = cause.clone();
        }
        self.level = self.level.escalate(level);
        if self.history.len() < MAX_CANCEL_HISTORY {
            self.history.push(cause);
        }
    }

    #[must_use]
    pub fn is_quarantine(&self) -> bool {
        self.effective_cause.is_quarantine()
    }

    #[must_use]
    pub fn canonical_str(&self) -> String {
        format!(
            "first={}|effective={}|level={}",
            self.first_cause.canonical_str(),
            self.effective_cause.canonical_str(),
            self.level.as_str()
        )
    }
}

/// Carvable resource budget attached to a Leased Scope (I3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeBudget {
    pub steps: u32,
    pub wall_ms: u64,
    pub checkpoints: u32,
    pub branches: u32,
    pub output_bytes: u64,
    pub cpu_millicores: u32,
    pub memory_mib: u32,
}

impl From<&AgentBudget> for ScopeBudget {
    fn from(b: &AgentBudget) -> Self {
        Self {
            steps: b.max_steps,
            wall_ms: b.max_wall_secs.saturating_mul(1_000),
            checkpoints: u32::try_from(b.max_checkpoints).unwrap_or(u32::MAX),
            branches: u32::try_from(b.max_branches).unwrap_or(u32::MAX),
            output_bytes: u64::try_from(b.max_output_bytes).unwrap_or(u64::MAX),
            cpu_millicores: b.max_cpu_millicores,
            memory_mib: b.max_memory_mib,
        }
    }
}

impl ScopeBudget {
    /// Atomically carves `requested` from `self` (carve, never copy).
    /// Fails with [`DeriveError::BudgetExhausted`] without mutating `self` if any
    /// dimension in `requested` exceeds the remaining parent allocation.
    pub fn carve(&mut self, requested: &ScopeBudget) -> Result<ScopeBudget, DeriveError> {
        if requested.steps > self.steps {
            return Err(DeriveError::BudgetExhausted(BudgetDimension::Steps));
        }
        if requested.wall_ms > self.wall_ms {
            return Err(DeriveError::BudgetExhausted(BudgetDimension::WallMs));
        }
        if requested.checkpoints > self.checkpoints {
            return Err(DeriveError::BudgetExhausted(BudgetDimension::Checkpoints));
        }
        if requested.branches > self.branches {
            return Err(DeriveError::BudgetExhausted(BudgetDimension::Branches));
        }
        if requested.output_bytes > self.output_bytes {
            return Err(DeriveError::BudgetExhausted(BudgetDimension::OutputBytes));
        }
        if requested.cpu_millicores > self.cpu_millicores {
            return Err(DeriveError::BudgetExhausted(BudgetDimension::CpuMillicores));
        }
        if requested.memory_mib > self.memory_mib {
            return Err(DeriveError::BudgetExhausted(BudgetDimension::MemoryMib));
        }

        self.steps -= requested.steps;
        self.wall_ms -= requested.wall_ms;
        self.checkpoints -= requested.checkpoints;
        self.branches -= requested.branches;
        self.output_bytes -= requested.output_bytes;
        self.cpu_millicores -= requested.cpu_millicores;
        self.memory_mib -= requested.memory_mib;
        Ok(*requested)
    }

    #[must_use]
    pub fn canonical_str(&self) -> String {
        format!(
            "steps={}|wall_ms={}|ckpt={}|br={}|out={}|cpu={}|mem={}",
            self.steps,
            self.wall_ms,
            self.checkpoints,
            self.branches,
            self.output_bytes,
            self.cpu_millicores,
            self.memory_mib
        )
    }
}

/// W3C Trace Context propagated across scope derivation (`child.trace = span_of(parent.trace)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub trace_flags: u8,
}

fn ensure_non_zero_hex(hex_slice: &str, fallback: &str) -> String {
    if hex_slice.bytes().all(|b| b == b'0') {
        fallback.to_string()
    } else {
        hex_slice.to_string()
    }
}

impl TraceContext {
    /// Creates a deterministic root trace context using SHA-384 over `seed_label`.
    #[must_use]
    pub fn new_root(seed_label: &str) -> Self {
        let digest = sha384_hex(format!("ckx-trace-root|{seed_label}").as_bytes());
        let trace_id = ensure_non_zero_hex(&digest[..32], "00000000000000000000000000000001");
        let span_id = ensure_non_zero_hex(&digest[32..48], "0000000000000001");
        Self {
            trace_id,
            span_id,
            parent_span_id: None,
            trace_flags: 0x01,
        }
    }

    /// Parses a strict W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
    pub fn parse_traceparent(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(DomainError::InvalidArgument(
                "traceparent contains control character".to_string(),
            ));
        }
        let mut parts = trimmed.split('-');
        let (Some(ver), Some(trace_id), Some(span_id), Some(flags_hex), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(DomainError::InvalidArgument(
                "traceparent must have 4 dash-separated fields".to_string(),
            ));
        };
        if ver != "00"
            || trace_id.len() != 32
            || span_id.len() != 16
            || flags_hex.len() != 2
            || !trace_id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || !span_id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || !flags_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(DomainError::InvalidArgument(format!(
                "malformed W3C traceparent '{trimmed}'"
            )));
        }
        if trace_id.bytes().all(|b| b == b'0') || span_id.bytes().all(|b| b == b'0') {
            return Err(DomainError::InvalidArgument(
                "traceparent trace_id and span_id must be non-zero".to_string(),
            ));
        }
        let trace_flags = u8::from_str_radix(flags_hex, 16)
            .map_err(|_| DomainError::InvalidArgument("invalid traceparent flags".to_string()))?;
        Ok(Self {
            trace_id: trace_id.to_string(),
            span_id: span_id.to_string(),
            parent_span_id: None,
            trace_flags,
        })
    }

    #[must_use]
    pub fn to_traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id, self.span_id, self.trace_flags
        )
    }

    /// Derives a child span sharing `trace_id` and `trace_flags`, guaranteed distinct from parent.
    #[must_use]
    pub fn child_span(&self, child_lease_id: &str, seq: u64) -> Self {
        let digest = sha384_hex(
            format!(
                "ckx-trace-span|{}|{}|{child_lease_id}|{seq}",
                self.trace_id, self.span_id
            )
            .as_bytes(),
        );
        let mut span_id = ensure_non_zero_hex(&digest[..16], "0000000000000002");
        if span_id == self.span_id {
            span_id = ensure_non_zero_hex(&digest[16..32], "0000000000000003");
        }
        Self {
            trace_id: self.trace_id.clone(),
            span_id,
            parent_span_id: Some(self.span_id.clone()),
            trace_flags: self.trace_flags,
        }
    }
}

/// Errors produced by `LEASE_DERIVE` (I1–I4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeriveError {
    NotServing(ScopePhase),
    Draining,
    Closed,
    Cancelled(CancelCause),
    AuthorityEscalation(String),
    DeadlineExceeded(String),
    BudgetExhausted(BudgetDimension),
    InvalidArgument(String),
}

impl fmt::Display for DeriveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotServing(phase) => write!(f, "cannot derive while phase is {}", phase.as_str()),
            Self::Draining => write!(f, "cannot derive while parent scope is draining (I4)"),
            Self::Closed => write!(f, "cannot derive from closed scope"),
            Self::Cancelled(cause) => write!(f, "cannot derive from cancelled scope: {cause}"),
            Self::AuthorityEscalation(msg) => write!(f, "authority escalation denied (I1): {msg}"),
            Self::DeadlineExceeded(msg) => write!(f, "deadline violation (I2): {msg}"),
            Self::BudgetExhausted(dim) => write!(f, "budget exhausted on {} (I3)", dim.as_str()),
            Self::InvalidArgument(msg) => write!(f, "invalid derive argument: {msg}"),
        }
    }
}

impl std::error::Error for DeriveError {}

/// Errors produced by bounded boot, history gate, evidence lease, and graceful shutdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeError {
    InvalidPhaseTransition {
        from: ScopePhase,
        to: ScopePhase,
    },
    QuarantineResetRequired {
        scope_urn: String,
        quarantine_receipt_sha384: String,
    },
    InvalidResetEvidence(String),
    DependencyCycle(String),
    UnknownDependency(String),
    DependencyFailed {
        dep_id: String,
        reason: String,
    },
    DigestMismatch {
        field: String,
        expected: String,
        actual: String,
    },
    EffectForbidden(ScopeEffect),
    OrphanChildrenPresent(Vec<String>),
    InvalidShutdownPlan(String),
    EvidenceDeadlineExpired,
    InvalidArgument(String),
    Domain(DomainError),
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPhaseTransition { from, to } => write!(
                f,
                "invalid scope phase transition {} -> {}",
                from.as_str(),
                to.as_str()
            ),
            Self::QuarantineResetRequired {
                scope_urn,
                quarantine_receipt_sha384,
            } => write!(
                f,
                "init refused (I9): scope '{scope_urn}' last shut down under Quarantine ({quarantine_receipt_sha384}); reset evidence required"
            ),
            Self::InvalidResetEvidence(msg) => write!(f, "invalid reset evidence (I9): {msg}"),
            Self::DependencyCycle(msg) => write!(f, "dependency cycle detected: {msg}"),
            Self::UnknownDependency(dep) => write!(f, "unknown dependency '{dep}'"),
            Self::DependencyFailed { dep_id, reason } => {
                write!(f, "dependency '{dep_id}' failed: {reason}")
            }
            Self::DigestMismatch {
                field,
                expected,
                actual,
            } => write!(
                f,
                "boot digest mismatch on {field}: expected '{expected}', got '{actual}'"
            ),
            Self::EffectForbidden(effect) => write!(
                f,
                "evidence lease forbids effect '{}' (I7: only emit_receipt allowed)",
                effect.as_str()
            ),
            Self::OrphanChildrenPresent(orphans) => write!(
                f,
                "cannot close scope while children remain open (I11): {orphans:?}"
            ),
            Self::InvalidShutdownPlan(msg) => write!(f, "invalid shutdown plan (I12): {msg}"),
            Self::EvidenceDeadlineExpired => write!(f, "evidence lease deadline expired (I8)"),
            Self::InvalidArgument(msg) => write!(f, "invalid scope argument: {msg}"),
            Self::Domain(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ScopeError {}

impl From<DomainError> for ScopeError {
    fn from(value: DomainError) -> Self {
        Self::Domain(value)
    }
}

/// Private capability witness guaranteeing [`EvidenceLeaseContract`] can only be
/// constructed inside this module with effect set `{ScopeEffect::EmitReceipt}`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EmitReceiptOnly(());

/// Restricted finalizer contract surviving parent cancellation (I7–I8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceLeaseContract {
    pub lease_id: String,
    pub scope_urn: String,
    pub trace: TraceContext,
    pub evidence_deadline_ms: u64,
    _cap: EmitReceiptOnly,
}

const EVIDENCE_ALLOWED_EFFECTS: [ScopeEffect; 1] = [ScopeEffect::EmitReceipt];

impl EvidenceLeaseContract {
    fn new(lease_id: String, scope_urn: String, trace: TraceContext, deadline_ms: u64) -> Self {
        Self {
            lease_id,
            scope_urn,
            trace,
            evidence_deadline_ms: deadline_ms,
            _cap: EmitReceiptOnly(()),
        }
    }

    #[must_use]
    pub fn allowed_effects(&self) -> &'static [ScopeEffect] {
        &EVIDENCE_ALLOWED_EFFECTS
    }

    /// Enforces leased-scope effect restriction: evidence lease may only emit receipts (I7).
    pub fn authorize_effect(&self, effect: ScopeEffect) -> Result<(), ScopeError> {
        if effect == ScopeEffect::EmitReceipt {
            Ok(())
        } else {
            Err(ScopeError::EffectForbidden(effect))
        }
    }

    /// Builds a [`ReadinessReceipt`] committing bound digests and acquired dependencies (I10).
    #[must_use]
    pub fn build_readiness_receipt(
        &self,
        capability_lock_digest: &str,
        policy_bundle_hash: &str,
        granted_dependencies: Vec<String>,
        emitted_at_unix_ms: u64,
    ) -> ReadinessReceipt {
        let traceparent = self.trace.to_traceparent();
        let state_vector = StateVector {
            presence: Presence::Present,
            valence: Valence::Positive,
            coherence: Coherence::Coherent,
            evidence_status: EvidenceStatus::Verified,
            lifecycle: LifecycleState::VerifiedHermetic,
            epoch: emitted_at_unix_ms / 1_000,
            anti_relations: Vec::new(),
        };
        let mut r = ReadinessReceipt {
            scope_urn: self.scope_urn.clone(),
            lease_id: self.lease_id.clone(),
            capability_lock_digest: capability_lock_digest.to_string(),
            policy_bundle_hash: policy_bundle_hash.to_string(),
            granted_dependencies,
            traceparent,
            emitted_at_unix_ms,
            receipt_sha384: String::new(),
            state_vector,
        };
        r.receipt_sha384 = r.canonical_digest_sha384();
        r
    }

    /// Builds an [`InitFailedReceipt`] recording rollback dependencies in reverse order.
    #[must_use]
    pub fn build_init_failed_receipt(
        &self,
        failed_phase: ScopePhase,
        reason: &str,
        cause: CancelCause,
        released_dependencies_reverse: Vec<String>,
        emitted_at_unix_ms: u64,
    ) -> InitFailedReceipt {
        let traceparent = self.trace.to_traceparent();
        let anti = if cause.is_quarantine() {
            vec![AntiRelation {
                kind: AntiRelationKind::Invalidates,
                subject_id: self.lease_id.clone(),
                target_id: self.scope_urn.clone(),
                reason: reason.to_string(),
            }]
        } else {
            Vec::new()
        };
        let state_vector = StateVector {
            presence: Presence::Present,
            valence: Valence::Negative,
            coherence: Coherence::Decoherent,
            evidence_status: EvidenceStatus::Verified,
            lifecycle: if cause.is_quarantine() {
                LifecycleState::Quarantined
            } else {
                LifecycleState::Draft
            },
            epoch: emitted_at_unix_ms / 1_000,
            anti_relations: anti,
        };
        let mut r = InitFailedReceipt {
            scope_urn: self.scope_urn.clone(),
            lease_id: self.lease_id.clone(),
            failed_phase,
            reason: reason.to_string(),
            cause,
            released_dependencies_reverse,
            traceparent,
            emitted_at_unix_ms,
            receipt_sha384: String::new(),
            state_vector,
        };
        r.receipt_sha384 = r.canonical_digest_sha384();
        r
    }

    /// Builds a [`CancelledActionReceipt`] so cancelled work always leaves evidence (I8).
    #[must_use]
    pub fn build_cancelled_action_receipt(
        &self,
        operation_digest_sha384: &str,
        cancel_record: CancelRecord,
        emitted_at_unix_ms: u64,
    ) -> CancelledActionReceipt {
        let traceparent = self.trace.to_traceparent();
        let is_q = cancel_record.is_quarantine();
        let anti = if is_q {
            vec![AntiRelation {
                kind: AntiRelationKind::Invalidates,
                subject_id: self.lease_id.clone(),
                target_id: self.scope_urn.clone(),
                reason: cancel_record.effective_cause.canonical_str(),
            }]
        } else {
            Vec::new()
        };
        let state_vector = StateVector {
            presence: Presence::Present,
            valence: Valence::Negative,
            coherence: if is_q {
                Coherence::Decoherent
            } else {
                Coherence::Coherent
            },
            evidence_status: EvidenceStatus::Verified,
            lifecycle: if is_q {
                LifecycleState::Quarantined
            } else {
                LifecycleState::Draft
            },
            epoch: emitted_at_unix_ms / 1_000,
            anti_relations: anti,
        };
        let mut r = CancelledActionReceipt {
            scope_urn: self.scope_urn.clone(),
            lease_id: self.lease_id.clone(),
            operation_digest_sha384: operation_digest_sha384.to_string(),
            cancel_record,
            traceparent,
            emitted_at_unix_ms,
            receipt_sha384: String::new(),
            state_vector,
        };
        r.receipt_sha384 = r.canonical_digest_sha384();
        r
    }

    /// Builds a [`ShutdownReceipt`] consumed by the next informed boot (I8, I9).
    #[must_use]
    pub fn build_shutdown_receipt(
        &self,
        cancel_record: CancelRecord,
        child_outcomes: Vec<ChildOutcome>,
        released_dependencies_reverse: Vec<String>,
        emitted_at_unix_ms: u64,
    ) -> ShutdownReceipt {
        let traceparent = self.trace.to_traceparent();
        let is_q = cancel_record.is_quarantine();
        let anti = if is_q {
            vec![AntiRelation {
                kind: AntiRelationKind::Invalidates,
                subject_id: self.lease_id.clone(),
                target_id: self.scope_urn.clone(),
                reason: cancel_record.effective_cause.canonical_str(),
            }]
        } else {
            Vec::new()
        };
        let state_vector = StateVector {
            presence: Presence::Present,
            valence: if is_q {
                Valence::Negative
            } else {
                Valence::Neutral
            },
            coherence: if is_q {
                Coherence::Decoherent
            } else {
                Coherence::Coherent
            },
            evidence_status: EvidenceStatus::Verified,
            lifecycle: if is_q {
                LifecycleState::Quarantined
            } else {
                LifecycleState::VerifiedHermetic
            },
            epoch: emitted_at_unix_ms / 1_000,
            anti_relations: anti,
        };
        let mut r = ShutdownReceipt {
            scope_urn: self.scope_urn.clone(),
            lease_id: self.lease_id.clone(),
            cancel_record,
            child_outcomes,
            released_dependencies_reverse,
            traceparent,
            emitted_at_unix_ms,
            receipt_sha384: String::new(),
            state_vector,
        };
        r.receipt_sha384 = r.canonical_digest_sha384();
        r
    }
}

/// Receipt emitted upon reaching [`ScopePhase::Ready`] (I10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessReceipt {
    pub scope_urn: String,
    pub lease_id: String,
    pub capability_lock_digest: String,
    pub policy_bundle_hash: String,
    pub granted_dependencies: Vec<String>,
    pub traceparent: String,
    pub emitted_at_unix_ms: u64,
    pub receipt_sha384: String,
    pub state_vector: StateVector,
}

impl ReadinessReceipt {
    #[must_use]
    pub fn canonical_digest_sha384(&self) -> String {
        let payload = format!(
            "ready|scope={}|lease={}|lock={}|policy={}|deps={}|tp={}|ts={}",
            self.scope_urn,
            self.lease_id,
            self.capability_lock_digest,
            self.policy_bundle_hash,
            self.granted_dependencies.join(","),
            self.traceparent,
            self.emitted_at_unix_ms
        );
        sha384_hex(payload.as_bytes())
    }
}

/// Receipt emitted when bounded boot fails and acquired dependencies are rolled back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitFailedReceipt {
    pub scope_urn: String,
    pub lease_id: String,
    pub failed_phase: ScopePhase,
    pub reason: String,
    pub cause: CancelCause,
    pub released_dependencies_reverse: Vec<String>,
    pub traceparent: String,
    pub emitted_at_unix_ms: u64,
    pub receipt_sha384: String,
    pub state_vector: StateVector,
}

impl InitFailedReceipt {
    #[must_use]
    pub fn canonical_digest_sha384(&self) -> String {
        let payload = format!(
            "init_failed|scope={}|lease={}|phase={}|reason={}|cause={}|released={}|tp={}|ts={}",
            self.scope_urn,
            self.lease_id,
            self.failed_phase.as_str(),
            self.reason,
            self.cause.canonical_str(),
            self.released_dependencies_reverse.join(","),
            self.traceparent,
            self.emitted_at_unix_ms
        );
        sha384_hex(payload.as_bytes())
    }
}

/// Receipt emitted when an in-flight or queued operation is cancelled (I8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelledActionReceipt {
    pub scope_urn: String,
    pub lease_id: String,
    pub operation_digest_sha384: String,
    pub cancel_record: CancelRecord,
    pub traceparent: String,
    pub emitted_at_unix_ms: u64,
    pub receipt_sha384: String,
    pub state_vector: StateVector,
}

impl CancelledActionReceipt {
    #[must_use]
    pub fn canonical_digest_sha384(&self) -> String {
        let payload = format!(
            "cancelled_action|scope={}|lease={}|op={}|{}|tp={}|ts={}",
            self.scope_urn,
            self.lease_id,
            self.operation_digest_sha384,
            self.cancel_record.canonical_str(),
            self.traceparent,
            self.emitted_at_unix_ms
        );
        sha384_hex(payload.as_bytes())
    }
}

/// Per-child outcome recorded inside a [`ShutdownReceipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildOutcome {
    pub child_lease_id: String,
    pub scope_urn: String,
    pub final_phase: ScopePhase,
    pub cancel_record: Option<CancelRecord>,
    pub completed_cleanly: bool,
}

impl ChildOutcome {
    #[must_use]
    pub fn canonical_str(&self) -> String {
        let cause = self
            .cancel_record
            .as_ref()
            .map(CancelRecord::canonical_str)
            .unwrap_or_else(|| "none".to_string());
        format!(
            "{}:{}:{}:clean={}:{}",
            self.child_lease_id,
            self.scope_urn,
            self.final_phase.as_str(),
            self.completed_cleanly,
            cause
        )
    }
}

/// Receipt emitted during the `Finalize` shutdown phase via the detached evidence lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownReceipt {
    pub scope_urn: String,
    pub lease_id: String,
    pub cancel_record: CancelRecord,
    pub child_outcomes: Vec<ChildOutcome>,
    pub released_dependencies_reverse: Vec<String>,
    pub traceparent: String,
    pub emitted_at_unix_ms: u64,
    pub receipt_sha384: String,
    pub state_vector: StateVector,
}

impl ShutdownReceipt {
    #[must_use]
    pub fn canonical_digest_sha384(&self) -> String {
        let children = self
            .child_outcomes
            .iter()
            .map(ChildOutcome::canonical_str)
            .collect::<Vec<_>>()
            .join(";");
        let payload = format!(
            "shutdown|scope={}|lease={}|{}|children={}|released={}|tp={}|ts={}",
            self.scope_urn,
            self.lease_id,
            self.cancel_record.canonical_str(),
            children,
            self.released_dependencies_reverse.join(","),
            self.traceparent,
            self.emitted_at_unix_ms
        );
        sha384_hex(payload.as_bytes())
    }
}

/// Explicit human-approved reset evidence required to boot after a `Quarantine` shutdown (I9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetEvidence {
    pub scope_urn: String,
    pub quarantined_receipt_sha384: String,
    pub approved_by_actor: String,
    pub reason: String,
    pub issued_at_unix_ms: u64,
    pub reset_sha384: String,
}

impl ResetEvidence {
    pub fn new(
        scope_urn: impl Into<String>,
        quarantined_receipt_sha384: impl Into<String>,
        approved_by_actor: impl Into<String>,
        reason: impl Into<String>,
        issued_at_unix_ms: u64,
    ) -> Result<Self, ScopeError> {
        let scope_urn = scope_urn.into();
        let quarantined_receipt_sha384 = quarantined_receipt_sha384.into();
        let approved_by_actor = approved_by_actor.into();
        let reason = reason.into();
        if scope_urn.trim().is_empty()
            || quarantined_receipt_sha384.trim().is_empty()
            || approved_by_actor.trim().is_empty()
            || reason.trim().is_empty()
        {
            return Err(ScopeError::InvalidResetEvidence(
                "all reset evidence fields must be non-empty".to_string(),
            ));
        }
        let mut ev = Self {
            scope_urn,
            quarantined_receipt_sha384,
            approved_by_actor,
            reason,
            issued_at_unix_ms,
            reset_sha384: String::new(),
        };
        ev.reset_sha384 = ev.canonical_digest_sha384();
        Ok(ev)
    }

    #[must_use]
    pub fn canonical_digest_sha384(&self) -> String {
        let payload = format!(
            "reset|scope={}|q_receipt={}|actor={}|reason={}|ts={}",
            self.scope_urn,
            self.quarantined_receipt_sha384,
            self.approved_by_actor,
            self.reason,
            self.issued_at_unix_ms
        );
        sha384_hex(payload.as_bytes())
    }

    /// Verifies digest integrity, scope match, and binding to the quarantined shutdown receipt.
    pub fn validate_against(
        &self,
        scope_urn: &str,
        last_shutdown: &ShutdownReceipt,
    ) -> Result<(), ScopeError> {
        if self.reset_sha384 != self.canonical_digest_sha384() {
            return Err(ScopeError::InvalidResetEvidence(
                "reset_sha384 digest tampered".to_string(),
            ));
        }
        if self.scope_urn != scope_urn {
            return Err(ScopeError::InvalidResetEvidence(format!(
                "reset scope '{}' does not match booting scope '{scope_urn}'",
                self.scope_urn
            )));
        }
        if self.quarantined_receipt_sha384 != last_shutdown.receipt_sha384 {
            return Err(ScopeError::InvalidResetEvidence(
                "reset evidence does not bind to the last quarantined ShutdownReceipt".to_string(),
            ));
        }
        if self.approved_by_actor.trim().is_empty() || self.reason.trim().is_empty() {
            return Err(ScopeError::InvalidResetEvidence(
                "approved_by_actor and reason must be non-empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// Dependency specification acquired in topological order during bounded boot (I10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyGrant {
    pub dep_id: String,
    pub lease_id: String,
    pub depends_on: Vec<String>,
    pub init_deadline_ms: u64,
}

/// Computes a deterministic Kahn topological ordering of `deps`.
/// Rejects duplicate IDs, unknown dependencies, and dependency cycles.
pub fn topological_order_deps(deps: &[DependencyGrant]) -> Result<Vec<String>, ScopeError> {
    let mut all_ids: BTreeSet<String> = BTreeSet::new();
    for d in deps {
        if d.dep_id.trim().is_empty() {
            return Err(ScopeError::InvalidArgument(
                "dependency dep_id must be non-empty".to_string(),
            ));
        }
        if !all_ids.insert(d.dep_id.clone()) {
            return Err(ScopeError::InvalidArgument(format!(
                "duplicate dependency '{}'",
                d.dep_id
            )));
        }
    }

    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for id in &all_ids {
        in_degree.insert(id.clone(), 0);
        dependents.insert(id.clone(), Vec::new());
    }

    for d in deps {
        for req in &d.depends_on {
            if !all_ids.contains(req) {
                return Err(ScopeError::UnknownDependency(format!(
                    "'{}' depends on unknown '{req}'",
                    d.dep_id
                )));
            }
            if req == &d.dep_id {
                return Err(ScopeError::DependencyCycle(format!(
                    "self-cycle on '{}'",
                    d.dep_id
                )));
            }
            dependents
                .entry(req.clone())
                .or_default()
                .push(d.dep_id.clone());
            if let Some(deg) = in_degree.get_mut(&d.dep_id) {
                *deg += 1;
            }
        }
    }

    let mut queue: VecDeque<String> = in_degree
        .iter()
        .filter(|(_, deg)| **deg == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut ordered = Vec::with_capacity(deps.len());

    while let Some(node) = queue.pop_front() {
        ordered.push(node.clone());
        if let Some(children) = dependents.get(&node) {
            let mut sorted = children.clone();
            sorted.sort();
            for ch in sorted {
                if let Some(deg) = in_degree.get_mut(&ch) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        queue.push_back(ch);
                    }
                }
            }
        }
    }

    if ordered.len() != deps.len() {
        return Err(ScopeError::DependencyCycle(
            "cycle prevents topological dependency ordering".to_string(),
        ));
    }
    Ok(ordered)
}

/// Inputs required for bounded informed boot (I9–I10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootInputs {
    pub capability_lock_digest: String,
    pub expected_capability_lock_digest: String,
    pub policy_bundle_hash: String,
    pub expected_policy_bundle_hash: String,
    pub last_shutdown_receipt: Option<ShutdownReceipt>,
    pub reset_evidence: Option<ResetEvidence>,
    pub init_deadline_ms: u64,
    pub dependencies: Vec<DependencyGrant>,
}

/// Shutdown phase budget plan enforcing `Σ phase_budgets ≤ shutdown_deadline` (I12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownPlan {
    pub shutdown_deadline_ms: u64,
    pub settle_ms: u64,
    pub cancel_ms: u64,
    pub abort_ms: u64,
    pub finalize_ms: u64,
    pub release_ms: u64,
}

impl ShutdownPlan {
    #[must_use]
    pub fn default_standard() -> Self {
        Self {
            shutdown_deadline_ms: 10_000,
            settle_ms: 4_000,
            cancel_ms: 2_000,
            abort_ms: 1_500,
            finalize_ms: 1_500,
            release_ms: 1_000,
        }
    }

    pub fn validate(&self) -> Result<(), ScopeError> {
        if self.shutdown_deadline_ms == 0 {
            return Err(ScopeError::InvalidShutdownPlan(
                "shutdown_deadline_ms must be > 0".to_string(),
            ));
        }
        if self.finalize_ms == 0 {
            return Err(ScopeError::InvalidShutdownPlan(
                "finalize_ms must be > 0 so ShutdownReceipt can be emitted".to_string(),
            ));
        }
        let sum = self
            .settle_ms
            .checked_add(self.cancel_ms)
            .and_then(|v| v.checked_add(self.abort_ms))
            .and_then(|v| v.checked_add(self.finalize_ms))
            .and_then(|v| v.checked_add(self.release_ms))
            .ok_or_else(|| {
                ScopeError::InvalidShutdownPlan("phase budget sum overflowed u64".to_string())
            })?;
        if sum > self.shutdown_deadline_ms {
            return Err(ScopeError::InvalidShutdownPlan(format!(
                "phase budget sum {sum}ms exceeds shutdown_deadline_ms {}ms",
                self.shutdown_deadline_ms
            )));
        }
        Ok(())
    }
}

/// Pull-based heartbeat & remote revocation tracker (`heartbeat_missed > 3` backstop, I5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatTracker {
    pub heartbeat_interval_ms: u64,
    pub max_missed: u32,
    pub missed_count: u32,
    pub last_ack_unix_ms: u64,
    pub revoked_remotely: bool,
}

impl HeartbeatTracker {
    #[must_use]
    pub fn new(heartbeat_interval_ms: u64, start_unix_ms: u64) -> Self {
        Self {
            heartbeat_interval_ms: heartbeat_interval_ms.max(1),
            max_missed: 3,
            missed_count: 0,
            last_ack_unix_ms: start_unix_ms,
            revoked_remotely: false,
        }
    }

    /// Evaluates one heartbeat tick. Returns a [`CancelCause`] when remote revocation
    /// arrives OR when `missed_count > max_missed` OR elapsed silence exceeds `max_missed * interval`.
    pub fn record_tick(
        &mut self,
        now_unix_ms: u64,
        acked: bool,
        remote_revoked: bool,
    ) -> Option<CancelCause> {
        if remote_revoked {
            self.revoked_remotely = true;
            return Some(CancelCause::Revoked {
                by: "remote-heartbeat".to_string(),
            });
        }
        if acked {
            self.missed_count = 0;
            self.last_ack_unix_ms = now_unix_ms;
            return None;
        }
        self.missed_count = self.missed_count.saturating_add(1);
        let elapsed = now_unix_ms.saturating_sub(self.last_ack_unix_ms);
        let max_silence = self
            .heartbeat_interval_ms
            .saturating_mul(u64::from(self.max_missed));
        if self.missed_count > self.max_missed || elapsed > max_silence {
            Some(CancelCause::ParentCancelled("heartbeat-missed".to_string()))
        } else {
            None
        }
    }
}

/// Configuration for creating a root [`ScopeLease`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeLeaseConfig {
    pub lease_id: String,
    pub scope_urn: String,
    pub kind: LeaseKind,
    pub authority: CapabilityLease,
    pub deadline_remaining_ms: u64,
    pub evidence_deadline_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub revocable_by: Vec<String>,
    pub budget: ScopeBudget,
    pub trace: TraceContext,
    pub now_unix_ms: u64,
}

/// Attenuation specification passed to [`ScopeLease::derive`] (`LEASE_DERIVE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeAttenuation {
    pub child_lease_id: String,
    pub child_scope_urn: String,
    pub kind: LeaseKind,
    pub authority: CapabilityLease,
    pub requested_deadline_ms: u64,
    pub budget: ScopeBudget,
    pub evidence_deadline_ms: u64,
    pub revocable_by: Vec<String>,
}

/// Pure Leased Scope tree node enforcing invariants I1–I12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeLease {
    pub lease_id: String,
    pub parent_urn: Option<String>,
    pub scope_urn: String,
    pub kind: LeaseKind,
    pub authority: CapabilityLease,
    pub deadline_remaining_ms: u64,
    pub evidence_deadline_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub heartbeat_due_unix_ms: u64,
    pub revocable_by: Vec<String>,
    pub budget_initial: ScopeBudget,
    pub budget_remaining: ScopeBudget,
    pub trace: TraceContext,
    pub phase: ScopePhase,
    pub cancel_record: Option<CancelRecord>,
    pub granted_dependencies: Vec<String>,
    pub readiness_receipt: Option<ReadinessReceipt>,
    pub children_phases: BTreeMap<String, ScopePhase>,
    derive_seq: u64,
}

impl ScopeLease {
    /// Creates a root [`ScopeLease`] in [`ScopePhase::Declared`].
    pub fn new_root(cfg: ScopeLeaseConfig, now_unix_s: u64) -> Result<Self, ScopeError> {
        if cfg.lease_id.trim().is_empty() || cfg.scope_urn.trim().is_empty() {
            return Err(ScopeError::InvalidArgument(
                "lease_id and scope_urn must be non-empty".to_string(),
            ));
        }
        if cfg.deadline_remaining_ms == 0 {
            return Err(ScopeError::InvalidArgument(
                "deadline_remaining_ms must be > 0".to_string(),
            ));
        }
        if cfg.evidence_deadline_ms == 0 {
            return Err(ScopeError::InvalidArgument(
                "evidence_deadline_ms must be > 0".to_string(),
            ));
        }
        validate_capability_lease(&cfg.authority, now_unix_s)?;
        let hb_interval = cfg.heartbeat_interval_ms.max(1);
        Ok(Self {
            lease_id: cfg.lease_id,
            parent_urn: None,
            scope_urn: cfg.scope_urn,
            kind: cfg.kind,
            authority: cfg.authority,
            deadline_remaining_ms: cfg.deadline_remaining_ms,
            evidence_deadline_ms: cfg.evidence_deadline_ms,
            heartbeat_interval_ms: hb_interval,
            heartbeat_due_unix_ms: cfg.now_unix_ms.saturating_add(hb_interval),
            revocable_by: cfg.revocable_by,
            budget_initial: cfg.budget,
            budget_remaining: cfg.budget,
            trace: cfg.trace,
            phase: ScopePhase::Declared,
            cancel_record: None,
            granted_dependencies: Vec::new(),
            readiness_receipt: None,
            children_phases: BTreeMap::new(),
            derive_seq: 0,
        })
    }

    /// Enforces boot-time Quarantine History Gate (I9):
    /// `last_shutdown.effective_cause = Quarantine ∧ ¬reset_evidence ⟹ init_refused`.
    pub fn check_history_gate(
        scope_urn: &str,
        last_shutdown: Option<&ShutdownReceipt>,
        reset: Option<&ResetEvidence>,
    ) -> Result<(), ScopeError> {
        let Some(last) = last_shutdown else {
            return Ok(());
        };
        if !last.cancel_record.is_quarantine() {
            return Ok(());
        }
        let Some(ev) = reset else {
            return Err(ScopeError::QuarantineResetRequired {
                scope_urn: scope_urn.to_string(),
                quarantine_receipt_sha384: last.receipt_sha384.clone(),
            });
        };
        ev.validate_against(scope_urn, last)
    }

    pub fn begin_resolving(&mut self) -> Result<(), ScopeError> {
        if self.phase != ScopePhase::Declared {
            return Err(ScopeError::InvalidPhaseTransition {
                from: self.phase,
                to: ScopePhase::Resolving,
            });
        }
        self.phase = ScopePhase::Resolving;
        Ok(())
    }

    pub fn record_dependency_granted(
        &mut self,
        dep_id: impl Into<String>,
    ) -> Result<(), ScopeError> {
        if self.phase != ScopePhase::Resolving {
            return Err(ScopeError::InvalidPhaseTransition {
                from: self.phase,
                to: ScopePhase::Resolving,
            });
        }
        let id = dep_id.into();
        if !self.granted_dependencies.contains(&id) {
            self.granted_dependencies.push(id);
        }
        Ok(())
    }

    pub fn mark_verified(
        &mut self,
        capability_lock_digest: &str,
        expected_capability_lock_digest: &str,
        policy_bundle_hash: &str,
        expected_policy_bundle_hash: &str,
    ) -> Result<(), ScopeError> {
        if self.phase != ScopePhase::Resolving {
            return Err(ScopeError::InvalidPhaseTransition {
                from: self.phase,
                to: ScopePhase::Verified,
            });
        }
        if capability_lock_digest != expected_capability_lock_digest {
            return Err(ScopeError::DigestMismatch {
                field: "capability_lock_digest".to_string(),
                expected: expected_capability_lock_digest.to_string(),
                actual: capability_lock_digest.to_string(),
            });
        }
        if policy_bundle_hash != expected_policy_bundle_hash {
            return Err(ScopeError::DigestMismatch {
                field: "policy_bundle_hash".to_string(),
                expected: expected_policy_bundle_hash.to_string(),
                actual: policy_bundle_hash.to_string(),
            });
        }
        self.phase = ScopePhase::Verified;
        Ok(())
    }

    /// Transitions `Verified -> Ready` after verifying every declared dependency was granted (I10).
    pub fn mark_ready(
        &mut self,
        expected_deps: &[String],
        capability_lock_digest: &str,
        policy_bundle_hash: &str,
        now_unix_ms: u64,
    ) -> Result<ReadinessReceipt, ScopeError> {
        if self.phase != ScopePhase::Verified {
            return Err(ScopeError::InvalidPhaseTransition {
                from: self.phase,
                to: ScopePhase::Ready,
            });
        }
        for dep in expected_deps {
            if !self.granted_dependencies.contains(dep) {
                return Err(ScopeError::DependencyFailed {
                    dep_id: dep.clone(),
                    reason: "required dependency was not granted before Ready (I10)".to_string(),
                });
            }
        }
        let ev = self.evidence_lease(self.evidence_deadline_ms)?;
        let receipt = ev.build_readiness_receipt(
            capability_lock_digest,
            policy_bundle_hash,
            self.granted_dependencies.clone(),
            now_unix_ms,
        );
        self.readiness_receipt = Some(receipt.clone());
        self.phase = ScopePhase::Ready;
        Ok(receipt)
    }

    pub fn mark_serving(&mut self) -> Result<(), ScopeError> {
        if self.phase != ScopePhase::Ready || self.readiness_receipt.is_none() {
            return Err(ScopeError::InvalidPhaseTransition {
                from: self.phase,
                to: ScopePhase::Serving,
            });
        }
        self.phase = ScopePhase::Serving;
        Ok(())
    }

    /// Aborts boot, reverses acquired dependencies for release, emits [`InitFailedReceipt`],
    /// and transitions to [`ScopePhase::Closed`].
    pub fn fail_init_and_rollback(
        &mut self,
        reason: &str,
        cause: CancelCause,
        now_unix_ms: u64,
    ) -> InitFailedReceipt {
        let failed_phase = self.phase;
        let mut released_rev = self.granted_dependencies.clone();
        released_rev.reverse();
        self.cancel(cause.clone(), CancelLevel::Hard);
        self.phase = ScopePhase::Closed;
        let ev = EvidenceLeaseContract::new(
            self.lease_id.clone(),
            self.scope_urn.clone(),
            self.trace.clone(),
            self.evidence_deadline_ms,
        );
        ev.build_init_failed_receipt(failed_phase, reason, cause, released_rev, now_unix_ms)
    }

    /// Derives a child scope in [`ScopePhase::Serving`] strictly bounded by `self` (I1–I4).
    pub fn derive(
        &mut self,
        att: &ScopeAttenuation,
        now_unix_s: u64,
        elapsed_ms: u64,
    ) -> Result<ScopeLease, DeriveError> {
        self.derive_with_phase(att, now_unix_s, elapsed_ms, ScopePhase::Serving)
    }

    /// Derives a child scope starting in [`ScopePhase::Declared`] for children that run
    /// their own bounded boot sequence (I1–I4).
    pub fn derive_declared(
        &mut self,
        att: &ScopeAttenuation,
        now_unix_s: u64,
        elapsed_ms: u64,
    ) -> Result<ScopeLease, DeriveError> {
        self.derive_with_phase(att, now_unix_s, elapsed_ms, ScopePhase::Declared)
    }

    fn derive_with_phase(
        &mut self,
        att: &ScopeAttenuation,
        now_unix_s: u64,
        elapsed_ms: u64,
        initial_phase: ScopePhase,
    ) -> Result<ScopeLease, DeriveError> {
        match self.phase {
            ScopePhase::Draining => return Err(DeriveError::Draining),
            ScopePhase::Closed => return Err(DeriveError::Closed),
            ScopePhase::Serving => {}
            other => return Err(DeriveError::NotServing(other)),
        }
        if let Some(rec) = &self.cancel_record {
            return Err(DeriveError::Cancelled(rec.effective_cause.clone()));
        }
        if att.child_lease_id.trim().is_empty() || att.child_scope_urn.trim().is_empty() {
            return Err(DeriveError::InvalidArgument(
                "child_lease_id and child_scope_urn must be non-empty".to_string(),
            ));
        }
        if att.evidence_deadline_ms == 0 {
            return Err(DeriveError::InvalidArgument(
                "child evidence_deadline_ms must be > 0".to_string(),
            ));
        }
        // I2: child evidence deadline <= parent evidence deadline.
        if att.evidence_deadline_ms > self.evidence_deadline_ms {
            return Err(DeriveError::DeadlineExceeded(
                "child evidence_deadline_ms exceeds parent evidence_deadline_ms".to_string(),
            ));
        }
        let parent_rem = self.deadline_remaining_ms.saturating_sub(elapsed_ms);
        if parent_rem == 0 {
            return Err(DeriveError::DeadlineExceeded(
                "parent scope has zero remaining deadline".to_string(),
            ));
        }
        if att.requested_deadline_ms == 0 {
            return Err(DeriveError::DeadlineExceeded(
                "child requested_deadline_ms must be > 0".to_string(),
            ));
        }

        // I1: capability attenuation only.
        let child_authority =
            attenuate_capability_lease(&self.authority, &att.authority, now_unix_s)
                .map_err(|e| DeriveError::AuthorityEscalation(e.to_string()))?;

        // I3: atomic budget carve (never copy).
        let carved = self.budget_remaining.carve(&att.budget)?;

        // I2: child deadline <= parent remaining deadline.
        let child_deadline = parent_rem.min(att.requested_deadline_ms);

        // child.trace = span_of(parent.trace).
        self.derive_seq = self.derive_seq.saturating_add(1);
        let child_trace = self.trace.child_span(&att.child_lease_id, self.derive_seq);

        self.children_phases
            .insert(att.child_lease_id.clone(), initial_phase);

        Ok(ScopeLease {
            lease_id: att.child_lease_id.clone(),
            parent_urn: Some(self.scope_urn.clone()),
            scope_urn: att.child_scope_urn.clone(),
            kind: att.kind,
            authority: child_authority,
            deadline_remaining_ms: child_deadline,
            evidence_deadline_ms: att.evidence_deadline_ms,
            heartbeat_interval_ms: self.heartbeat_interval_ms,
            heartbeat_due_unix_ms: self.heartbeat_due_unix_ms,
            revocable_by: att.revocable_by.clone(),
            budget_initial: carved,
            budget_remaining: carved,
            trace: child_trace,
            phase: initial_phase,
            cancel_record: None,
            granted_dependencies: Vec::new(),
            readiness_receipt: None,
            children_phases: BTreeMap::new(),
            derive_seq: 0,
        })
    }

    /// Cancels this scope with dual-cause recording (`first_cause` immutable, `effective_cause`
    /// escalated by severity rank) (I6).
    pub fn cancel(&mut self, cause: CancelCause, level: CancelLevel) {
        match &mut self.cancel_record {
            None => self.cancel_record = Some(CancelRecord::new(cause, level)),
            Some(rec) => rec.record(cause, level),
        }
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel_record.is_some()
    }

    /// Returns a detached [`EvidenceLeaseContract`] whose effect set is `{EmitReceipt}` (I7–I8).
    /// Succeeds even after cancellation, drain, or close.
    pub fn evidence_lease(&self, deadline_ms: u64) -> Result<EvidenceLeaseContract, ScopeError> {
        if deadline_ms == 0 {
            return Err(ScopeError::InvalidArgument(
                "evidence deadline_ms must be > 0".to_string(),
            ));
        }
        Ok(EvidenceLeaseContract::new(
            self.lease_id.clone(),
            self.scope_urn.clone(),
            self.trace.clone(),
            deadline_ms,
        ))
    }

    /// Transitions into `Draining` (phase 1 of graceful shutdown), blocking new derivations (I4).
    pub fn begin_drain(&mut self) {
        if self.phase != ScopePhase::Closed {
            self.phase = ScopePhase::Draining;
        }
        self.cancel(
            CancelCause::Shutdown(ShutdownPhase::Drain),
            CancelLevel::Soft,
        );
    }

    /// Records a derived child scope as closed (enabling I11 verification).
    pub fn record_child_closed(&mut self, child_lease_id: &str) {
        if let Some(st) = self.children_phases.get_mut(child_lease_id) {
            *st = ScopePhase::Closed;
        }
    }

    /// Validates shutdown plan (I12) and enforces no-orphans (I11) before closing.
    /// Returns acquired dependency IDs in strict reverse order for release.
    pub fn complete_close(&mut self, plan: &ShutdownPlan) -> Result<Vec<String>, ScopeError> {
        plan.validate()?;
        let orphans: Vec<String> = self
            .children_phases
            .iter()
            .filter(|(_, phase)| **phase != ScopePhase::Closed)
            .map(|(id, _)| id.clone())
            .collect();
        if !orphans.is_empty() {
            return Err(ScopeError::OrphanChildrenPresent(orphans));
        }
        self.phase = ScopePhase::Closed;
        let mut released_rev = self.granted_dependencies.clone();
        released_rev.reverse();
        Ok(released_rev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CacheTrustTier;

    fn base_cap_lease(pool: CacheTrustTier, exp: u64) -> CapabilityLease {
        CapabilityLease {
            lease_id: "cap-root".to_string(),
            issuer_spiffe_id: "spiffe://ckodex.internal/ci/protected/issuer".to_string(),
            subject_spiffe_id: "spiffe://ckodex.internal/ci/protected/runner".to_string(),
            allowed_pool: pool,
            allowed_secret_schemes: vec!["vault://".to_string(), "env://".to_string()],
            allow_network: true,
            allowed_mounts: vec!["/workspace/".to_string()],
            issued_at_unix_s: 100,
            expires_at_unix_s: exp,
            parent_lease_sha384: None,
        }
    }

    fn base_budget() -> ScopeBudget {
        ScopeBudget {
            steps: 100,
            wall_ms: 60_000,
            checkpoints: 50,
            branches: 8,
            output_bytes: 1_048_576,
            cpu_millicores: 4_000,
            memory_mib: 4_096,
        }
    }

    fn boot_serving_root() -> ScopeLease {
        let mut scope = ScopeLease::new_root(
            ScopeLeaseConfig {
                lease_id: "lease-root".to_string(),
                scope_urn: "urn:ckx:scope:root".to_string(),
                kind: LeaseKind::Context,
                authority: base_cap_lease(CacheTrustTier::ProtectedRw, 1_000),
                deadline_remaining_ms: 30_000,
                evidence_deadline_ms: 2_000,
                heartbeat_interval_ms: 500,
                revocable_by: vec!["spiffe://ckodex.internal/gate".to_string()],
                budget: base_budget(),
                trace: TraceContext::new_root("root"),
                now_unix_ms: 100_000,
            },
            200,
        )
        .unwrap();
        scope.begin_resolving().unwrap();
        scope.record_dependency_granted("dep-a").unwrap();
        scope
            .mark_verified("lock-1", "lock-1", "pol-1", "pol-1")
            .unwrap();
        let _r = scope
            .mark_ready(&["dep-a".to_string()], "lock-1", "pol-1", 100_100)
            .unwrap();
        scope.mark_serving().unwrap();
        scope
    }

    fn child_att(id: &str, budget: ScopeBudget, deadline_ms: u64) -> ScopeAttenuation {
        ScopeAttenuation {
            child_lease_id: id.to_string(),
            child_scope_urn: format!("urn:ckx:scope:{id}"),
            kind: LeaseKind::Capability,
            authority: CapabilityLease {
                lease_id: format!("cap-{id}"),
                allowed_pool: CacheTrustTier::IsolatedPrRo,
                allowed_secret_schemes: vec!["vault://".to_string()],
                allow_network: false,
                allowed_mounts: vec!["/workspace/sub".to_string()],
                expires_at_unix_s: 800,
                ..base_cap_lease(CacheTrustTier::IsolatedPrRo, 800)
            },
            requested_deadline_ms: deadline_ms,
            budget,
            evidence_deadline_ms: 1_000,
            revocable_by: vec!["spiffe://ckodex.internal/gate".to_string()],
        }
    }

    #[test]
    fn i1_i2_i3_derivation_attenuates_clamps_deadline_carves_budget_and_derives_span() {
        let mut parent = boot_serving_root();
        let half = ScopeBudget {
            steps: 60,
            wall_ms: 30_000,
            checkpoints: 20,
            branches: 4,
            output_bytes: 500_000,
            cpu_millicores: 2_000,
            memory_mib: 2_048,
        };
        let child = parent
            .derive(&child_att("c1", half, 99_000), 250, 5_000)
            .unwrap();

        // I1: parent_lease_sha384 linked and pool narrowed
        assert!(child.authority.parent_lease_sha384.is_some());
        assert_eq!(child.authority.allowed_pool, CacheTrustTier::IsolatedPrRo);
        // I2: child deadline clamped to parent remaining (30_000 - 5_000 = 25_000)
        assert_eq!(child.deadline_remaining_ms, 25_000);
        // I2 adversarial: child evidence deadline exceeding parent fails closed without carving budget
        let mut bad_ev = child_att("c-ev", ScopeBudget { steps: 1, ..half }, 5_000);
        bad_ev.evidence_deadline_ms = parent.evidence_deadline_ms + 1;
        assert!(matches!(
            parent.derive(&bad_ev, 250, 5_000),
            Err(DeriveError::DeadlineExceeded(_))
        ));
        assert_eq!(parent.budget_remaining.steps, 40);
        // I3: budget carved atomically
        assert_eq!(parent.budget_remaining.steps, 40);
        assert_eq!(child.budget_remaining.steps, 60);
        // Trace derived
        assert_eq!(child.trace.trace_id, parent.trace.trace_id);
        assert_ne!(child.trace.span_id, parent.trace.span_id);
        assert_eq!(
            child.trace.parent_span_id.as_deref(),
            Some(parent.trace.span_id.as_str())
        );

        // I3 adversarial: second child exceeding remaining steps leaves parent untouched
        let too_big = ScopeBudget { steps: 41, ..half };
        assert!(matches!(
            parent.derive(&child_att("c2", too_big, 5_000), 250, 5_000),
            Err(DeriveError::BudgetExhausted(BudgetDimension::Steps))
        ));
        assert_eq!(parent.budget_remaining.steps, 40);

        // I1 adversarial: escalating allow_network or pool fails closed
        let mut esc = child_att("c3", ScopeBudget { steps: 1, ..half }, 5_000);
        esc.authority
            .allowed_secret_schemes
            .push("aws+sm://".to_string());
        assert!(matches!(
            parent.derive(&esc, 250, 5_000),
            Err(DeriveError::AuthorityEscalation(_))
        ));
    }

    #[test]
    fn i4_derive_while_draining_or_closed_is_denied() {
        let mut parent = boot_serving_root();
        let small = ScopeBudget {
            steps: 5,
            wall_ms: 1_000,
            checkpoints: 1,
            branches: 1,
            output_bytes: 1_024,
            cpu_millicores: 100,
            memory_mib: 64,
        };
        parent.begin_drain();
        assert!(matches!(
            parent.derive(&child_att("c1", small, 1_000), 250, 0),
            Err(DeriveError::Draining)
        ));
        let _ = parent
            .complete_close(&ShutdownPlan::default_standard())
            .unwrap();
        assert!(matches!(
            parent.derive(&child_att("c2", small, 1_000), 250, 0),
            Err(DeriveError::Closed)
        ));
    }

    #[test]
    fn i5_heartbeat_missed_over_three_and_remote_revocation_trip() {
        let mut hb = HeartbeatTracker::new(100, 1_000);
        assert_eq!(hb.record_tick(1_100, false, false), None);
        assert_eq!(hb.record_tick(1_200, false, false), None);
        assert_eq!(hb.record_tick(1_300, false, false), None);
        // 4th missed tick trips heartbeat_missed > 3
        assert!(matches!(
            hb.record_tick(1_400, false, false),
            Some(CancelCause::ParentCancelled(_))
        ));

        let mut hb_rev = HeartbeatTracker::new(100, 1_000);
        assert!(matches!(
            hb_rev.record_tick(1_050, true, true),
            Some(CancelCause::Revoked { .. })
        ));
    }

    #[test]
    fn i6_dual_cause_preserves_first_and_escalates_effective_to_quarantine() {
        let mut scope = boot_serving_root();
        scope.cancel(CancelCause::Deadline, CancelLevel::Soft);
        scope.cancel(
            CancelCause::Quarantine {
                trigger: "cas-poison".to_string(),
            },
            CancelLevel::Hard,
        );
        // Lower-severity cause arriving later must not downgrade effective_cause
        scope.cancel(
            CancelCause::Shutdown(ShutdownPhase::Cancel),
            CancelLevel::Soft,
        );

        let rec = scope.cancel_record.as_ref().unwrap();
        assert_eq!(rec.first_cause, CancelCause::Deadline);
        assert_eq!(
            rec.effective_cause,
            CancelCause::Quarantine {
                trigger: "cas-poison".to_string()
            }
        );
        assert_eq!(rec.level, CancelLevel::Hard);
        assert_eq!(rec.history.len(), 3);
    }

    #[test]
    fn i7_i8_evidence_lease_restricts_effects_and_survives_cancellation() {
        let mut scope = boot_serving_root();
        scope.cancel(
            CancelCause::Revoked {
                by: "ckodex-gate".to_string(),
            },
            CancelLevel::Hard,
        );
        let ev = scope.evidence_lease(1_500).unwrap();
        assert_eq!(ev.allowed_effects(), &[ScopeEffect::EmitReceipt]);
        assert!(ev.authorize_effect(ScopeEffect::EmitReceipt).is_ok());
        for forbidden in [
            ScopeEffect::DeriveChild,
            ScopeEffect::ExecuteQuery,
            ScopeEffect::AcquireDependency,
            ScopeEffect::MutateState,
        ] {
            assert_eq!(
                ev.authorize_effect(forbidden),
                Err(ScopeError::EffectForbidden(forbidden))
            );
        }
        let receipt = ev.build_cancelled_action_receipt(
            &sha384_hex(b"{version}"),
            scope.cancel_record.clone().unwrap(),
            100_500,
        );
        assert_eq!(receipt.receipt_sha384, receipt.canonical_digest_sha384());
    }

    #[test]
    fn i9_history_gate_refuses_quarantine_even_after_deadline_until_valid_reset() {
        let mut scope = boot_serving_root();
        scope.cancel(CancelCause::Deadline, CancelLevel::Soft);
        scope.cancel(
            CancelCause::Quarantine {
                trigger: "breakout".to_string(),
            },
            CancelLevel::Hard,
        );
        let ev = scope.evidence_lease(1_000).unwrap();
        let shutdown = ev.build_shutdown_receipt(
            scope.cancel_record.clone().unwrap(),
            Vec::new(),
            vec!["dep-a".to_string()],
            101_000,
        );

        assert!(matches!(
            ScopeLease::check_history_gate(&scope.scope_urn, Some(&shutdown), None),
            Err(ScopeError::QuarantineResetRequired { .. })
        ));

        let wrong_scope = ResetEvidence::new(
            "urn:ckx:scope:other",
            &shutdown.receipt_sha384,
            "human:secops",
            "verified clean",
            102_000,
        )
        .unwrap();
        assert!(matches!(
            ScopeLease::check_history_gate(&scope.scope_urn, Some(&shutdown), Some(&wrong_scope)),
            Err(ScopeError::InvalidResetEvidence(_))
        ));

        let mut tampered = ResetEvidence::new(
            &scope.scope_urn,
            &shutdown.receipt_sha384,
            "human:secops",
            "verified clean",
            102_000,
        )
        .unwrap();
        tampered.reason = "altered".to_string();
        assert!(matches!(
            ScopeLease::check_history_gate(&scope.scope_urn, Some(&shutdown), Some(&tampered)),
            Err(ScopeError::InvalidResetEvidence(_))
        ));

        let valid = ResetEvidence::new(
            &scope.scope_urn,
            &shutdown.receipt_sha384,
            "human:secops",
            "root cause patched",
            102_000,
        )
        .unwrap();
        assert!(
            ScopeLease::check_history_gate(&scope.scope_urn, Some(&shutdown), Some(&valid)).is_ok()
        );
    }

    #[test]
    fn i10_topological_order_cycle_rejection_and_boot_rollback() {
        let deps = vec![
            DependencyGrant {
                dep_id: "c".to_string(),
                lease_id: "lc".to_string(),
                depends_on: vec!["a".to_string(), "b".to_string()],
                init_deadline_ms: 500,
            },
            DependencyGrant {
                dep_id: "b".to_string(),
                lease_id: "lb".to_string(),
                depends_on: vec!["a".to_string()],
                init_deadline_ms: 500,
            },
            DependencyGrant {
                dep_id: "a".to_string(),
                lease_id: "la".to_string(),
                depends_on: Vec::new(),
                init_deadline_ms: 500,
            },
        ];
        assert_eq!(topological_order_deps(&deps).unwrap(), vec!["a", "b", "c"]);

        let cycle = vec![
            DependencyGrant {
                dep_id: "x".to_string(),
                lease_id: "lx".to_string(),
                depends_on: vec!["y".to_string()],
                init_deadline_ms: 500,
            },
            DependencyGrant {
                dep_id: "y".to_string(),
                lease_id: "ly".to_string(),
                depends_on: vec!["x".to_string()],
                init_deadline_ms: 500,
            },
        ];
        assert!(matches!(
            topological_order_deps(&cycle),
            Err(ScopeError::DependencyCycle(_))
        ));

        let mut scope = ScopeLease::new_root(
            ScopeLeaseConfig {
                lease_id: "l-boot".to_string(),
                scope_urn: "urn:ckx:scope:boot".to_string(),
                kind: LeaseKind::Context,
                authority: base_cap_lease(CacheTrustTier::ProtectedRw, 1_000),
                deadline_remaining_ms: 5_000,
                evidence_deadline_ms: 1_000,
                heartbeat_interval_ms: 200,
                revocable_by: Vec::new(),
                budget: base_budget(),
                trace: TraceContext::new_root("boot"),
                now_unix_ms: 1_000,
            },
            200,
        )
        .unwrap();
        scope.begin_resolving().unwrap();
        scope.record_dependency_granted("d1").unwrap();
        scope.record_dependency_granted("d2").unwrap();
        let failed = scope.fail_init_and_rollback("d3 unreachable", CancelCause::Deadline, 1_500);
        assert_eq!(failed.released_dependencies_reverse, vec!["d2", "d1"]);
        assert_eq!(scope.phase, ScopePhase::Closed);
    }

    #[test]
    fn i11_i12_no_orphans_at_close_and_shutdown_plan_sum_bound() {
        let mut parent = boot_serving_root();
        let small = ScopeBudget {
            steps: 5,
            wall_ms: 1_000,
            checkpoints: 1,
            branches: 1,
            output_bytes: 1_024,
            cpu_millicores: 100,
            memory_mib: 64,
        };
        let _child = parent
            .derive(&child_att("orphan", small, 2_000), 250, 0)
            .unwrap();
        parent.begin_drain();

        // I11: closing with open child fails closed
        assert!(matches!(
            parent.complete_close(&ShutdownPlan::default_standard()),
            Err(ScopeError::OrphanChildrenPresent(ref ids)) if ids == &vec!["orphan".to_string()]
        ));

        parent.record_child_closed("orphan");
        let bad_plan = ShutdownPlan {
            shutdown_deadline_ms: 5_000,
            settle_ms: 2_000,
            cancel_ms: 2_000,
            abort_ms: 1_000,
            finalize_ms: 500,
            release_ms: 500,
        };
        assert!(matches!(
            parent.complete_close(&bad_plan),
            Err(ScopeError::InvalidShutdownPlan(_))
        ));

        let released = parent
            .complete_close(&ShutdownPlan::default_standard())
            .unwrap();
        assert_eq!(released, vec!["dep-a"]);
        assert_eq!(parent.phase, ScopePhase::Closed);
    }

    #[test]
    fn observability_events_export_valid_trace_run_snapshot() {
        let scope = boot_serving_root();
        let meta = TraceExportMeta {
            run_id: "obs-run-1".to_string(),
            workspace: "dagger-stack".to_string(),
            policy_epoch: "epoch-2026-04".to_string(),
            trust_epoch: "trust-2026-04".to_string(),
        };
        let sv = StateVector {
            presence: Presence::Present,
            valence: Valence::Positive,
            coherence: Coherence::Coherent,
            evidence_status: EvidenceStatus::Verified,
            lifecycle: LifecycleState::VerifiedHermetic,
            epoch: 200,
            anti_relations: Vec::new(),
        };
        let events = vec![
            ScopeObservabilityEvent {
                seq: 1,
                timestamp_unix_ms: 1_000,
                channel: TruthChannel::Execution,
                invariant: Some("I10".to_string()),
                scope_urn: scope.scope_urn.clone(),
                parent_urn: None,
                lease_id: scope.lease_id.clone(),
                kind: LeaseKind::Context,
                phase: ScopePhase::Serving,
                trace: scope.trace.clone(),
                deadline_remaining_ms: 25_000,
                budget_remaining: scope.budget_remaining,
                allowed_pool: CacheTrustTier::ProtectedRw,
                cancel_record: None,
                state_vector: sv.clone(),
                event: ScopeEventKind::ActionExecuted {
                    operation_digest_sha384: sha384_hex(b"{version}"),
                    status_ok: true,
                    duration_ms: 42,
                    cancelled: false,
                    error_summary: None,
                },
            },
            ScopeObservabilityEvent {
                seq: 2,
                timestamp_unix_ms: 1_050,
                channel: TruthChannel::Evidence,
                invariant: Some("I8".to_string()),
                scope_urn: scope.scope_urn.clone(),
                parent_urn: None,
                lease_id: scope.lease_id.clone(),
                kind: LeaseKind::Context,
                phase: ScopePhase::Closed,
                trace: scope.trace.clone(),
                deadline_remaining_ms: 24_950,
                budget_remaining: scope.budget_remaining,
                allowed_pool: CacheTrustTier::ProtectedRw,
                cancel_record: Some(CancelRecord::new(
                    CancelCause::Quarantine {
                        trigger: "obs-test".to_string(),
                    },
                    CancelLevel::Hard,
                )),
                state_vector: sv,
                event: ScopeEventKind::ReceiptEmitted {
                    receipt_kind: "shutdown".to_string(),
                    receipt_sha384: sha384_hex(b"shutdown-receipt"),
                    merkle_leaf_index: 7,
                    merkle_root_sha384: sha384_hex(b"merkle-root"),
                },
            },
        ];

        let root_hex = sha384_hex(b"merkle-root");
        let snap = build_trace_run_snapshot(&meta, &events, Some(root_hex.clone()));
        assert_eq!(snap.spans.len(), 2);
        assert_eq!(
            snap.evidence_merkle_root_sha384.as_deref(),
            Some(root_hex.as_str())
        );
        assert_eq!(snap.spans[1].merkle_leaf_index, Some(7));

        let summary = crate::analyze_trace_critical_path(&snap).unwrap();
        assert_eq!(summary.failed_span_count, 0);
        assert_eq!(summary.critical_path_ms, 42);
    }
}
