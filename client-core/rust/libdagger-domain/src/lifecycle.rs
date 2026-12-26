#![forbid(unsafe_code)]
//! Pure, IO-free Beyond DevSecOps continuous assurance kernel (Zone Z2).
//!
//! Encodes the complete software engineering lifecycle (Day 0, Day 1, Day 2+, End-of-Life),
//! continuous engineering streams, composable governed DAGs with strict fan-in completeness,
//! cache security & freshness, vulnerability prioritization (CVSS + EPSS + CISA KEV + exposure),
//! strict 4-way separation between verification, independent assessment, assurance, and
//! authorization, first-class recovery & requalification, and responsible retirement.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::{CacheTrustTier, DomainError, validate_immutable_digest_ref};

/// Four phases spanning the complete software engineering lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LifecyclePhase {
    Day0Engineering,
    Day1ReleaseActivation,
    Day2ContinuousOperations,
    EndOfLifeRetirement,
}

impl LifecyclePhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Day0Engineering => "day0-engineering",
            Self::Day1ReleaseActivation => "day1-release-activation",
            Self::Day2ContinuousOperations => "day2-continuous-operations",
            Self::EndOfLifeRetirement => "end-of-life-retirement",
        }
    }
}

/// Continuous engineering streams spanning the entire lifetime of a system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EngineeringStream {
    Architecture,
    Requirements,
    Build,
    Verification,
    IndependentAssessment,
    Assurance,
    Compliance,
    SupplyChain,
    IdentityGovernance,
    Operations,
    Resilience,
    Recovery,
    Retirement,
}

impl EngineeringStream {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Architecture => "architecture",
            Self::Requirements => "requirements",
            Self::Build => "build",
            Self::Verification => "verification",
            Self::IndependentAssessment => "independent-assessment",
            Self::Assurance => "assurance",
            Self::Compliance => "compliance",
            Self::SupplyChain => "supply-chain",
            Self::IdentityGovernance => "identity-governance",
            Self::Operations => "operations",
            Self::Resilience => "resilience",
            Self::Recovery => "recovery",
            Self::Retirement => "retirement",
        }
    }
}

/// Modernized public standards baseline (2025/2026).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StandardControlRef {
    Owasp2025A03,
    Owasp2025A10,
    Nist80061Rev3,
    SlsaBuildV1,
    SlsaSourceV1,
    NistSsdf,
    NistSsdfGenAi,
}

impl StandardControlRef {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owasp2025A03 => "OWASP-2025:A03",
            Self::Owasp2025A10 => "OWASP-2025:A10",
            Self::Nist80061Rev3 => "NIST-800-61r3",
            Self::SlsaBuildV1 => "SLSA-Build-v1",
            Self::SlsaSourceV1 => "SLSA-Source-v1",
            Self::NistSsdf => "NIST-SSDF",
            Self::NistSsdfGenAi => "NIST-SSDF-GenAI",
        }
    }
}

/// Distinct execution verdict values (absence of error never implies success).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeVerdict {
    Passed,
    Failed,
    Missing,
    Skipped,
    Cancelled,
    Inconclusive,
}

impl NodeVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Missing => "missing",
            Self::Skipped => "skipped",
            Self::Cancelled => "cancelled",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// Cache classification reflecting distinct integrity & freshness requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheClass {
    Dependency,
    Build,
    FunctionResult,
    SecurityAnalysis,
    Distributed,
}

/// Node specification inside a composable governed engineering DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowNodeSpec {
    pub id: String,
    pub phase: LifecyclePhase,
    pub stream: EngineeringStream,
    pub deps: Vec<String>,
    pub mandatory: bool,
    pub dynamic: bool,
    pub cache_class: CacheClass,
    pub max_retries: u32,
}

/// Governance bounds preventing unbounded dynamic expansion or check omission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowGraphPolicy {
    pub max_nodes: usize,
    pub max_parallelism: usize,
    pub max_dynamic_expansion: usize,
    pub mandatory_node_ids: BTreeSet<String>,
}

/// Validates a composable workflow DAG and computes deterministic topological waves.
pub fn validate_workflow_graph(
    nodes: &[WorkflowNodeSpec],
    policy: &WorkflowGraphPolicy,
) -> Result<Vec<Vec<String>>, DomainError> {
    if policy.max_parallelism == 0 {
        return Err(DomainError::InvalidArgument(
            "workflow max_parallelism must be >= 1".to_string(),
        ));
    }
    if nodes.is_empty() {
        return Err(DomainError::InvalidArgument(
            "workflow graph must contain at least one node".to_string(),
        ));
    }
    if nodes.len() > policy.max_nodes {
        return Err(DomainError::InvalidArgument(format!(
            "workflow node count {} exceeds max_nodes {}",
            nodes.len(),
            policy.max_nodes
        )));
    }

    let mut by_id: BTreeMap<&str, &WorkflowNodeSpec> = BTreeMap::new();
    let mut dynamic_count = 0usize;
    for node in nodes {
        if node.id.trim().is_empty() {
            return Err(DomainError::InvalidArgument(
                "workflow node id must not be empty".to_string(),
            ));
        }
        if by_id.insert(node.id.as_str(), node).is_some() {
            return Err(DomainError::InvalidArgument(format!(
                "duplicate workflow node id '{}'",
                node.id
            )));
        }
        if node.dynamic {
            dynamic_count += 1;
        }
    }

    if dynamic_count > policy.max_dynamic_expansion {
        return Err(DomainError::InvalidArgument(format!(
            "dynamic expansion {dynamic_count} exceeds max_dynamic_expansion {}",
            policy.max_dynamic_expansion
        )));
    }

    // Anti-omission invariant: mandatory policy checks must exist and remain mandatory.
    for req_id in &policy.mandatory_node_ids {
        match by_id.get(req_id.as_str()) {
            None => {
                return Err(DomainError::CryptoPolicyViolation(format!(
                    "mandatory workflow node '{req_id}' omitted from graph"
                )));
            }
            Some(node) if !node.mandatory => {
                return Err(DomainError::CryptoPolicyViolation(format!(
                    "mandatory workflow node '{req_id}' downgraded to optional"
                )));
            }
            Some(_) => {}
        }
    }

    // Build Kahn topological indegree & adjacency maps.
    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in nodes {
        indegree.entry(node.id.clone()).or_insert(0);
        for dep in &node.deps {
            if !by_id.contains_key(dep.as_str()) {
                return Err(DomainError::InvalidArgument(format!(
                    "workflow node '{}' depends on unknown node '{dep}'",
                    node.id
                )));
            }
            if dep == &node.id {
                return Err(DomainError::InvalidArgument(format!(
                    "workflow node '{}' depends on itself",
                    node.id
                )));
            }
            *indegree.entry(node.id.clone()).or_insert(0) += 1;
            dependents
                .entry(dep.clone())
                .or_default()
                .push(node.id.clone());
        }
    }

    let mut ready: VecDeque<String> = indegree
        .iter()
        .filter(|(_, deg)| **deg == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut waves: Vec<Vec<String>> = Vec::new();
    let mut visited = 0usize;

    while !ready.is_empty() {
        let mut wave: Vec<String> = ready.drain(..).collect();
        wave.sort();
        visited += wave.len();
        let mut next_ready: Vec<String> = Vec::new();
        for id in &wave {
            if let Some(children) = dependents.get(id) {
                for child in children {
                    if let Some(deg) = indegree.get_mut(child) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            next_ready.push(child.clone());
                        }
                    }
                }
            }
        }
        next_ready.sort();
        next_ready.dedup();
        ready.extend(next_ready);
        waves.push(wave);
    }

    if visited != nodes.len() {
        return Err(DomainError::InvalidArgument(
            "workflow graph contains a dependency cycle".to_string(),
        ));
    }
    Ok(waves)
}

/// Recorded execution outcome for a single workflow node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeOutcome {
    pub node_id: String,
    pub mandatory: bool,
    pub verdict: NodeVerdict,
    pub duration_ms: u64,
    pub evidence_sha384: String,
    pub detail: String,
}

/// Explicit fan-in completeness summary distinguishing every non-passing outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanInSummary {
    pub complete: bool,
    pub passed: usize,
    pub failed: usize,
    pub missing: usize,
    pub skipped: usize,
    pub cancelled: usize,
    pub inconclusive: usize,
    pub blocking_reasons: Vec<String>,
}

/// Evaluates fan-in completeness across all expected workflow nodes.
#[must_use]
pub fn evaluate_fan_in(
    expected: &[WorkflowNodeSpec],
    outcomes: &BTreeMap<String, NodeOutcome>,
) -> FanInSummary {
    let mut summary = FanInSummary {
        complete: true,
        passed: 0,
        failed: 0,
        missing: 0,
        skipped: 0,
        cancelled: 0,
        inconclusive: 0,
        blocking_reasons: Vec::new(),
    };
    for node in expected {
        match outcomes.get(&node.id) {
            None => {
                summary.missing += 1;
                summary.complete = false;
                summary
                    .blocking_reasons
                    .push(format!("missing outcome for node '{}'", node.id));
            }
            Some(o) => match o.verdict {
                NodeVerdict::Passed => summary.passed += 1,
                NodeVerdict::Failed => {
                    summary.failed += 1;
                    summary.complete = false;
                    summary
                        .blocking_reasons
                        .push(format!("node '{}' failed: {}", node.id, o.detail));
                }
                NodeVerdict::Missing => {
                    summary.missing += 1;
                    summary.complete = false;
                    summary
                        .blocking_reasons
                        .push(format!("node '{}' reported missing", node.id));
                }
                NodeVerdict::Skipped => {
                    summary.skipped += 1;
                    if node.mandatory || o.mandatory {
                        summary.complete = false;
                        summary
                            .blocking_reasons
                            .push(format!("mandatory node '{}' was skipped", node.id));
                    }
                }
                NodeVerdict::Cancelled => {
                    summary.cancelled += 1;
                    summary.complete = false;
                    summary
                        .blocking_reasons
                        .push(format!("node '{}' was cancelled", node.id));
                }
                NodeVerdict::Inconclusive => {
                    summary.inconclusive += 1;
                    summary.complete = false;
                    summary
                        .blocking_reasons
                        .push(format!("node '{}' was inconclusive", node.id));
                }
            },
        }
    }
    summary
}

/// Metadata for evaluating cached engineering/analysis results as part of the security model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheAssuranceEntry {
    pub cache_class: CacheClass,
    pub trust_tier: CacheTrustTier,
    pub tenant: String,
    pub content_sha384: String,
    pub policy_epoch: String,
    pub vuln_db_epoch: String,
    pub produced_at_unix_s: u64,
    pub valid_until_unix_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheAssuranceRequest {
    pub caller_tier: CacheTrustTier,
    pub caller_tenant: String,
    pub current_policy_epoch: String,
    pub current_vuln_db_epoch: String,
    pub now_unix_s: u64,
    pub require_clean_room_repro: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheAssuranceDecision {
    pub reusable: bool,
    pub quarantined: bool,
    pub reasons: Vec<String>,
}

/// Decides whether a cached artifact/result may safely be reused under current assurance rules.
#[must_use]
pub fn evaluate_cache_for_assurance(
    entry: &CacheAssuranceEntry,
    req: &CacheAssuranceRequest,
) -> CacheAssuranceDecision {
    let mut reasons = Vec::new();
    let mut quarantined = false;

    if req.require_clean_room_repro {
        reasons.push("clean-room reproduction requires empty cache".to_string());
    }
    if entry.tenant != req.caller_tenant {
        quarantined = true;
        reasons.push(format!(
            "cross-tenant cache reuse denied ('{}' -> '{}')",
            entry.tenant, req.caller_tenant
        ));
    }
    if matches!(entry.trust_tier, CacheTrustTier::UntrustedSandbox)
        && !matches!(req.caller_tier, CacheTrustTier::UntrustedSandbox)
    {
        quarantined = true;
        reasons.push("untrusted sandbox cache promotion denied".to_string());
    }
    if matches!(entry.trust_tier, CacheTrustTier::IsolatedPrRo)
        && matches!(req.caller_tier, CacheTrustTier::ProtectedRw)
    {
        quarantined = true;
        reasons.push("upward PR-to-protected cache promotion denied".to_string());
    }
    if entry.content_sha384.len() != 96 {
        quarantined = true;
        reasons.push("cache entry missing valid SHA-384 content identity".to_string());
    }
    if entry.policy_epoch != req.current_policy_epoch {
        reasons.push(format!(
            "stale policy_epoch ('{}' != '{}')",
            entry.policy_epoch, req.current_policy_epoch
        ));
    }
    if entry.cache_class == CacheClass::SecurityAnalysis
        && entry.vuln_db_epoch != req.current_vuln_db_epoch
    {
        reasons.push(format!(
            "stale vuln_db_epoch for security analysis ('{}' != '{}')",
            entry.vuln_db_epoch, req.current_vuln_db_epoch
        ));
    }
    if req.now_unix_s > entry.valid_until_unix_s {
        reasons.push("cached evidence expired".to_string());
    }

    CacheAssuranceDecision {
        reusable: reasons.is_empty(),
        quarantined,
        reasons,
    }
}

/// Vulnerability finding prioritized across CVSS, EPSS, CISA KEV, reachability, and exposure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnFinding {
    pub cve_id: String,
    pub cvss_tenths: u16,
    pub epss_bps: u16,
    pub cisa_kev: bool,
    pub reachable: bool,
    pub exposed: bool,
    pub business_critical: bool,
    pub mitigated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VulnPriority {
    CriticalBlock,
    High,
    Medium,
    Low,
    Mitigated,
}

#[must_use]
pub fn prioritize_vulnerability(v: &VulnFinding) -> VulnPriority {
    if v.mitigated {
        return VulnPriority::Mitigated;
    }
    if (v.cisa_kev && v.reachable) || (v.cvss_tenths >= 90 && v.reachable && v.exposed) {
        return VulnPriority::CriticalBlock;
    }
    if v.cisa_kev
        || (v.cvss_tenths >= 70 && (v.reachable || v.epss_bps >= 5000 || v.business_critical))
    {
        return VulnPriority::High;
    }
    if v.cvss_tenths >= 40 {
        return VulnPriority::Medium;
    }
    VulnPriority::Low
}

/// Explicit, owned, time-bounded risk exception record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskException {
    pub id: String,
    pub owner: String,
    pub justification: String,
    pub scope: String,
    pub expires_at_unix_s: u64,
    pub reeval_trigger: String,
}

pub fn validate_risk_exception(ex: &RiskException, now_unix_s: u64) -> Result<(), DomainError> {
    if ex.id.trim().is_empty()
        || ex.owner.trim().is_empty()
        || ex.justification.trim().is_empty()
        || ex.scope.trim().is_empty()
        || ex.reeval_trigger.trim().is_empty()
    {
        return Err(DomainError::InvalidArgument(
            "risk exception requires non-empty id, owner, justification, scope, and reeval_trigger"
                .to_string(),
        ));
    }
    if ex.expires_at_unix_s <= now_unix_s {
        return Err(DomainError::CryptoPolicyViolation(format!(
            "risk exception '{}' has expired",
            ex.id
        )));
    }
    Ok(())
}

/// Independent assessment input checking policy completeness and threat-model binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssessmentInput {
    pub producer_identity: String,
    pub verifier_identity: String,
    pub assessor_identity: String,
    pub threat_model_arch_rev: String,
    pub target_arch_rev: String,
    pub positive_policy_tests: usize,
    pub negative_policy_tests: usize,
    pub missing_input_policy_tests: usize,
    pub required_resources: BTreeSet<String>,
    pub evaluated_resources: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssessmentAdequacy {
    Adequate,
    Inadequate { reasons: Vec<String> },
    Missing,
}

#[must_use]
pub fn evaluate_assessment_adequacy(input: Option<&AssessmentInput>) -> AssessmentAdequacy {
    let Some(inp) = input else {
        return AssessmentAdequacy::Missing;
    };
    let mut reasons = Vec::new();
    if inp.assessor_identity.trim().is_empty() {
        reasons.push("assessor_identity is empty".to_string());
    }
    if inp.assessor_identity == inp.producer_identity {
        reasons.push("assessor must be independent from producer".to_string());
    }
    if inp.threat_model_arch_rev.trim().is_empty()
        || inp.threat_model_arch_rev != inp.target_arch_rev
    {
        reasons.push("threat model revision does not match target architecture revision".into());
    }
    if inp.positive_policy_tests == 0 {
        reasons.push("missing positive policy tests".to_string());
    }
    if inp.negative_policy_tests == 0 {
        reasons.push("missing negative policy tests".to_string());
    }
    if inp.missing_input_policy_tests == 0 {
        reasons.push("missing missing-input policy tests".to_string());
    }
    for req in &inp.required_resources {
        if !inp.evaluated_resources.contains(req) {
            reasons.push(format!(
                "required resource '{req}' absent from evaluated policy scope"
            ));
        }
    }
    if reasons.is_empty() {
        AssessmentAdequacy::Adequate
    } else {
        AssessmentAdequacy::Inadequate { reasons }
    }
}

/// Complete assurance case evaluated before any consequential release or deployment action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssuranceCase {
    pub artifact_digest_ref: String,
    pub source_revision: String,
    pub approved_source_prefixes: Vec<String>,
    pub builder_identity: String,
    pub approved_builders: Vec<String>,
    pub producer_identity: String,
    pub verifier_identity: String,
    pub assessor_identity: String,
    pub authorizer_identity: String,
    pub fan_in: FanInSummary,
    pub assessment: AssessmentAdequacy,
    pub findings: Vec<VulnFinding>,
    pub risk_exceptions: Vec<RiskException>,
    pub evidence_valid_until_unix_s: u64,
    pub policy_epoch: String,
    pub current_policy_epoch: String,
    pub vuln_db_epoch: String,
    pub current_vuln_db_epoch: String,
    pub now_unix_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationDecision {
    Authorized,
    Denied { reasons: Vec<String> },
    Quarantined { reasons: Vec<String> },
    Revoked { reasons: Vec<String> },
}

/// Explicitly separates verification, assessment, assurance, and authorization.
#[must_use]
pub fn evaluate_release_authorization(case: &AssuranceCase) -> AuthorizationDecision {
    let mut reasons = Vec::new();
    if validate_immutable_digest_ref(&case.artifact_digest_ref).is_err() {
        reasons.push("artifact_digest_ref must be pinned with immutable @sha256:".to_string());
    }
    if !case
        .approved_source_prefixes
        .iter()
        .any(|p| case.source_revision.starts_with(p))
    {
        reasons.push("source_revision is not under an approved source prefix".to_string());
    }
    if !case
        .approved_builders
        .iter()
        .any(|b| b == &case.builder_identity)
    {
        reasons.push("builder_identity is not in approved_builders".to_string());
    }
    if case.producer_identity.trim().is_empty()
        || case.verifier_identity.trim().is_empty()
        || case.assessor_identity.trim().is_empty()
        || case.authorizer_identity.trim().is_empty()
    {
        reasons.push("all four role identities must be non-empty".to_string());
    }
    if case.producer_identity == case.verifier_identity {
        reasons.push("role separation violation: producer == verifier".to_string());
    }
    if case.producer_identity == case.assessor_identity {
        reasons.push("role separation violation: producer == assessor".to_string());
    }
    if case.producer_identity == case.authorizer_identity {
        reasons.push("role separation violation: producer == authorizer".to_string());
    }
    if !case.fan_in.complete {
        reasons.push(format!(
            "fan-in incomplete (failed={}, missing={}, skipped={}, cancelled={}, inconclusive={})",
            case.fan_in.failed,
            case.fan_in.missing,
            case.fan_in.skipped,
            case.fan_in.cancelled,
            case.fan_in.inconclusive
        ));
    }
    match &case.assessment {
        AssessmentAdequacy::Adequate => {}
        AssessmentAdequacy::Missing => {
            reasons.push("independent assessment is missing".to_string());
        }
        AssessmentAdequacy::Inadequate { reasons: ar } => {
            reasons.push(format!(
                "independent assessment inadequate: {}",
                ar.join("; ")
            ));
        }
    }
    if case.now_unix_s > case.evidence_valid_until_unix_s {
        reasons.push("assurance evidence validity window expired".to_string());
    }
    if case.policy_epoch != case.current_policy_epoch {
        reasons.push("assurance evidence policy_epoch is stale".to_string());
    }
    if case.vuln_db_epoch != case.current_vuln_db_epoch {
        reasons.push("assurance evidence vuln_db_epoch is stale".to_string());
    }
    let mut valid_scopes: BTreeSet<&str> = BTreeSet::new();
    for ex in &case.risk_exceptions {
        match validate_risk_exception(ex, case.now_unix_s) {
            Ok(()) => {
                valid_scopes.insert(ex.scope.as_str());
            }
            Err(e) => reasons.push(e.to_string()),
        }
    }
    for v in &case.findings {
        if prioritize_vulnerability(v) == VulnPriority::CriticalBlock
            && !valid_scopes.contains(v.cve_id.as_str())
        {
            reasons.push(format!(
                "unmitigated critical reachable vulnerability '{}' lacks valid risk exception",
                v.cve_id
            ));
        }
    }

    if reasons.is_empty() {
        AuthorizationDecision::Authorized
    } else {
        AuthorizationDecision::Denied { reasons }
    }
}

/// Recovery & requalification evidence required before resuming service (NIST SP 800-61 Rev. 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryEvidence {
    pub incident_id: String,
    pub restorer_identity: String,
    pub authorizer_identity: String,
    pub containment_receipt_sha384: String,
    pub preserved_evidence_sha384: String,
    pub trusted_source_digest_ref: String,
    pub revoked_credential_ids: Vec<String>,
    pub data_integrity_sha384: String,
    pub functional_requal_passed: bool,
    pub security_requal_passed: bool,
    pub residual_risk_approved_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryDecision {
    AuthorizedToResume,
    Denied { reasons: Vec<String> },
}

#[must_use]
pub fn evaluate_recovery_authorization(ev: &RecoveryEvidence) -> RecoveryDecision {
    let mut reasons = Vec::new();
    if ev.incident_id.trim().is_empty() {
        reasons.push("incident_id is required".to_string());
    }
    if ev.containment_receipt_sha384.len() != 96 {
        reasons.push("missing valid containment receipt SHA-384".to_string());
    }
    if ev.preserved_evidence_sha384.len() != 96 {
        reasons.push("missing preserved forensic evidence SHA-384".to_string());
    }
    if validate_immutable_digest_ref(&ev.trusted_source_digest_ref).is_err() {
        reasons.push("trusted_source_digest_ref must be pinned with @sha256:".to_string());
    }
    if ev.revoked_credential_ids.is_empty() {
        reasons.push("compromised/exposed credentials must be revoked or rotated".to_string());
    }
    if ev.data_integrity_sha384.len() != 96 {
        reasons.push("missing data integrity validation SHA-384".to_string());
    }
    if !ev.functional_requal_passed {
        reasons.push("functional requalification has not passed".to_string());
    }
    if !ev.security_requal_passed {
        reasons.push("security requalification has not passed".to_string());
    }
    if ev.residual_risk_approved_by.trim().is_empty() {
        reasons.push("residual risk approval is missing".to_string());
    }
    if ev.authorizer_identity.trim().is_empty() || ev.authorizer_identity == ev.restorer_identity {
        reasons.push("recovery authorizer must be independent from restorer".to_string());
    }
    if reasons.is_empty() {
        RecoveryDecision::AuthorizedToResume
    } else {
        RecoveryDecision::Denied { reasons }
    }
}

/// End-of-life responsible decommissioning checklist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetirementChecklist {
    pub system_id: String,
    pub identities_revoked: bool,
    pub decommission_receipt_sha384: String,
    pub data_disposal_attestation_sha384: String,
    pub preserved_evidence_archive_sha384: String,
    pub approved_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetirementDecision {
    Retired,
    Incomplete { reasons: Vec<String> },
}

#[must_use]
pub fn evaluate_retirement(chk: &RetirementChecklist) -> RetirementDecision {
    let mut reasons = Vec::new();
    if chk.system_id.trim().is_empty() {
        reasons.push("system_id is required".to_string());
    }
    if !chk.identities_revoked {
        reasons.push("identities and access must be revoked".to_string());
    }
    if chk.decommission_receipt_sha384.len() != 96 {
        reasons.push("missing decommission receipt SHA-384".to_string());
    }
    if chk.data_disposal_attestation_sha384.len() != 96 {
        reasons.push("missing data disposal attestation SHA-384".to_string());
    }
    if chk.preserved_evidence_archive_sha384.len() != 96 {
        reasons.push("missing preserved evidence archive SHA-384".to_string());
    }
    if chk.approved_by.trim().is_empty() {
        reasons.push("retirement approval identity is required".to_string());
    }
    if reasons.is_empty() {
        RetirementDecision::Retired
    } else {
        RetirementDecision::Incomplete { reasons }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, deps: &[&str], mandatory: bool, dynamic: bool) -> WorkflowNodeSpec {
        WorkflowNodeSpec {
            id: id.to_string(),
            phase: LifecyclePhase::Day0Engineering,
            stream: EngineeringStream::Verification,
            deps: deps.iter().map(|d| (*d).to_string()).collect(),
            mandatory,
            dynamic,
            cache_class: CacheClass::Build,
            max_retries: 1,
        }
    }

    fn sha() -> String {
        "a".repeat(96)
    }

    #[test]
    fn dag_validates_waves_rejects_cycles_and_omissions() {
        let policy = WorkflowGraphPolicy {
            max_nodes: 8,
            max_parallelism: 2,
            max_dynamic_expansion: 2,
            mandatory_node_ids: BTreeSet::from(["assess".to_string()]),
        };
        let graph = vec![
            node("build", &[], true, false),
            node("scan", &["build"], true, false),
            node("unit-a", &["build"], true, true),
            node("assess", &["scan", "unit-a"], true, false),
        ];
        let waves = validate_workflow_graph(&graph, &policy).unwrap();
        assert_eq!(waves.len(), 3);
        assert_eq!(waves[0], vec!["build"]);
        assert_eq!(waves[1], vec!["scan", "unit-a"]);
        assert_eq!(waves[2], vec!["assess"]);

        // Omitting mandatory node fails closed
        let omitted = vec![node("build", &[], true, false)];
        assert!(matches!(
            validate_workflow_graph(&omitted, &policy),
            Err(DomainError::CryptoPolicyViolation(_))
        ));

        // Cycle fails closed
        let cycle = vec![
            node("a", &["b"], true, false),
            node("b", &["a"], true, false),
            node("assess", &[], true, false),
        ];
        assert!(validate_workflow_graph(&cycle, &policy).is_err());
    }

    #[test]
    fn fan_in_distinguishes_all_six_verdicts() {
        let specs = vec![
            node("pass", &[], true, false),
            node("fail", &[], true, false),
            node("miss", &[], true, false),
            node("skip-opt", &[], false, false),
            node("skip-mand", &[], true, false),
            node("cancel", &[], true, false),
            node("inconc", &[], true, false),
        ];
        let mut outcomes = BTreeMap::new();
        for (id, mand, v) in [
            ("pass", true, NodeVerdict::Passed),
            ("fail", true, NodeVerdict::Failed),
            ("skip-opt", false, NodeVerdict::Skipped),
            ("skip-mand", true, NodeVerdict::Skipped),
            ("cancel", true, NodeVerdict::Cancelled),
            ("inconc", true, NodeVerdict::Inconclusive),
        ] {
            outcomes.insert(
                id.to_string(),
                NodeOutcome {
                    node_id: id.to_string(),
                    mandatory: mand,
                    verdict: v,
                    duration_ms: 1,
                    evidence_sha384: sha(),
                    detail: String::new(),
                },
            );
        }
        let fi = evaluate_fan_in(&specs, &outcomes);
        assert!(!fi.complete);
        assert_eq!(fi.passed, 1);
        assert_eq!(fi.failed, 1);
        assert_eq!(fi.missing, 1);
        assert_eq!(fi.skipped, 2);
        assert_eq!(fi.cancelled, 1);
        assert_eq!(fi.inconclusive, 1);
    }

    #[test]
    fn cache_rejects_stale_vuln_epoch_cross_tenant_and_clean_room() {
        let entry = CacheAssuranceEntry {
            cache_class: CacheClass::SecurityAnalysis,
            trust_tier: CacheTrustTier::ProtectedRw,
            tenant: "tenant-a".to_string(),
            content_sha384: sha(),
            policy_epoch: "pol-1".to_string(),
            vuln_db_epoch: "cve-2026-12-01".to_string(),
            produced_at_unix_s: 100,
            valid_until_unix_s: 500,
        };
        let req_stale = CacheAssuranceRequest {
            caller_tier: CacheTrustTier::ProtectedRw,
            caller_tenant: "tenant-a".to_string(),
            current_policy_epoch: "pol-1".to_string(),
            current_vuln_db_epoch: "cve-2026-12-25".to_string(),
            now_unix_s: 200,
            require_clean_room_repro: false,
        };
        let d = evaluate_cache_for_assurance(&entry, &req_stale);
        assert!(!d.reusable);
        assert!(!d.quarantined);

        let req_cross = CacheAssuranceRequest {
            caller_tenant: "tenant-b".to_string(),
            current_vuln_db_epoch: "cve-2026-12-01".to_string(),
            ..req_stale.clone()
        };
        let d2 = evaluate_cache_for_assurance(&entry, &req_cross);
        assert!(!d2.reusable);
        assert!(d2.quarantined);

        let req_clean = CacheAssuranceRequest {
            require_clean_room_repro: true,
            current_vuln_db_epoch: "cve-2026-12-01".to_string(),
            ..req_stale
        };
        assert!(!evaluate_cache_for_assurance(&entry, &req_clean).reusable);
    }

    #[test]
    fn assessment_catches_missing_resource_and_auth_blocks_collusion_and_kev() {
        let mut inp = AssessmentInput {
            producer_identity: "spiffe://ckodex.internal/ci/producer".into(),
            verifier_identity: "spiffe://ckodex.internal/ci/verifier".into(),
            assessor_identity: "spiffe://ckodex.internal/ci/assessor".into(),
            threat_model_arch_rev: "rev-10".into(),
            target_arch_rev: "rev-10".into(),
            positive_policy_tests: 3,
            negative_policy_tests: 3,
            missing_input_policy_tests: 2,
            required_resources: BTreeSet::from(["s3:audit-bucket".into()]),
            evaluated_resources: BTreeSet::new(),
        };
        assert!(matches!(
            evaluate_assessment_adequacy(Some(&inp)),
            AssessmentAdequacy::Inadequate { .. }
        ));
        inp.evaluated_resources.insert("s3:audit-bucket".into());
        assert_eq!(
            evaluate_assessment_adequacy(Some(&inp)),
            AssessmentAdequacy::Adequate
        );

        let base_case = AssuranceCase {
            artifact_digest_ref: format!("registry.internal/app@sha256:{}", "b".repeat(64)),
            source_revision: "git.internal/repo@abc".into(),
            approved_source_prefixes: vec!["git.internal/repo@".into()],
            builder_identity: "spiffe://ckodex.internal/builder/dagger".into(),
            approved_builders: vec!["spiffe://ckodex.internal/builder/dagger".into()],
            producer_identity: "spiffe://ckodex.internal/ci/producer".into(),
            verifier_identity: "spiffe://ckodex.internal/ci/verifier".into(),
            assessor_identity: "spiffe://ckodex.internal/ci/assessor".into(),
            authorizer_identity: "spiffe://ckodex.internal/ci/authorizer".into(),
            fan_in: FanInSummary {
                complete: true,
                passed: 4,
                failed: 0,
                missing: 0,
                skipped: 0,
                cancelled: 0,
                inconclusive: 0,
                blocking_reasons: vec![],
            },
            assessment: AssessmentAdequacy::Adequate,
            findings: vec![],
            risk_exceptions: vec![],
            evidence_valid_until_unix_s: 1000,
            policy_epoch: "p1".into(),
            current_policy_epoch: "p1".into(),
            vuln_db_epoch: "v1".into(),
            current_vuln_db_epoch: "v1".into(),
            now_unix_s: 500,
        };
        assert_eq!(
            evaluate_release_authorization(&base_case),
            AuthorizationDecision::Authorized
        );

        // Collusion denied even when fan-in passed
        let mut collude = base_case.clone();
        collude.authorizer_identity = collude.producer_identity.clone();
        assert!(matches!(
            evaluate_release_authorization(&collude),
            AuthorizationDecision::Denied { .. }
        ));

        // Reachable CISA KEV blocks unless covered by valid non-expired exception
        let mut kev_case = base_case.clone();
        kev_case.findings.push(VulnFinding {
            cve_id: "CVE-2026-9999".into(),
            cvss_tenths: 98,
            epss_bps: 9200,
            cisa_kev: true,
            reachable: true,
            exposed: true,
            business_critical: true,
            mitigated: false,
        });
        assert!(matches!(
            evaluate_release_authorization(&kev_case),
            AuthorizationDecision::Denied { .. }
        ));
        kev_case.risk_exceptions.push(RiskException {
            id: "EX-1".into(),
            owner: "sec-board".into(),
            justification: "compensating WAF virtual patch".into(),
            scope: "CVE-2026-9999".into(),
            expires_at_unix_s: 900,
            reeval_trigger: "upstream patch release".into(),
        });
        assert_eq!(
            evaluate_release_authorization(&kev_case),
            AuthorizationDecision::Authorized
        );
        kev_case.risk_exceptions[0].expires_at_unix_s = 400;
        assert!(matches!(
            evaluate_release_authorization(&kev_case),
            AuthorizationDecision::Denied { .. }
        ));
    }

    #[test]
    fn recovery_and_retirement_gates_fail_closed() {
        let mut rec = RecoveryEvidence {
            incident_id: "INC-2026-01".into(),
            restorer_identity: "sre-a".into(),
            authorizer_identity: "sec-b".into(),
            containment_receipt_sha384: sha(),
            preserved_evidence_sha384: sha(),
            trusted_source_digest_ref: format!("registry.internal/app@sha256:{}", "c".repeat(64)),
            revoked_credential_ids: vec!["cred-1".into()],
            data_integrity_sha384: sha(),
            functional_requal_passed: true,
            security_requal_passed: true,
            residual_risk_approved_by: "ciso".into(),
        };
        assert_eq!(
            evaluate_recovery_authorization(&rec),
            RecoveryDecision::AuthorizedToResume
        );
        // Technical restore alone (no security requal) is DENIED
        rec.security_requal_passed = false;
        assert!(matches!(
            evaluate_recovery_authorization(&rec),
            RecoveryDecision::Denied { .. }
        ));

        let ret = RetirementChecklist {
            system_id: "legacy-runner".into(),
            identities_revoked: true,
            decommission_receipt_sha384: sha(),
            data_disposal_attestation_sha384: sha(),
            preserved_evidence_archive_sha384: sha(),
            approved_by: "platform-owner".into(),
        };
        assert_eq!(evaluate_retirement(&ret), RetirementDecision::Retired);
        let mut inc = ret;
        inc.identities_revoked = false;
        assert!(matches!(
            evaluate_retirement(&inc),
            RetirementDecision::Incomplete { .. }
        ));
    }
}
