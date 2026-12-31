package gopurego

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxCancelHistory bounds the forensic cause timeline retained per scope.
const MaxCancelHistory = 32

// LeaseKind matches the §12 lease kind discriminator.
type LeaseKind string

const (
	LeaseKindContext    LeaseKind = "context"
	LeaseKindSkill      LeaseKind = "skill"
	LeaseKindCapability LeaseKind = "capability"
	LeaseKindBranch     LeaseKind = "branch"
	LeaseKindDependency LeaseKind = "dependency"
	LeaseKindSnapshot   LeaseKind = "snapshot"
)

// ScopePhase models the seven-phase Leased Scope lifecycle.
type ScopePhase string

const (
	PhaseDeclared  ScopePhase = "declared"
	PhaseResolving ScopePhase = "resolving"
	PhaseVerified  ScopePhase = "verified"
	PhaseReady     ScopePhase = "ready"
	PhaseServing   ScopePhase = "serving"
	PhaseDraining  ScopePhase = "draining"
	PhaseClosed    ScopePhase = "closed"
)

// CancelLevel distinguishes soft draining from hard abort.
type CancelLevel string

const (
	CancelSoft CancelLevel = "soft"
	CancelHard CancelLevel = "hard"
)

// ShutdownPhase names the six reverse-order shutdown stages.
type ShutdownPhase string

const (
	ShutdownDrain    ShutdownPhase = "drain"
	ShutdownSettle   ShutdownPhase = "settle"
	ShutdownCancel   ShutdownPhase = "cancel"
	ShutdownAbort    ShutdownPhase = "abort"
	ShutdownFinalize ShutdownPhase = "finalize"
	ShutdownRelease  ShutdownPhase = "release"
)

// BudgetDimension identifies a carvable resource dimension (I3).
type BudgetDimension string

const (
	DimSteps         BudgetDimension = "steps"
	DimWallMs        BudgetDimension = "wall_ms"
	DimCheckpoints   BudgetDimension = "checkpoints"
	DimBranches      BudgetDimension = "branches"
	DimOutputBytes   BudgetDimension = "output_bytes"
	DimCpuMillicores BudgetDimension = "cpu_millicores"
	DimMemoryMib     BudgetDimension = "memory_mib"
)

// ScopeEffect enumerates effect classes restricted by EvidenceLease (I7).
type ScopeEffect string

const (
	EffectEmitReceipt       ScopeEffect = "emit_receipt"
	EffectDeriveChild       ScopeEffect = "derive_child"
	EffectExecuteQuery      ScopeEffect = "execute_query"
	EffectAcquireDependency ScopeEffect = "acquire_dependency"
	EffectMutateState       ScopeEffect = "mutate_state"
)

// CancelCauseKind discriminates typed cancellation causes (I6).
type CancelCauseKind string

const (
	CauseDeadline        CancelCauseKind = "deadline"
	CauseParentCancelled CancelCauseKind = "parent_cancelled"
	CauseShutdown        CancelCauseKind = "shutdown"
	CauseBudgetExhausted CancelCauseKind = "budget_exhausted"
	CauseDrift           CancelCauseKind = "drift"
	CauseRevoked         CancelCauseKind = "revoked"
	CauseQuarantine      CancelCauseKind = "quarantine"
)

// CancelCause is a typed cancellation cause usable with context.WithCancelCause.
type CancelCause struct {
	Kind     CancelCauseKind
	Detail   string
	ScoreBps uint32
}

// Severity returns the strict escalation rank (Quarantine highest, Deadline lowest).
func (c CancelCause) Severity() int {
	switch c.Kind {
	case CauseDeadline:
		return 1
	case CauseParentCancelled:
		return 2
	case CauseShutdown:
		return 3
	case CauseBudgetExhausted:
		return 4
	case CauseDrift:
		return 5
	case CauseRevoked:
		return 6
	case CauseQuarantine:
		return 7
	default:
		return 0
	}
}

func (c CancelCause) IsQuarantine() bool {
	return c.Kind == CauseQuarantine
}

func (c CancelCause) CanonicalString() string {
	switch c.Kind {
	case CauseDeadline:
		return "deadline"
	case CauseDrift:
		return fmt.Sprintf("drift_bps:%d", c.ScoreBps)
	default:
		if c.Detail == "" {
			return string(c.Kind)
		}
		return fmt.Sprintf("%s:%s", c.Kind, c.Detail)
	}
}

func (c CancelCause) Error() string {
	return "scope cancelled: " + c.CanonicalString()
}

// CancelRecord preserves immutable FirstCause while escalating EffectiveCause by severity.
type CancelRecord struct {
	FirstCause     CancelCause
	EffectiveCause CancelCause
	Level          CancelLevel
	History        []CancelCause
}

func NewCancelRecord(cause CancelCause, level CancelLevel) *CancelRecord {
	return &CancelRecord{
		FirstCause:     cause,
		EffectiveCause: cause,
		Level:          level,
		History:        []CancelCause{cause},
	}
}

func (r *CancelRecord) Record(cause CancelCause, level CancelLevel) {
	if cause.Severity() > r.EffectiveCause.Severity() {
		r.EffectiveCause = cause
	}
	if level == CancelHard {
		r.Level = CancelHard
	}
	if len(r.History) < MaxCancelHistory {
		r.History = append(r.History, cause)
	}
}

func (r *CancelRecord) IsQuarantine() bool {
	return r != nil && r.EffectiveCause.IsQuarantine()
}

func (r *CancelRecord) CanonicalString() string {
	if r == nil {
		return "none"
	}
	return fmt.Sprintf("first=%s|effective=%s|level=%s",
		r.FirstCause.CanonicalString(),
		r.EffectiveCause.CanonicalString(),
		r.Level,
	)
}

// TrustPool models pool attenuation rank (Untrusted < IsolatedPrRo < ProtectedRw).
type TrustPool string

const (
	PoolUntrustedSandbox TrustPool = "untrusted-sandbox"
	PoolIsolatedPrRo     TrustPool = "isolated-pr-ro"
	PoolProtectedRw      TrustPool = "protected-rw"
)

func poolRank(p TrustPool) int {
	switch p {
	case PoolUntrustedSandbox:
		return 0
	case PoolIsolatedPrRo:
		return 1
	case PoolProtectedRw:
		return 2
	default:
		return -1
	}
}

// ScopeAuthority holds attenuated object-capability permissions stored under an unexported context key.
type ScopeAuthority struct {
	IssuerSPIFFEID       string
	SubjectSPIFFEID      string
	AllowedPool          TrustPool
	AllowedSecretSchemes []string
	AllowNetwork         bool
	AllowedMounts        []string
	ExpiresAt            time.Time
	ParentDigestSHA384   string
}

func (a ScopeAuthority) digestSHA384() string {
	schemes := append([]string(nil), a.AllowedSecretSchemes...)
	sort.Strings(schemes)
	mounts := append([]string(nil), a.AllowedMounts...)
	sort.Strings(mounts)
	payload := fmt.Sprintf("auth|iss=%s|sub=%s|pool=%s|sch=%s|net=%t|mnt=%s|exp=%d|parent=%s",
		a.IssuerSPIFFEID,
		a.SubjectSPIFFEID,
		a.AllowedPool,
		strings.Join(schemes, ","),
		a.AllowNetwork,
		strings.Join(mounts, ","),
		a.ExpiresAt.Unix(),
		a.ParentDigestSHA384,
	)
	return sha384Hex(payload)
}

func mountAllowedBy(required string, allowed []string) bool {
	if required == "" || !strings.HasPrefix(required, "/") || strings.Contains(required, "..") {
		return false
	}
	for _, m := range allowed {
		if required == m || (strings.HasSuffix(m, "/") && strings.HasPrefix(required, m)) {
			return true
		}
	}
	return false
}

func attenuateAuthority(parent, child ScopeAuthority, now time.Time) (ScopeAuthority, error) {
	if !strings.HasPrefix(child.IssuerSPIFFEID, "spiffe://ckodex.internal/") ||
		!strings.HasPrefix(child.SubjectSPIFFEID, "spiffe://ckodex.internal/") {
		return ScopeAuthority{}, errors.New("authority escalation (I1): SPIFFE ID outside spiffe://ckodex.internal/")
	}
	if !child.ExpiresAt.After(now) {
		return ScopeAuthority{}, errors.New("authority escalation (I1): child expiry already elapsed")
	}
	if child.ExpiresAt.After(parent.ExpiresAt) {
		return ScopeAuthority{}, errors.New("authority escalation (I1): child cannot extend parent expiry")
	}
	if poolRank(child.AllowedPool) < 0 || poolRank(child.AllowedPool) > poolRank(parent.AllowedPool) {
		return ScopeAuthority{}, errors.New("authority escalation (I1): child cannot escalate trust pool")
	}
	if child.AllowNetwork && !parent.AllowNetwork {
		return ScopeAuthority{}, errors.New("authority escalation (I1): child cannot escalate AllowNetwork")
	}
	for _, s := range child.AllowedSecretSchemes {
		if !slices.Contains(parent.AllowedSecretSchemes, s) {
			return ScopeAuthority{}, fmt.Errorf("authority escalation (I1): secret scheme %q not in parent", s)
		}
	}
	for _, m := range child.AllowedMounts {
		if !mountAllowedBy(m, parent.AllowedMounts) {
			return ScopeAuthority{}, fmt.Errorf("authority escalation (I1): mount %q not in parent", m)
		}
	}
	out := child
	out.AllowedSecretSchemes = append([]string(nil), child.AllowedSecretSchemes...)
	out.AllowedMounts = append([]string(nil), child.AllowedMounts...)
	out.ParentDigestSHA384 = parent.digestSHA384()
	return out, nil
}

// ScopeBudget is atomically carved from parent to child (I3: carve, never copy).
type ScopeBudget struct {
	Steps         uint32
	WallMs        uint64
	Checkpoints   uint32
	Branches      uint32
	OutputBytes   uint64
	CpuMillicores uint32
	MemoryMib     uint32
}

// Carve debits req from b atomically; returns an error without mutating b if any dimension exceeds remaining.
func (b *ScopeBudget) Carve(req ScopeBudget) (ScopeBudget, error) {
	if req.Steps > b.Steps {
		return ScopeBudget{}, fmt.Errorf("budget exhausted (I3): %s", DimSteps)
	}
	if req.WallMs > b.WallMs {
		return ScopeBudget{}, fmt.Errorf("budget exhausted (I3): %s", DimWallMs)
	}
	if req.Checkpoints > b.Checkpoints {
		return ScopeBudget{}, fmt.Errorf("budget exhausted (I3): %s", DimCheckpoints)
	}
	if req.Branches > b.Branches {
		return ScopeBudget{}, fmt.Errorf("budget exhausted (I3): %s", DimBranches)
	}
	if req.OutputBytes > b.OutputBytes {
		return ScopeBudget{}, fmt.Errorf("budget exhausted (I3): %s", DimOutputBytes)
	}
	if req.CpuMillicores > b.CpuMillicores {
		return ScopeBudget{}, fmt.Errorf("budget exhausted (I3): %s", DimCpuMillicores)
	}
	if req.MemoryMib > b.MemoryMib {
		return ScopeBudget{}, fmt.Errorf("budget exhausted (I3): %s", DimMemoryMib)
	}
	b.Steps -= req.Steps
	b.WallMs -= req.WallMs
	b.Checkpoints -= req.Checkpoints
	b.Branches -= req.Branches
	b.OutputBytes -= req.OutputBytes
	b.CpuMillicores -= req.CpuMillicores
	b.MemoryMib -= req.MemoryMib
	return req, nil
}

// TraceContext carries W3C traceparent lineage (`child.trace = span_of(parent.trace)`).
type TraceContext struct {
	TraceID      string
	SpanID       string
	ParentSpanID string
	TraceFlags   byte
}

func sha384Hex(s string) string {
	sum := sha512.Sum384([]byte(s))
	return hex.EncodeToString(sum[:])
}

func ensureNonZeroHex(s, fallback string) string {
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return s
		}
	}
	return fallback
}

func NewRootTrace(seed string) TraceContext {
	h := sha384Hex("ckx-trace-root|" + seed)
	return TraceContext{
		TraceID:    ensureNonZeroHex(h[:32], "00000000000000000000000000000001"),
		SpanID:     ensureNonZeroHex(h[32:48], "0000000000000001"),
		TraceFlags: 0x01,
	}
}

func (t TraceContext) String() string {
	return fmt.Sprintf("00-%s-%s-%02x", t.TraceID, t.SpanID, t.TraceFlags)
}

func (t TraceContext) ChildSpan(childLeaseID string, seq uint64) TraceContext {
	h := sha384Hex(fmt.Sprintf("ckx-trace-span|%s|%s|%s|%d", t.TraceID, t.SpanID, childLeaseID, seq))
	span := ensureNonZeroHex(h[:16], "0000000000000002")
	if span == t.SpanID {
		span = ensureNonZeroHex(h[16:32], "0000000000000003")
	}
	return TraceContext{
		TraceID:      t.TraceID,
		SpanID:       span,
		ParentSpanID: t.SpanID,
		TraceFlags:   t.TraceFlags,
	}
}

// DependencySpec declares a dependency acquired in topological order during boot (I10).
type DependencySpec struct {
	DepID        string
	DependsOn    []string
	InitDeadline time.Duration
	Acquire      func(ctx context.Context) error
	Release      func()
}

func topologicalOrderDeps(deps []DependencySpec) ([]DependencySpec, error) {
	byID := make(map[string]DependencySpec, len(deps))
	inDeg := make(map[string]int, len(deps))
	children := make(map[string][]string, len(deps))
	for _, d := range deps {
		if strings.TrimSpace(d.DepID) == "" {
			return nil, errors.New("dependency DepID must be non-empty")
		}
		if _, exists := byID[d.DepID]; exists {
			return nil, fmt.Errorf("duplicate dependency %q", d.DepID)
		}
		byID[d.DepID] = d
		inDeg[d.DepID] = 0
	}
	for _, d := range deps {
		for _, req := range d.DependsOn {
			if _, ok := byID[req]; !ok {
				return nil, fmt.Errorf("unknown dependency %q required by %q", req, d.DepID)
			}
			if req == d.DepID {
				return nil, fmt.Errorf("dependency cycle on %q", d.DepID)
			}
			children[req] = append(children[req], d.DepID)
			inDeg[d.DepID]++
		}
	}
	var queue []string
	for id, deg := range inDeg {
		if deg == 0 {
			queue = append(queue, id)
		}
	}
	sort.Strings(queue)
	ordered := make([]DependencySpec, 0, len(deps))
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		ordered = append(ordered, byID[id])
		kids := children[id]
		sort.Strings(kids)
		for _, k := range kids {
			inDeg[k]--
			if inDeg[k] == 0 {
				queue = append(queue, k)
			}
		}
	}
	if len(ordered) != len(deps) {
		return nil, errors.New("dependency cycle detected during boot ordering")
	}
	return ordered, nil
}

// ShutdownPlan splits a bounded shutdown deadline across phases (I12).
type ShutdownPlan struct {
	ShutdownDeadline time.Duration
	Settle           time.Duration
	Cancel           time.Duration
	Abort            time.Duration
	Finalize         time.Duration
	Release          time.Duration
}

func DefaultShutdownPlan() ShutdownPlan {
	return ShutdownPlan{
		ShutdownDeadline: 10 * time.Second,
		Settle:           4 * time.Second,
		Cancel:           2 * time.Second,
		Abort:            1500 * time.Millisecond,
		Finalize:         1500 * time.Millisecond,
		Release:          1 * time.Second,
	}
}

func (p ShutdownPlan) Validate() error {
	if p.ShutdownDeadline <= 0 {
		return errors.New("invalid shutdown plan (I12): ShutdownDeadline must be > 0")
	}
	if p.Finalize <= 0 {
		return errors.New("invalid shutdown plan (I12): Finalize must be > 0")
	}
	if p.Settle < 0 || p.Cancel < 0 || p.Abort < 0 || p.Release < 0 {
		return errors.New("invalid shutdown plan (I12): negative phase budget")
	}
	rem := p.ShutdownDeadline
	for _, phase := range []time.Duration{p.Settle, p.Cancel, p.Abort, p.Finalize, p.Release} {
		if phase > rem {
			return fmt.Errorf("invalid shutdown plan (I12): phase budgets exceed deadline %v", p.ShutdownDeadline)
		}
		rem -= phase
	}
	return nil
}

func clampChildShutdownPlan(plan ShutdownPlan, remaining time.Duration) (ShutdownPlan, error) {
	if remaining <= 0 {
		return ShutdownPlan{}, errors.New("parent shutdown deadline exhausted")
	}
	child := ShutdownPlan{ShutdownDeadline: remaining}
	left := remaining
	take := func(want time.Duration) time.Duration {
		if want <= 0 || left <= 0 {
			return 0
		}
		if want > left {
			got := left
			left = 0
			return got
		}
		left -= want
		return want
	}
	child.Finalize = take(plan.Finalize)
	if child.Finalize <= 0 {
		return ShutdownPlan{}, errors.New("insufficient remaining shutdown deadline for child finalize")
	}
	child.Settle = take(plan.Settle)
	child.Cancel = take(plan.Cancel)
	child.Abort = take(plan.Abort)
	child.Release = take(plan.Release)
	if err := child.Validate(); err != nil {
		return ShutdownPlan{}, err
	}
	return child, nil
}

// Receipt types emitted exclusively through EvidenceLease (I7–I8).

type ReadinessReceipt struct {
	ScopeURN             string
	LeaseID              string
	CapabilityLockDigest string
	PolicyBundleHash     string
	GrantedDependencies  []string
	Traceparent          string
	EmittedAtUnixMs      int64
	ReceiptSHA384        string
}

type InitFailedReceipt struct {
	ScopeURN                    string
	LeaseID                     string
	FailedPhase                 ScopePhase
	Reason                      string
	Cause                       CancelCause
	ReleasedDependenciesReverse []string
	Traceparent                 string
	EmittedAtUnixMs             int64
	ReceiptSHA384               string
}

type CancelledActionReceipt struct {
	ScopeURN              string
	LeaseID               string
	OperationDigestSHA384 string
	CancelRecord          *CancelRecord
	Traceparent           string
	EmittedAtUnixMs       int64
	ReceiptSHA384         string
}

type ChildOutcome struct {
	ChildLeaseID     string
	ScopeURN         string
	FinalPhase       ScopePhase
	CancelRecord     *CancelRecord
	CompletedCleanly bool
	ShutdownError    string
}

type ShutdownReceipt struct {
	ScopeURN                    string
	LeaseID                     string
	CancelRecord                *CancelRecord
	ChildOutcomes               []ChildOutcome
	ReleasedDependenciesReverse []string
	Traceparent                 string
	EmittedAtUnixMs             int64
	ReceiptSHA384               string
}

// ResetEvidence clears a Quarantine boot history gate (I9).
type ResetEvidence struct {
	ScopeURN                 string
	QuarantinedReceiptSHA384 string
	ApprovedByActor          string
	Reason                   string
	IssuedAtUnixMs           int64
	ResetSHA384              string
}

func NewResetEvidence(scopeURN, quarantinedReceiptSHA384, actor, reason string) (*ResetEvidence, error) {
	if strings.TrimSpace(scopeURN) == "" || strings.TrimSpace(quarantinedReceiptSHA384) == "" ||
		strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" {
		return nil, errors.New("invalid reset evidence (I9): all fields must be non-empty")
	}
	nowMs := time.Now().UnixMilli()
	ev := &ResetEvidence{
		ScopeURN:                 scopeURN,
		QuarantinedReceiptSHA384: quarantinedReceiptSHA384,
		ApprovedByActor:          actor,
		Reason:                   reason,
		IssuedAtUnixMs:           nowMs,
	}
	ev.ResetSHA384 = ev.canonicalDigest()
	return ev, nil
}

func (e *ResetEvidence) canonicalDigest() string {
	return sha384Hex(fmt.Sprintf("reset|scope=%s|q=%s|actor=%s|reason=%s|ts=%d",
		e.ScopeURN, e.QuarantinedReceiptSHA384, e.ApprovedByActor, e.Reason, e.IssuedAtUnixMs))
}

func (e *ResetEvidence) ValidateAgainst(scopeURN string, last *ShutdownReceipt) error {
	if e == nil {
		return errors.New("invalid reset evidence (I9): nil reset evidence")
	}
	if e.ResetSHA384 != e.canonicalDigest() {
		return errors.New("invalid reset evidence (I9): ResetSHA384 mismatch")
	}
	if e.ScopeURN != scopeURN {
		return fmt.Errorf("invalid reset evidence (I9): scope %q != %q", e.ScopeURN, scopeURN)
	}
	if e.QuarantinedReceiptSHA384 != last.ReceiptSHA384 {
		return errors.New("invalid reset evidence (I9): receipt SHA-384 mismatch")
	}
	return nil
}

// Unexported context key preventing external forgery of scope authority.
type leaseContextKey struct{}

// ScopeFromContext extracts the bound *Scope from ctx if present.
func ScopeFromContext(ctx context.Context) (*Scope, bool) {
	if ctx == nil {
		return nil, false
	}
	s, ok := ctx.Value(leaseContextKey{}).(*Scope)
	return s, ok && s != nil
}

// AuthorityFromContext extracts the attenuated ScopeAuthority from ctx if present.
func AuthorityFromContext(ctx context.Context) (ScopeAuthority, bool) {
	s, ok := ScopeFromContext(ctx)
	if !ok {
		return ScopeAuthority{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authority, true
}

// newEvidenceContext is the SOLE permitted caller of context.WithoutCancel in this package.
// Enforced by both TestWithoutCancelLintRule (AST) and ci/ckx-verify zero_debt audit.
func newEvidenceContext(parent context.Context, deadline time.Duration) (context.Context, context.CancelFunc) {
	detached := context.WithoutCancel(parent)
	return context.WithDeadlineCause(detached, time.Now().Add(deadline), CancelCause{Kind: CauseDeadline})
}

// EvidenceLease survives parent cancellation and restricts effects strictly to EffectEmitReceipt (I7–I8).
type EvidenceLease struct {
	ctx      context.Context
	cancel   context.CancelFunc
	leaseID  string
	scopeURN string
	trace    TraceContext
}

func (e *EvidenceLease) AllowedEffects() []ScopeEffect {
	return []ScopeEffect{EffectEmitReceipt}
}

func (e *EvidenceLease) AuthorizeEffect(effect ScopeEffect) error {
	if effect == EffectEmitReceipt {
		return nil
	}
	return fmt.Errorf("evidence lease forbids effect %q (I7: only emit_receipt allowed)", effect)
}

func (e *EvidenceLease) Close() {
	if e.cancel != nil {
		e.cancel()
	}
}

func (e *EvidenceLease) checkAlive() error {
	if err := e.ctx.Err(); err != nil {
		return fmt.Errorf("evidence lease deadline expired (I8): %w", err)
	}
	return nil
}

func (e *EvidenceLease) EmitReadiness(lockDigest, policyHash string, deps []string) (*ReadinessReceipt, error) {
	if err := e.checkAlive(); err != nil {
		return nil, err
	}
	nowMs := time.Now().UnixMilli()
	depsCopy := append([]string(nil), deps...)
	tp := e.trace.String()
	digest := sha384Hex(fmt.Sprintf("ready|%s|%s|%s|%s|%s|%s|%d",
		e.scopeURN, e.leaseID, lockDigest, policyHash, strings.Join(depsCopy, ","), tp, nowMs))
	return &ReadinessReceipt{
		ScopeURN:             e.scopeURN,
		LeaseID:              e.leaseID,
		CapabilityLockDigest: lockDigest,
		PolicyBundleHash:     policyHash,
		GrantedDependencies:  depsCopy,
		Traceparent:          tp,
		EmittedAtUnixMs:      nowMs,
		ReceiptSHA384:        digest,
	}, nil
}

func (e *EvidenceLease) EmitInitFailed(failedPhase ScopePhase, reason string, cause CancelCause, releasedRev []string) (*InitFailedReceipt, error) {
	if err := e.checkAlive(); err != nil {
		return nil, err
	}
	nowMs := time.Now().UnixMilli()
	rel := append([]string(nil), releasedRev...)
	tp := e.trace.String()
	digest := sha384Hex(fmt.Sprintf("init_failed|%s|%s|%s|%s|%s|%s|%s|%d",
		e.scopeURN, e.leaseID, failedPhase, reason, cause.CanonicalString(), strings.Join(rel, ","), tp, nowMs))
	return &InitFailedReceipt{
		ScopeURN:                    e.scopeURN,
		LeaseID:                     e.leaseID,
		FailedPhase:                 failedPhase,
		Reason:                      reason,
		Cause:                       cause,
		ReleasedDependenciesReverse: rel,
		Traceparent:                 tp,
		EmittedAtUnixMs:             nowMs,
		ReceiptSHA384:               digest,
	}, nil
}

func (e *EvidenceLease) EmitCancelledAction(opDigestSHA384 string, rec *CancelRecord) (*CancelledActionReceipt, error) {
	if err := e.checkAlive(); err != nil {
		return nil, err
	}
	nowMs := time.Now().UnixMilli()
	tp := e.trace.String()
	digest := sha384Hex(fmt.Sprintf("cancelled_action|%s|%s|%s|%s|%s|%d",
		e.scopeURN, e.leaseID, opDigestSHA384, rec.CanonicalString(), tp, nowMs))
	return &CancelledActionReceipt{
		ScopeURN:              e.scopeURN,
		LeaseID:               e.leaseID,
		OperationDigestSHA384: opDigestSHA384,
		CancelRecord:          rec,
		Traceparent:           tp,
		EmittedAtUnixMs:       nowMs,
		ReceiptSHA384:         digest,
	}, nil
}

func (e *EvidenceLease) EmitShutdown(rec *CancelRecord, children []ChildOutcome, releasedRev []string) (*ShutdownReceipt, error) {
	if err := e.checkAlive(); err != nil {
		return nil, err
	}
	nowMs := time.Now().UnixMilli()
	rel := append([]string(nil), releasedRev...)
	tp := e.trace.String()
	var parts []string
	for _, c := range children {
		parts = append(parts, fmt.Sprintf("%s:%s:%s:%t:%s:%s",
			c.ChildLeaseID, c.ScopeURN, c.FinalPhase, c.CompletedCleanly, c.CancelRecord.CanonicalString(), c.ShutdownError))
	}
	digest := sha384Hex(fmt.Sprintf("shutdown|%s|%s|%s|%s|%s|%s|%d",
		e.scopeURN, e.leaseID, rec.CanonicalString(), strings.Join(parts, ";"), strings.Join(rel, ","), tp, nowMs))
	return &ShutdownReceipt{
		ScopeURN:                    e.scopeURN,
		LeaseID:                     e.leaseID,
		CancelRecord:                rec,
		ChildOutcomes:               children,
		ReleasedDependenciesReverse: rel,
		Traceparent:                 tp,
		EmittedAtUnixMs:             nowMs,
		ReceiptSHA384:               digest,
	}, nil
}

// BootConfig configures informed bounded boot for a root Scope (I9–I10).
type BootConfig struct {
	LeaseID              string
	ScopeURN             string
	Kind                 LeaseKind
	Authority            ScopeAuthority
	Deadline             time.Duration
	EvidenceDeadline     time.Duration
	HeartbeatInterval    time.Duration
	RevocableBy          []string
	Budget               ScopeBudget
	Trace                TraceContext
	CapabilityLockDigest string
	ExpectedLockDigest   string
	PolicyBundleHash     string
	ExpectedPolicyHash   string
	LastShutdownReceipt  *ShutdownReceipt
	ResetEvidence        *ResetEvidence
	InitDeadline         time.Duration
	Dependencies         []DependencySpec
	InitialObserver      ScopeObserver
}

// Attenuation narrows a parent Scope into a child Scope (I1–I4).
type Attenuation struct {
	ChildLeaseID     string
	ChildScopeURN    string
	Kind             LeaseKind
	Authority        ScopeAuthority
	Deadline         time.Duration
	Budget           ScopeBudget
	EvidenceDeadline time.Duration
	RevocableBy      []string
}

// Scope is a structured-concurrency, capability-attenuated, supervised tree node.
type Scope struct {
	mu                sync.Mutex
	leaseID           string
	parentURN         string
	scopeURN          string
	kind              LeaseKind
	authority         ScopeAuthority
	deadlineAt        time.Time
	evidenceDeadline  time.Duration
	heartbeatInterval time.Duration
	heartbeatMissed   int
	revocableBy       []string
	budgetRemaining   ScopeBudget
	trace             TraceContext
	phase             ScopePhase
	cancelRecord      *CancelRecord
	grantedDeps       []DependencySpec
	children          []*Scope
	deriveSeq         uint64
	activeTasks       int
	quiescentCh       chan struct{}
	ctx               context.Context
	cancelCause       context.CancelCauseFunc
	stopParentWatch   func() bool
	stopDeadline      context.CancelFunc
	closing           bool
	shutdownOnce      sync.Once
	shutdownReceipt   *ShutdownReceipt
	shutdownErr       error
	hub               *observabilityHub
}

// BootScope runs 5-phase informed boot: Declared -> Resolving -> Verified -> Ready -> Serving.
func BootScope(parentCtx context.Context, cfg BootConfig) (*Scope, *ReadinessReceipt, *InitFailedReceipt, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if strings.TrimSpace(cfg.LeaseID) == "" || strings.TrimSpace(cfg.ScopeURN) == "" {
		return nil, nil, nil, errors.New("LeaseID and ScopeURN must be non-empty")
	}
	if cfg.Deadline <= 0 || cfg.EvidenceDeadline <= 0 {
		return nil, nil, nil, errors.New("Deadline and EvidenceDeadline must be > 0")
	}
	if cfg.Trace.TraceID == "" {
		cfg.Trace = NewRootTrace(cfg.LeaseID)
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 500 * time.Millisecond
	}
	if cfg.InitDeadline <= 0 {
		cfg.InitDeadline = 5 * time.Second
	}

	dl := time.Now().Add(cfg.Deadline)
	dlCtx, stopDL := context.WithDeadlineCause(parentCtx, dl, CancelCause{Kind: CauseDeadline})
	ctx, cancelCause := context.WithCancelCause(dlCtx)

	s := &Scope{
		leaseID:           cfg.LeaseID,
		scopeURN:          cfg.ScopeURN,
		kind:              cfg.Kind,
		authority:         cfg.Authority,
		deadlineAt:        dl,
		evidenceDeadline:  cfg.EvidenceDeadline,
		heartbeatInterval: cfg.HeartbeatInterval,
		revocableBy:       append([]string(nil), cfg.RevocableBy...),
		budgetRemaining:   cfg.Budget,
		trace:             cfg.Trace,
		phase:             PhaseDeclared,
		cancelCause:       cancelCause,
		stopDeadline:      stopDL,
		hub:               newObservabilityHub(cfg.InitialObserver),
	}
	s.ctx = context.WithValue(ctx, leaseContextKey{}, s)
	s.stopParentWatch = context.AfterFunc(parentCtx, func() {
		cause := CancelCause{Kind: CauseParentCancelled, Detail: "parent-context"}
		if c, ok := context.Cause(parentCtx).(CancelCause); ok {
			cause = c
		}
		s.Cancel(cause, CancelHard)
	})

	failBoot := func(err error, cause CancelCause) (*Scope, *ReadinessReceipt, *InitFailedReceipt, error) {
		s.mu.Lock()
		failedPhase := s.phase
		rev := make([]string, 0, len(s.grantedDeps))
		for i := len(s.grantedDeps) - 1; i >= 0; i-- {
			d := s.grantedDeps[i]
			rev = append(rev, d.DepID)
			if d.Release != nil {
				d.Release()
			}
		}
		s.phase = PhaseClosed
		s.mu.Unlock()
		s.Cancel(cause, CancelHard)
		if s.stopParentWatch != nil {
			s.stopParentWatch()
		}
		s.stopDeadline()

		ev, evErr := s.EvidenceLease(s.evidenceDeadline)
		if evErr != nil {
			s.emitEvent(ChannelEvidence, "I7-I8", "scope.receipt.init_failed_error", evErr.Error(), false)
			return nil, nil, nil, fmt.Errorf("%w (evidence lease failed: %v)", err, evErr)
		}
		defer ev.Close()
		receipt, recErr := ev.EmitInitFailed(failedPhase, err.Error(), cause, rev)
		if recErr != nil {
			s.emitEvent(ChannelEvidence, "I7-I8", "scope.receipt.init_failed_error", recErr.Error(), false)
			return nil, nil, nil, fmt.Errorf("%w (init_failed receipt emission failed: %v)", err, recErr)
		}
		if receipt != nil {
			s.emitReceiptEvent("init_failed", receipt.ReceiptSHA384)
		}
		return nil, nil, receipt, err
	}

	// I9: History gate refuses reboot after Quarantine without valid ResetEvidence.
	if cfg.LastShutdownReceipt != nil && cfg.LastShutdownReceipt.CancelRecord.IsQuarantine() {
		if cfg.ResetEvidence == nil {
			s.emitEvent(ChannelDecision, "I9", "scope.history_gate", "quarantine reboot refused without reset evidence", false)
			return failBoot(
				fmt.Errorf("init refused (I9): scope %q last shut down under Quarantine without reset evidence", cfg.ScopeURN),
				CancelCause{Kind: CauseQuarantine, Detail: "history-gate-unreset"},
			)
		}
		if err := cfg.ResetEvidence.ValidateAgainst(cfg.ScopeURN, cfg.LastShutdownReceipt); err != nil {
			s.emitEvent(ChannelDecision, "I9", "scope.history_gate", err.Error(), false)
			return failBoot(err, CancelCause{Kind: CauseQuarantine, Detail: "history-gate-invalid-reset"})
		}
	}
	s.emitEvent(ChannelDecision, "I9", "scope.history_gate", "history gate admitted", true)

	// Phase 2: Resolving in topological order.
	s.mu.Lock()
	s.phase = PhaseResolving
	s.mu.Unlock()
	s.emitEvent(ChannelExecution, "I10", "scope.boot.phase", "declared->resolving", true)

	ordered, err := topologicalOrderDeps(cfg.Dependencies)
	if err != nil {
		return failBoot(err, CancelCause{Kind: CauseDeadline})
	}
	initCtx, initCancel := context.WithTimeout(s.ctx, cfg.InitDeadline)
	defer initCancel()

	var depNames []string
	for _, dep := range ordered {
		depBudget := dep.InitDeadline
		if depBudget <= 0 {
			depBudget = cfg.InitDeadline
		}
		depCtx, depCancel := context.WithTimeout(initCtx, depBudget)
		var acqErr error
		if dep.Acquire != nil {
			acqErr = dep.Acquire(depCtx)
		}
		depCancel()
		if acqErr != nil {
			return failBoot(
				fmt.Errorf("dependency %q failed: %w", dep.DepID, acqErr),
				CancelCause{Kind: CauseDeadline},
			)
		}
		s.mu.Lock()
		s.grantedDeps = append(s.grantedDeps, dep)
		s.mu.Unlock()
		s.emitEvent(ChannelExecution, "I10", "scope.dep.acquire", dep.DepID, true)
		depNames = append(depNames, dep.DepID)
	}

	// Phase 3: Verified digests.
	if cfg.CapabilityLockDigest != cfg.ExpectedLockDigest {
		return failBoot(
			fmt.Errorf("boot digest mismatch on capability_lock_digest: %q != %q", cfg.CapabilityLockDigest, cfg.ExpectedLockDigest),
			CancelCause{Kind: CauseRevoked, Detail: "digest-mismatch"},
		)
	}
	if cfg.PolicyBundleHash != cfg.ExpectedPolicyHash {
		return failBoot(
			fmt.Errorf("boot digest mismatch on policy_bundle_hash: %q != %q", cfg.PolicyBundleHash, cfg.ExpectedPolicyHash),
			CancelCause{Kind: CauseRevoked, Detail: "digest-mismatch"},
		)
	}
	s.mu.Lock()
	s.phase = PhaseVerified
	s.mu.Unlock()

	// Phase 4: Ready receipt emitted via EvidenceLease.
	ev, err := s.EvidenceLease(s.evidenceDeadline)
	if err != nil {
		return failBoot(err, CancelCause{Kind: CauseDeadline})
	}
	defer ev.Close()
	ready, err := ev.EmitReadiness(cfg.CapabilityLockDigest, cfg.PolicyBundleHash, depNames)
	if err != nil {
		return failBoot(err, CancelCause{Kind: CauseDeadline})
	}
	s.emitReceiptEvent("readiness", ready.ReceiptSHA384)
	s.mu.Lock()
	s.phase = PhaseServing
	s.mu.Unlock()
	s.emitEvent(ChannelExecution, "I10", "scope.boot.phase", "verified->serving", true)

	return s, ready, nil, nil
}

func (s *Scope) Context() context.Context { return s.ctx }
func (s *Scope) LeaseID() string          { return s.leaseID }
func (s *Scope) ScopeURN() string         { return s.scopeURN }
func (s *Scope) Traceparent() string      { return s.trace.String() }

func (s *Scope) Phase() ScopePhase {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.phase
}

func (s *Scope) CancelRecord() *CancelRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancelRecord == nil {
		return nil
	}
	cp := *s.cancelRecord
	cp.History = append([]CancelCause(nil), s.cancelRecord.History...)
	return &cp
}

func (s *Scope) BudgetRemaining() ScopeBudget {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.budgetRemaining
}

// Derive creates an attenuated child Scope bounded by parent lifetime, authority, and budget (I1–I4).
func (s *Scope) Derive(att Attenuation) (*Scope, error) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closing {
		return nil, errors.New("cannot derive while parent scope is draining (I4)")
	}
	switch s.phase {
	case PhaseDraining:
		return nil, errors.New("cannot derive while parent scope is draining (I4)")
	case PhaseClosed:
		return nil, errors.New("cannot derive from closed scope")
	case PhaseServing:
	default:
		return nil, fmt.Errorf("cannot derive while phase is %s", s.phase)
	}
	if s.cancelRecord != nil {
		return nil, s.cancelRecord.EffectiveCause
	}
	if strings.TrimSpace(att.ChildLeaseID) == "" || strings.TrimSpace(att.ChildScopeURN) == "" {
		return nil, errors.New("ChildLeaseID and ChildScopeURN must be non-empty")
	}
	if att.Deadline <= 0 || att.EvidenceDeadline <= 0 {
		return nil, errors.New("child Deadline and EvidenceDeadline must be > 0")
	}
	if !s.deadlineAt.After(now) {
		return nil, errors.New("deadline violation (I2): parent deadline elapsed")
	}

	childAuth, err := attenuateAuthority(s.authority, att.Authority, now)
	if err != nil {
		return nil, err
	}
	carved, err := s.budgetRemaining.Carve(att.Budget)
	if err != nil {
		return nil, err
	}

	childDL := now.Add(att.Deadline)
	if childDL.After(s.deadlineAt) {
		childDL = s.deadlineAt
	}
	s.deriveSeq++
	childTrace := s.trace.ChildSpan(att.ChildLeaseID, s.deriveSeq)

	dlCtx, stopDL := context.WithDeadlineCause(s.ctx, childDL, CancelCause{Kind: CauseDeadline})
	childCtx, childCancelCause := context.WithCancelCause(dlCtx)

	child := &Scope{
		leaseID:           att.ChildLeaseID,
		parentURN:         s.scopeURN,
		scopeURN:          att.ChildScopeURN,
		kind:              att.Kind,
		authority:         childAuth,
		deadlineAt:        childDL,
		evidenceDeadline:  att.EvidenceDeadline,
		heartbeatInterval: s.heartbeatInterval,
		revocableBy:       append([]string(nil), att.RevocableBy...),
		budgetRemaining:   carved,
		trace:             childTrace,
		phase:             PhaseServing,
		cancelCause:       childCancelCause,
		stopDeadline:      stopDL,
		hub:               s.hub,
	}
	child.ctx = context.WithValue(childCtx, leaseContextKey{}, child)
	child.stopParentWatch = context.AfterFunc(s.ctx, func() {
		cause := CancelCause{Kind: CauseParentCancelled, Detail: s.leaseID}
		if c, ok := context.Cause(s.ctx).(CancelCause); ok && c.IsQuarantine() {
			cause = c
		}
		child.Cancel(cause, CancelHard)
	})
	s.children = append(s.children, child)
	if s.hub != nil {
		s.hub.emit(ScopeObservabilityEvent{
			TimestampUnixMs: time.Now().UnixMilli(),
			Channel:         ChannelDecision,
			Invariant:       "I1-I3",
			EventKind:       "scope.derive",
			ScopeURN:        s.scopeURN,
			ParentURN:       s.parentURN,
			LeaseID:         s.leaseID,
			Kind:            s.kind,
			Phase:           s.phase,
			Trace:           s.trace,
			BudgetRemaining: s.budgetRemaining,
			AllowedPool:     s.authority.AllowedPool,
			Detail:          child.leaseID,
			StatusOK:        true,
			Admitted:        true,
		})
	}
	return child, nil
}

// Cancel records dual-cause cancellation, cancels the Go context, and cascades to children (I6).
func (s *Scope) Cancel(cause CancelCause, level CancelLevel) {
	s.mu.Lock()
	changed := false
	if s.cancelRecord == nil {
		s.cancelRecord = NewCancelRecord(cause, level)
		changed = true
	} else {
		prevEff := s.cancelRecord.EffectiveCause
		prevLevel := s.cancelRecord.Level
		s.cancelRecord.Record(cause, level)
		changed = s.cancelRecord.EffectiveCause != prevEff || s.cancelRecord.Level != prevLevel
	}
	eff := s.cancelRecord.EffectiveCause
	kids := append([]*Scope(nil), s.children...)
	id := s.leaseID
	s.mu.Unlock()

	if !changed {
		return
	}
	s.cancelCause(eff)
	s.emitEvent(ChannelDecision, "I6", "scope.cancel", eff.CanonicalString(), false)

	childCause := CancelCause{Kind: CauseParentCancelled, Detail: id}
	if eff.IsQuarantine() {
		childCause = eff
	}
	for _, kid := range kids {
		kid.Cancel(childCause, level)
	}
}

// RecordHeartbeat tracks remote liveness; cancels hard on revocation or heartbeat_missed > 3 (I5).
func (s *Scope) RecordHeartbeat(acked bool, remoteRevoked bool) *CancelRecord {
	if remoteRevoked {
		s.emitEvent(ChannelTelemetry, "I5", "scope.heartbeat", "remote-revoked", false)
		s.Cancel(CancelCause{Kind: CauseRevoked, Detail: "remote-heartbeat"}, CancelHard)
		return s.CancelRecord()
	}
	s.mu.Lock()
	if acked {
		s.heartbeatMissed = 0
		s.mu.Unlock()
		s.emitEvent(ChannelTelemetry, "", "scope.heartbeat", "acked", true)
		return nil
	}
	s.heartbeatMissed++
	missed := s.heartbeatMissed
	s.mu.Unlock()
	if missed > 3 {
		s.emitEvent(ChannelTelemetry, "I5", "scope.heartbeat", fmt.Sprintf("missed=%d", missed), false)
		s.Cancel(CancelCause{Kind: CauseParentCancelled, Detail: "heartbeat-missed"}, CancelHard)
		return s.CancelRecord()
	}
	s.emitEvent(ChannelTelemetry, "", "scope.heartbeat", fmt.Sprintf("missed=%d", missed), false)
	return nil
}

// EvidenceLease detaches from cancellation via newEvidenceContext for receipt emission only (I7–I8).
func (s *Scope) EvidenceLease(deadline time.Duration) (*EvidenceLease, error) {
	if deadline <= 0 {
		return nil, errors.New("evidence deadline must be > 0")
	}
	ctx, cancel := newEvidenceContext(s.ctx, deadline)
	return &EvidenceLease{
		ctx:      ctx,
		cancel:   cancel,
		leaseID:  s.leaseID,
		scopeURN: s.scopeURN,
		trace:    s.trace,
	}, nil
}

func cloneCancelRecord(src *CancelRecord) *CancelRecord {
	if src == nil {
		return nil
	}
	cp := *src
	cp.History = append([]CancelCause(nil), src.History...)
	return &cp
}

func (s *Scope) beginTaskLocked() {
	if s.activeTasks == 0 {
		s.quiescentCh = make(chan struct{})
	}
	s.activeTasks++
}

func (s *Scope) endTask() {
	s.mu.Lock()
	s.activeTasks--
	if s.activeTasks == 0 && s.quiescentCh != nil {
		close(s.quiescentCh)
		s.quiescentCh = nil
	}
	s.mu.Unlock()
}

func (s *Scope) waitQuiescent(timeout time.Duration) bool {
	if timeout <= 0 {
		return false
	}
	s.mu.Lock()
	ch := s.quiescentCh
	s.mu.Unlock()
	if ch == nil {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		return false
	}
}

// Shutdown executes Drain -> Settle -> Cancel -> Abort -> Finalize -> Release (I8, I11, I12).
// Shutdown is idempotent: once validated, the teardown runs exactly once and subsequent
// callers receive the recorded receipt and error.
func (s *Scope) Shutdown(plan ShutdownPlan, releaseDep func(string)) (*ShutdownReceipt, error) {
	if err := plan.Validate(); err != nil {
		return nil, err
	}

	s.shutdownOnce.Do(func() {
		shutdownEnd := time.Now().Add(plan.ShutdownDeadline)
		childrenDeadline := shutdownEnd.Add(-plan.Finalize - plan.Release)

		// Phase 1: Drain.
		s.mu.Lock()
		s.closing = true
		if s.phase != PhaseClosed {
			s.phase = PhaseDraining
		}
		if s.cancelRecord == nil {
			s.cancelRecord = NewCancelRecord(CancelCause{Kind: CauseShutdown, Detail: string(ShutdownDrain)}, CancelLevel(CancelSoft))
		} else {
			s.cancelRecord.Record(CancelCause{Kind: CauseShutdown, Detail: string(ShutdownDrain)}, CancelSoft)
		}
		kids := append([]*Scope(nil), s.children...)
		s.mu.Unlock()

		// Phase 2: Settle.
		if !s.waitQuiescent(plan.Settle) {
			// Phase 3: Cancel (soft).
			s.Cancel(CancelCause{Kind: CauseShutdown, Detail: string(ShutdownCancel)}, CancelSoft)
			if !s.waitQuiescent(plan.Cancel) {
				// Phase 4: Abort (hard).
				s.Cancel(CancelCause{Kind: CauseShutdown, Detail: string(ShutdownAbort)}, CancelHard)
				if !s.waitQuiescent(plan.Abort) {
					s.emitEvent(ChannelDecision, "I11-I12", "scope.shutdown.abort_quiesce_timeout", fmt.Sprintf("abort quiesce timed out after %s", plan.Abort), false)
				}
			}
		}

		// Close all child scopes recursively so I11 (no orphans) holds by construction.
		outcomes := make([]ChildOutcome, 0, len(kids))
		for _, kid := range kids {
			var childErr error
			if kid.Phase() != PhaseClosed {
				rem := time.Until(childrenDeadline)
				if rem <= 0 {
					rem = time.Until(shutdownEnd)
				}
				kidPlan, planErr := clampChildShutdownPlan(plan, rem)
				if planErr != nil {
					childErr = fmt.Errorf("child %s shutdown budget exhausted: %w", kid.LeaseID(), planErr)
				} else if _, err := kid.Shutdown(kidPlan, nil); err != nil {
					childErr = fmt.Errorf("child %s shutdown failed: %w", kid.LeaseID(), err)
				}
				if childErr != nil {
					s.emitEvent(ChannelDecision, "I11", "scope.shutdown.child_error", childErr.Error(), false)
				}
			}
			kidRec := kid.CancelRecord()
			clean := childErr == nil && (kidRec == nil || kidRec.EffectiveCause.Kind == CauseShutdown)
			errMsg := ""
			if childErr != nil {
				errMsg = childErr.Error()
			}
			outcomes = append(outcomes, ChildOutcome{
				ChildLeaseID:     kid.LeaseID(),
				ScopeURN:         kid.ScopeURN(),
				FinalPhase:       kid.Phase(),
				CancelRecord:     kidRec,
				CompletedCleanly: clean,
				ShutdownError:    errMsg,
			})
		}

		s.mu.Lock()
		rec := cloneCancelRecord(s.cancelRecord)
		rev := make([]string, 0, len(s.grantedDeps))
		depsToRelease := make([]DependencySpec, 0, len(s.grantedDeps))
		for i := len(s.grantedDeps) - 1; i >= 0; i-- {
			rev = append(rev, s.grantedDeps[i].DepID)
			depsToRelease = append(depsToRelease, s.grantedDeps[i])
		}
		s.mu.Unlock()

		// Phase 5: Finalize via detached EvidenceLease (guarantees ShutdownReceipt even after Abort).
		ev, err := s.EvidenceLease(plan.Finalize)
		if err != nil {
			s.mu.Lock()
			s.shutdownErr = err
			s.mu.Unlock()
			return
		}
		defer ev.Close()
		receipt, err := ev.EmitShutdown(rec, outcomes, rev)
		if err != nil {
			s.mu.Lock()
			s.shutdownErr = err
			s.mu.Unlock()
			return
		}
		s.emitReceiptEvent("shutdown", receipt.ReceiptSHA384)

		// Phase 6: Release dependencies in reverse topological order and close.
		for _, d := range depsToRelease {
			if d.Release != nil {
				d.Release()
			}
			if releaseDep != nil {
				releaseDep(d.DepID)
			}
		}
		if s.stopParentWatch != nil {
			s.stopParentWatch()
		}
		if s.stopDeadline != nil {
			s.stopDeadline()
		}
		if rec != nil {
			s.cancelCause(rec.EffectiveCause)
		}
		s.mu.Lock()
		s.phase = PhaseClosed
		s.shutdownReceipt = receipt
		s.mu.Unlock()
	})

	s.mu.Lock()
	receipt, err := s.shutdownReceipt, s.shutdownErr
	s.mu.Unlock()
	return receipt, err
}

// ExecuteGraphQLScoped executes a GraphQL query bound to scope cancellation via context.AfterFunc.
// If cancelled, emits a CancelledActionReceipt through the detached EvidenceLease (I8).
func (c *Client) ExecuteGraphQLScoped(ctx context.Context, scope *Scope, query string) ([]byte, *CancelledActionReceipt, error) {
	if scope == nil {
		return nil, nil, errors.New("scope must not be nil")
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	opDigest := sha384Hex(query)

	emitCancel := func(fallback CancelCause) (*CancelledActionReceipt, error) {
		rec := scope.CancelRecord()
		if rec == nil {
			rec = NewCancelRecord(fallback, CancelHard)
		}
		ev, err := scope.EvidenceLease(1500 * time.Millisecond)
		if err != nil {
			scope.emitEvent(ChannelEvidence, "I7-I8", "scope.receipt.cancelled_action_error", err.Error(), false)
			return nil, fmt.Errorf("%w (evidence lease failed: %v)", rec.EffectiveCause, err)
		}
		defer ev.Close()
		receipt, recErr := ev.EmitCancelledAction(opDigest, rec)
		if recErr != nil {
			scope.emitEvent(ChannelEvidence, "I7-I8", "scope.receipt.cancelled_action_error", recErr.Error(), false)
			return nil, fmt.Errorf("%w (cancelled_action receipt emission failed: %v)", rec.EffectiveCause, recErr)
		}
		if receipt != nil {
			scope.emitReceiptEvent("cancelled_action", receipt.ReceiptSHA384)
		}
		return receipt, rec.EffectiveCause
	}

	scope.mu.Lock()
	phase := scope.phase
	closing := scope.closing
	alreadyCancelled := scope.cancelRecord != nil
	admitted := phase == PhaseServing && !closing && !alreadyCancelled && scope.ctx.Err() == nil
	if admitted {
		scope.beginTaskLocked()
	}
	scope.mu.Unlock()

	if !admitted {
		if alreadyCancelled || scope.ctx.Err() != nil {
			r, err := emitCancel(CancelCause{Kind: CauseDeadline})
			return nil, r, err
		}
		if closing {
			return nil, nil, fmt.Errorf("scope is draining (phase=%s)", phase)
		}
		return nil, nil, fmt.Errorf("scope is not serving (phase=%s)", phase)
	}
	defer scope.endTask()

	tok, err := c.lib.NewCancelToken()
	if err != nil {
		return nil, nil, err
	}
	defer tok.Close()

	stopScope := context.AfterFunc(scope.ctx, tok.Cancel)
	defer stopScope()

	var stopCaller func() bool
	if ctx != nil && ctx != scope.ctx {
		stopCaller = context.AfterFunc(ctx, tok.Cancel)
		defer stopCaller()
	}

	resp, execErr := c.ExecuteGraphQL(query, tok)
	if execErr != nil {
		if scope.ctx.Err() != nil {
			scope.emitEvent(ChannelExecution, "I8", "scope.action", "cancelled", false)
			r, cErr := emitCancel(CancelCause{Kind: CauseDeadline})
			return nil, r, cErr
		}
		if ctx != nil && ctx.Err() != nil {
			scope.emitEvent(ChannelExecution, "", "scope.action", "caller-cancelled", false)
			return nil, nil, ctx.Err()
		}
		var abiErr *AbiError
		if errors.As(execErr, &abiErr) && abiErr.Status == StatusErrCancelled {
			scope.emitEvent(ChannelExecution, "I8", "scope.action", "cancelled", false)
			r, cErr := emitCancel(CancelCause{Kind: CauseDeadline})
			return nil, r, cErr
		}
		scope.emitEvent(ChannelExecution, "", "scope.action", execErr.Error(), false)
		return nil, nil, execErr
	}
	if scope.ctx.Err() != nil {
		scope.emitEvent(ChannelExecution, "I8", "scope.action", "cancelled", false)
		r, cErr := emitCancel(CancelCause{Kind: CauseDeadline})
		return nil, r, cErr
	}
	if ctx != nil && ctx.Err() != nil {
		scope.emitEvent(ChannelExecution, "", "scope.action", "caller-cancelled", false)
		return nil, nil, ctx.Err()
	}
	scope.emitEvent(ChannelExecution, "", "scope.action", "ok", true)
	return resp, nil, nil
}
