package gopurego

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// MaxObservabilityEvents bounds the in-memory ring buffer per scope tree.
const MaxObservabilityEvents = 1024

// TruthChannel models the CKODEX Four Truth Channels.
type TruthChannel string

const (
	ChannelTelemetry TruthChannel = "telemetry"
	ChannelExecution TruthChannel = "execution"
	ChannelDecision  TruthChannel = "decision"
	ChannelEvidence  TruthChannel = "evidence"
)

// ScopeObservabilityEvent is the canonical four-channel record emitted by Scope transitions.
type ScopeObservabilityEvent struct {
	Seq                 uint64
	TimestampUnixMs     int64
	Channel             TruthChannel
	Invariant           string
	EventKind           string
	ScopeURN            string
	ParentURN           string
	LeaseID             string
	Kind                LeaseKind
	Phase               ScopePhase
	Trace               TraceContext
	DeadlineRemainingMs uint64
	BudgetRemaining     ScopeBudget
	AllowedPool         TrustPool
	FirstCause          string
	EffectiveCause      string
	CancelLevel         CancelLevel
	ReceiptKind         string
	ReceiptSHA384       string
	Detail              string
	DurationMs          uint64
	StatusOK            bool
	Admitted            bool
	Cancelled           bool
}

// ScopeObserver receives live events from a Scope supervision tree.
type ScopeObserver interface {
	OnScopeEvent(ev ScopeObservabilityEvent)
}

// ScopeObserverFunc adapts a plain function to ScopeObserver.
type ScopeObserverFunc func(ev ScopeObservabilityEvent)

func (f ScopeObserverFunc) OnScopeEvent(ev ScopeObservabilityEvent) {
	if f != nil {
		f(ev)
	}
}

// ScopeSnapshot is a read-only recursive snapshot of a live Scope tree.
type ScopeSnapshot struct {
	LeaseID             string
	ParentURN           string
	ScopeURN            string
	Kind                LeaseKind
	Phase               ScopePhase
	Trace               TraceContext
	DeadlineRemainingMs uint64
	EvidenceDeadlineMs  uint64
	HeartbeatIntervalMs uint64
	HeartbeatMissed     int
	BudgetRemaining     ScopeBudget
	AllowedPool         TrustPool
	AllowNetwork        bool
	GrantedDependencies []string
	CancelRecord        *CancelRecord
	Children            []ScopeSnapshot
}

type tapEntry struct {
	id  uint64
	obs ScopeObserver
}

type observabilityHub struct {
	dispatchMu sync.Mutex
	mu         sync.Mutex
	nextSeq    uint64
	nextID     uint64
	events     []ScopeObservabilityEvent
	taps       []tapEntry
}

func newObservabilityHub(initial ScopeObserver) *observabilityHub {
	h := &observabilityHub{nextSeq: 1, nextID: 1}
	if initial != nil {
		h.taps = append(h.taps, tapEntry{id: h.nextID, obs: initial})
		h.nextID++
	}
	return h
}

func (h *observabilityHub) emit(ev ScopeObservabilityEvent) {
	h.dispatchMu.Lock()
	defer h.dispatchMu.Unlock()

	h.mu.Lock()
	ev.Seq = h.nextSeq
	h.nextSeq++
	if ev.TimestampUnixMs == 0 {
		ev.TimestampUnixMs = time.Now().UnixMilli()
	}
	if len(h.events) >= MaxObservabilityEvents {
		h.events = append(h.events[1:], ev)
	} else {
		h.events = append(h.events, ev)
	}
	observers := make([]ScopeObserver, len(h.taps))
	for i, t := range h.taps {
		observers[i] = t.obs
	}
	h.mu.Unlock()

	for _, obs := range observers {
		obs.OnScopeEvent(ev)
	}
}

func (h *observabilityHub) tap(obs ScopeObserver, replay bool) func() {
	if obs == nil {
		return func() {}
	}
	h.dispatchMu.Lock()
	h.mu.Lock()
	id := h.nextID
	h.nextID++
	var hist []ScopeObservabilityEvent
	if replay {
		hist = append([]ScopeObservabilityEvent(nil), h.events...)
	}
	h.taps = append(h.taps, tapEntry{id: id, obs: obs})
	h.mu.Unlock()

	for _, ev := range hist {
		obs.OnScopeEvent(ev)
	}
	h.dispatchMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			filtered := h.taps[:0]
			for _, t := range h.taps {
				if t.id != id {
					filtered = append(filtered, t)
				}
			}
			h.taps = filtered
		})
	}
}

func (h *observabilityHub) snapshotEvents() []ScopeObservabilityEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]ScopeObservabilityEvent(nil), h.events...)
}

func (s *Scope) emitEvent(channel TruthChannel, invariant, kind, detail string, statusOK bool) {
	if s.hub == nil {
		return
	}
	now := time.Now()
	s.mu.Lock()
	remMs := uint64(0)
	if s.deadlineAt.After(now) {
		remMs = uint64(s.deadlineAt.Sub(now).Milliseconds())
	}
	ev := ScopeObservabilityEvent{
		TimestampUnixMs:     now.UnixMilli(),
		Channel:             channel,
		Invariant:           invariant,
		EventKind:           kind,
		ScopeURN:            s.scopeURN,
		ParentURN:           s.parentURN,
		LeaseID:             s.leaseID,
		Kind:                s.kind,
		Phase:               s.phase,
		Trace:               s.trace,
		DeadlineRemainingMs: remMs,
		BudgetRemaining:     s.budgetRemaining,
		AllowedPool:         s.authority.AllowedPool,
		Detail:              detail,
		StatusOK:            statusOK,
		Admitted:            statusOK,
	}
	if s.cancelRecord != nil {
		ev.FirstCause = s.cancelRecord.FirstCause.CanonicalString()
		ev.EffectiveCause = s.cancelRecord.EffectiveCause.CanonicalString()
		ev.CancelLevel = s.cancelRecord.Level
		ev.Cancelled = true
	}
	s.mu.Unlock()
	s.hub.emit(ev)
}

func (s *Scope) emitReceiptEvent(receiptKind, receiptSHA384 string) {
	if s.hub == nil {
		return
	}
	now := time.Now()
	s.mu.Lock()
	remMs := uint64(0)
	if s.deadlineAt.After(now) {
		remMs = uint64(s.deadlineAt.Sub(now).Milliseconds())
	}
	ev := ScopeObservabilityEvent{
		TimestampUnixMs:     now.UnixMilli(),
		Channel:             ChannelEvidence,
		Invariant:           "I7-I8",
		EventKind:           "scope.receipt." + receiptKind,
		ScopeURN:            s.scopeURN,
		ParentURN:           s.parentURN,
		LeaseID:             s.leaseID,
		Kind:                s.kind,
		Phase:               s.phase,
		Trace:               s.trace,
		DeadlineRemainingMs: remMs,
		BudgetRemaining:     s.budgetRemaining,
		AllowedPool:         s.authority.AllowedPool,
		ReceiptKind:         receiptKind,
		ReceiptSHA384:       receiptSHA384,
		StatusOK:            true,
		Admitted:            true,
	}
	if s.cancelRecord != nil {
		ev.FirstCause = s.cancelRecord.FirstCause.CanonicalString()
		ev.EffectiveCause = s.cancelRecord.EffectiveCause.CanonicalString()
		ev.CancelLevel = s.cancelRecord.Level
		ev.Cancelled = true
	}
	s.mu.Unlock()
	s.hub.emit(ev)
}

// Tap attaches a live observer for future events on this scope tree and returns a detach func.
func (s *Scope) Tap(obs ScopeObserver) func() {
	if s.hub == nil {
		return func() {}
	}
	return s.hub.tap(obs, false)
}

// TapWithReplay attaches a live observer, replaying buffered history first, and returns a detach func.
func (s *Scope) TapWithReplay(obs ScopeObserver) func() {
	if s.hub == nil {
		return func() {}
	}
	return s.hub.tap(obs, true)
}

// Events returns a copy of all buffered observability events on this scope tree.
func (s *Scope) Events() []ScopeObservabilityEvent {
	if s.hub == nil {
		return nil
	}
	return s.hub.snapshotEvents()
}

// Snapshot returns a read-only recursive snapshot of this Scope and all children.
func (s *Scope) Snapshot() ScopeSnapshot {
	now := time.Now()
	s.mu.Lock()
	remMs := uint64(0)
	if s.deadlineAt.After(now) {
		remMs = uint64(s.deadlineAt.Sub(now).Milliseconds())
	}
	deps := make([]string, len(s.grantedDeps))
	for i, d := range s.grantedDeps {
		deps[i] = d.DepID
	}
	var recCopy *CancelRecord
	if s.cancelRecord != nil {
		c := *s.cancelRecord
		c.History = append([]CancelCause(nil), s.cancelRecord.History...)
		recCopy = &c
	}
	kids := append([]*Scope(nil), s.children...)
	snap := ScopeSnapshot{
		LeaseID:             s.leaseID,
		ParentURN:           s.parentURN,
		ScopeURN:            s.scopeURN,
		Kind:                s.kind,
		Phase:               s.phase,
		Trace:               s.trace,
		DeadlineRemainingMs: remMs,
		EvidenceDeadlineMs:  uint64(s.evidenceDeadline.Milliseconds()),
		HeartbeatIntervalMs: uint64(s.heartbeatInterval.Milliseconds()),
		HeartbeatMissed:     s.heartbeatMissed,
		BudgetRemaining:     s.budgetRemaining,
		AllowedPool:         s.authority.AllowedPool,
		AllowNetwork:        s.authority.AllowNetwork,
		GrantedDependencies: deps,
		CancelRecord:        recCopy,
	}
	s.mu.Unlock()

	for _, kid := range kids {
		snap.Children = append(snap.Children, kid.Snapshot())
	}
	return snap
}

func otlpStr(k, v string) map[string]any {
	return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
}

func otlpInt(k string, v uint64) map[string]any {
	return map[string]any{"key": k, "value": map[string]any{"intValue": fmt.Sprintf("%d", v)}}
}

func otlpBool(k string, v bool) map[string]any {
	return map[string]any{"key": k, "value": map[string]any{"boolValue": v}}
}

// ExportOTLPJSON encodes buffered four-channel events as canonical OTLP/HTTP JSON resourceSpans
// matching the Rust libdagger-adapters exporter and ckx-dagger studio collector verbatim.
func (s *Scope) ExportOTLPJSON(runID, workspace, policyEpoch, trustEpoch string) ([]byte, error) {
	events := s.Events()
	rootDigest := sha384Hex(fmt.Sprintf("go-scope-merkle|%s|%d", s.scopeURN, len(events)))
	spans := make([]map[string]any, 0, len(events))
	for _, ev := range events {
		tsMs := ev.TimestampUnixMs
		if tsMs < 0 {
			tsMs = 0
		}
		var startNs uint64
		if uint64(tsMs) > math.MaxUint64/1_000_000 {
			startNs = math.MaxUint64
		} else {
			startNs = uint64(tsMs) * 1_000_000
		}
		endNs := startNs
		if ev.DurationMs > (math.MaxUint64-startNs)/1_000_000 {
			endNs = math.MaxUint64
		} else {
			endNs = startNs + ev.DurationMs*1_000_000
		}
		vertex := sha384Hex(fmt.Sprintf("vertex|%s|%s|%s", ev.ScopeURN, ev.LeaseID, ev.EventKind))
		input := sha384Hex(fmt.Sprintf("input|%d|%s|%s", ev.Seq, ev.Trace.String(), ev.Channel))
		if ev.ReceiptSHA384 != "" {
			input = ev.ReceiptSHA384
		}
		attrs := []map[string]any{
			otlpStr("ckodex.policy_epoch", policyEpoch),
			otlpStr("ckodex.trust_epoch", trustEpoch),
			otlpStr("ckodex.trust_tier", string(ev.AllowedPool)),
			otlpStr("ckodex.vertex_sha384", vertex),
			otlpStr("ckodex.input_sha384", input),
			otlpStr("ckodex.evidence_merkle_root_sha384", rootDigest),
			otlpBool("dagger.cached", false),
			otlpStr("ckx.scope.lease_id", ev.LeaseID),
			otlpStr("ckx.scope.urn", ev.ScopeURN),
			otlpStr("ckx.scope.kind", string(ev.Kind)),
			otlpStr("ckx.scope.phase", string(ev.Phase)),
			otlpStr("ckx.scope.truth_channel", string(ev.Channel)),
			otlpInt("ckx.scope.deadline_remaining_ms", ev.DeadlineRemainingMs),
			otlpInt("ckx.scope.budget_steps_remaining", uint64(ev.BudgetRemaining.Steps)),
		}
		if ev.ParentURN != "" {
			attrs = append(attrs, otlpStr("ckx.scope.parent_urn", ev.ParentURN))
		}
		if ev.Invariant != "" {
			attrs = append(attrs, otlpStr("ckx.scope.invariant", ev.Invariant))
		}
		if ev.FirstCause != "" {
			attrs = append(attrs, otlpStr("ckx.scope.first_cause", ev.FirstCause))
		}
		if ev.EffectiveCause != "" {
			attrs = append(attrs, otlpStr("ckx.scope.effective_cause", ev.EffectiveCause))
		}
		if ev.CancelLevel != "" {
			attrs = append(attrs, otlpStr("ckx.scope.cancel_level", string(ev.CancelLevel)))
		}
		if ev.ReceiptKind != "" {
			attrs = append(attrs, otlpStr("ckx.scope.receipt_kind", ev.ReceiptKind))
		}
		if ev.ReceiptSHA384 != "" {
			attrs = append(attrs, otlpStr("ckx.scope.receipt_sha384", ev.ReceiptSHA384))
		}
		statusCode := 1
		if !ev.StatusOK {
			statusCode = 2
		}
		spans = append(spans, map[string]any{
			"traceId":           ev.Trace.TraceID,
			"spanId":            fmt.Sprintf("%s-%d", ev.Trace.SpanID, ev.Seq),
			"parentSpanId":      ev.Trace.ParentSpanID,
			"name":              ev.EventKind,
			"startTimeUnixNano": fmt.Sprintf("%d", startNs),
			"endTimeUnixNano":   fmt.Sprintf("%d", endNs),
			"status": map[string]any{
				"code":    statusCode,
				"message": ev.Detail,
			},
			"attributes": attrs,
		})
	}
	payload := map[string]any{
		"run_id":                      runID,
		"workspace":                   workspace,
		"evidence_merkle_root_sha384": rootDigest,
		"resourceSpans": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						otlpStr("service.name", "ckx-leased-scope-go"),
						otlpStr("ckodex.policy_epoch", policyEpoch),
						otlpStr("ckodex.trust_epoch", trustEpoch),
						otlpStr("ckodex.evidence_merkle_root_sha384", rootDigest),
					},
				},
				"scopeSpans": []map[string]any{
					{
						"scope": map[string]any{"name": "ckodex.leased_scope", "version": "1.0"},
						"spans": spans,
					},
				},
			},
		},
	}
	return json.Marshal(payload)
}

func validateLoopbackURL(raw string) (string, error) {
	rawURL := strings.TrimSpace(raw)
	if strings.Contains(rawURL, "://") && !strings.HasPrefix(rawURL, "http://") {
		return "", fmt.Errorf("loopback http:// URL required, got %q", rawURL)
	}
	if !strings.HasPrefix(rawURL, "http://") {
		rawURL = "http://" + rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid loopback URL: %w", err)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("loopback URL must not include userinfo: %q", raw)
	}
	if parsed.RawQuery != "" || parsed.ForceQuery {
		return "", fmt.Errorf("loopback URL must not include query string: %q", raw)
	}
	if parsed.Fragment != "" {
		return "", fmt.Errorf("loopback URL must not include fragment: %q", raw)
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return "", fmt.Errorf("loopback endpoint required, got %q", parsed.Host)
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func newLoopbackHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// PushToStudio posts exported OTLP/HTTP JSON to a loopback ckx-dagger studio collector (/v1/traces).
// Strictly refuses non-loopback URLs per CNSA 2.0 plaintext policy.
func (s *Scope) PushToStudio(studioBaseURL, runID, workspace, policyEpoch, trustEpoch string) error {
	base, err := validateLoopbackURL(studioBaseURL)
	if err != nil {
		return err
	}
	body, err := s.ExportOTLPJSON(runID, workspace, policyEpoch, trustEpoch)
	if err != nil {
		return err
	}
	endpoint := base + "/v1/traces"
	cli := newLoopbackHTTPClient()
	resp, err := cli.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("studio /v1/traces returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// RegisterWithGate registers this Scope with a loopback ckodex-gate (POST /v1/scope/register).
func (s *Scope) RegisterWithGate(gateBaseURL string) error {
	base, err := validateLoopbackURL(gateBaseURL)
	if err != nil {
		return err
	}
	now := time.Now()
	s.mu.Lock()
	remMs := uint64(0)
	if s.deadlineAt.After(now) {
		remMs = uint64(s.deadlineAt.Sub(now).Milliseconds())
	}
	payload := map[string]any{
		"lease_id":              s.leaseID,
		"scope_urn":             s.scopeURN,
		"subject_spiffe_id":     s.authority.SubjectSPIFFEID,
		"revocable_by":          s.revocableBy,
		"heartbeat_interval_ms": uint64(s.heartbeatInterval.Milliseconds()),
		"deadline_remaining_ms": remMs,
		"traceparent":           s.trace.String(),
	}
	s.mu.Unlock()
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	cli := newLoopbackHTTPClient()
	resp, err := cli.Post(base+"/v1/scope/register", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("gate /v1/scope/register returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// PollGateHeartbeat polls loopback ckodex-gate (POST /v1/scope/heartbeat).
// Cancels the scope immediately on remote revocation/quarantine and records missed ticks
// on network/non-200 errors so heartbeat_missed > 3 trips fail-closed (I5).
func (s *Scope) PollGateHeartbeat(gateBaseURL string) (bool, error) {
	base, err := validateLoopbackURL(gateBaseURL)
	if err != nil {
		return false, err
	}
	body, err := json.Marshal(map[string]string{"lease_id": s.leaseID})
	if err != nil {
		return false, err
	}
	cli := newLoopbackHTTPClient()
	resp, err := cli.Post(base+"/v1/scope/heartbeat", "application/json", bytes.NewReader(body))
	if err != nil {
		if hbErr := s.RecordHeartbeat(false, false); hbErr != nil {
			return false, fmt.Errorf("%w (heartbeat update: %v)", err, hbErr)
		}
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if hbErr := s.RecordHeartbeat(false, false); hbErr != nil {
			return false, fmt.Errorf("gate /v1/scope/heartbeat returned HTTP %d (heartbeat update: %v)", resp.StatusCode, hbErr)
		}
		return false, fmt.Errorf("gate /v1/scope/heartbeat returned HTTP %d", resp.StatusCode)
	}
	var hb struct {
		Alive          bool   `json:"alive"`
		Revoked        bool   `json:"revoked"`
		Quarantined    bool   `json:"quarantined"`
		EffectiveCause string `json:"effective_cause"`
		RevokedBy      string `json:"revoked_by"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&hb); err != nil {
		if hbErr := s.RecordHeartbeat(false, false); hbErr != nil {
			return false, fmt.Errorf("%w (heartbeat update: %v)", err, hbErr)
		}
		return false, err
	}
	if hb.Revoked {
		cause := CancelCause{Kind: CauseRevoked, Detail: hb.EffectiveCause}
		if hb.Quarantined {
			cause = CancelCause{Kind: CauseQuarantine, Detail: hb.EffectiveCause}
		}
		s.emitEvent(ChannelTelemetry, "I5", "scope.heartbeat", "remote-revoked", false)
		s.Cancel(cause, CancelHard)
		hbRec := s.CancelRecord()
		detail := "gate heartbeat revoked scope"
		if hbRec != nil {
			detail = fmt.Sprintf("gate heartbeat revoked scope: effective_cause=%s", hbRec.EffectiveCause.CanonicalString())
		}
		s.emitEvent(ChannelDecision, "I5", "scope.heartbeat.revoked", detail, false)
		return false, nil
	}
	if hbRec := s.RecordHeartbeat(true, false); hbRec != nil {
		return false, nil
	}
	return true, nil
}
