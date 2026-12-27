package gopurego

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func baseGoAuth(pool TrustPool, exp time.Time) ScopeAuthority {
	return ScopeAuthority{
		IssuerSPIFFEID:       "spiffe://ckodex.internal/ci/protected/issuer",
		SubjectSPIFFEID:      "spiffe://ckodex.internal/ci/protected/runner",
		AllowedPool:          pool,
		AllowedSecretSchemes: []string{"vault://", "env://"},
		AllowNetwork:         true,
		AllowedMounts:        []string{"/workspace/"},
		ExpiresAt:            exp,
	}
}

func baseGoBudget() ScopeBudget {
	return ScopeBudget{
		Steps:         50,
		WallMs:        30000,
		Checkpoints:   20,
		Branches:      4,
		OutputBytes:   1048576,
		CpuMillicores: 2000,
		MemoryMib:     2048,
	}
}

func baseBootCfg(id string, deps []DependencySpec, last *ShutdownReceipt, reset *ResetEvidence) BootConfig {
	return BootConfig{
		LeaseID:              id,
		ScopeURN:             "urn:ckx:scope:" + id,
		Kind:                 LeaseKindContext,
		Authority:            baseGoAuth(PoolProtectedRw, time.Now().Add(time.Hour)),
		Deadline:             20 * time.Second,
		EvidenceDeadline:     2 * time.Second,
		HeartbeatInterval:    100 * time.Millisecond,
		Budget:               baseGoBudget(),
		Trace:                NewRootTrace(id),
		CapabilityLockDigest: "lock-v1",
		ExpectedLockDigest:   "lock-v1",
		PolicyBundleHash:     "pol-v1",
		ExpectedPolicyHash:   "pol-v1",
		LastShutdownReceipt:  last,
		ResetEvidence:        reset,
		InitDeadline:         5 * time.Second,
		Dependencies:         deps,
	}
}

func TestLeasedScopeInvariantsI1ToI12(t *testing.T) {
	var acquired, released []string
	deps := []DependencySpec{
		{
			DepID:        "b",
			DependsOn:    []string{"a"},
			InitDeadline: time.Second,
			Acquire: func(context.Context) error {
				acquired = append(acquired, "b")
				return nil
			},
			Release: func() { released = append(released, "b") },
		},
		{
			DepID:        "a",
			InitDeadline: time.Second,
			Acquire: func(context.Context) error {
				acquired = append(acquired, "a")
				return nil
			},
			Release: func() { released = append(released, "a") },
		},
	}

	root, ready, initFail, err := BootScope(context.Background(), baseBootCfg("go-root", deps, nil, nil))
	if err != nil || initFail != nil || ready == nil {
		t.Fatalf("BootScope failed: err=%v initFail=%+v", err, initFail)
	}
	if strings.Join(acquired, ",") != "a,b" {
		t.Fatalf("I10 topological order wrong: %v", acquired)
	}
	if got, ok := ScopeFromContext(root.Context()); !ok || got != root {
		t.Fatalf("ScopeFromContext missing scope")
	}
	if auth, ok := AuthorityFromContext(root.Context()); !ok || auth.AllowedPool != PoolProtectedRw {
		t.Fatalf("AuthorityFromContext invalid: %+v", auth)
	}

	// I1–I3 derivation
	childAuth := baseGoAuth(PoolIsolatedPrRo, time.Now().Add(30*time.Minute))
	childAuth.AllowedSecretSchemes = []string{"vault://"}
	childAuth.AllowNetwork = false
	childAuth.AllowedMounts = []string{"/workspace/sub"}
	child, err := root.Derive(Attenuation{
		ChildLeaseID:     "go-child",
		ChildScopeURN:    "urn:ckx:scope:go-child",
		Kind:             LeaseKindCapability,
		Authority:        childAuth,
		Deadline:         5 * time.Second,
		Budget:           ScopeBudget{Steps: 30, WallMs: 10000, Checkpoints: 5, Branches: 1, OutputBytes: 65536, CpuMillicores: 500, MemoryMib: 512},
		EvidenceDeadline: time.Second,
	})
	if err != nil {
		t.Fatalf("Derive failed: %v", err)
	}
	if root.BudgetRemaining().Steps != 20 {
		t.Fatalf("I3 budget carve wrong: got %d want 20", root.BudgetRemaining().Steps)
	}
	if child.Traceparent() == root.Traceparent() {
		t.Fatalf("child trace span must differ from parent")
	}
	// I3 atomic rejection leaves parent unchanged
	if _, err := root.Derive(Attenuation{
		ChildLeaseID:     "go-child-too-big",
		ChildScopeURN:    "urn:ckx:scope:go-child-too-big",
		Kind:             LeaseKindCapability,
		Authority:        childAuth,
		Deadline:         time.Second,
		Budget:           ScopeBudget{Steps: 21},
		EvidenceDeadline: time.Second,
	}); err == nil {
		t.Fatalf("expected I3 budget exhaustion")
	}
	if root.BudgetRemaining().Steps != 20 {
		t.Fatalf("I3 failed carve mutated parent budget: %d", root.BudgetRemaining().Steps)
	}

	// I5 heartbeat missed > 3
	if child.RecordHeartbeat(false, false) != nil ||
		child.RecordHeartbeat(false, false) != nil ||
		child.RecordHeartbeat(false, false) != nil {
		t.Fatalf("heartbeat should not trip before 4 misses")
	}
	if child.RecordHeartbeat(false, false) == nil {
		t.Fatalf("I5 heartbeat should trip on 4th miss")
	}

	// I6 dual-cause escalation: Deadline then Quarantine
	root.Cancel(CancelCause{Kind: CauseDeadline}, CancelSoft)
	root.Cancel(CancelCause{Kind: CauseQuarantine, Detail: "go-sec-alert"}, CancelHard)
	rec := root.CancelRecord()
	if rec.FirstCause.Kind != CauseDeadline || rec.EffectiveCause.Kind != CauseQuarantine {
		t.Fatalf("I6 dual-cause wrong: %+v", rec)
	}

	// I7 evidence lease restricts effects to emit_receipt only
	ev, err := root.EvidenceLease(time.Second)
	if err != nil {
		t.Fatalf("EvidenceLease failed: %v", err)
	}
	defer ev.Close()
	if err := ev.AuthorizeEffect(EffectEmitReceipt); err != nil {
		t.Fatalf("I7 should allow EmitReceipt: %v", err)
	}
	if err := ev.AuthorizeEffect(EffectExecuteQuery); err == nil {
		t.Fatalf("I7 should forbid ExecuteQuery")
	}

	// I12 invalid shutdown plan rejected (including overflow wraparound)
	badPlan := ShutdownPlan{ShutdownDeadline: 100 * time.Millisecond, Settle: 200 * time.Millisecond, Finalize: 50 * time.Millisecond}
	if _, err := root.Shutdown(badPlan, nil); err == nil {
		t.Fatalf("I12 should reject phase sum exceeding deadline")
	}
	overflowPlan := ShutdownPlan{
		ShutdownDeadline: 10 * time.Second,
		Settle:           math.MaxInt64,
		Cancel:           math.MaxInt64,
		Finalize:         time.Second,
	}
	if err := overflowPlan.Validate(); err == nil {
		t.Fatalf("I12 should reject overflowing phase budgets")
	}

	// I4 + I8 + I11 graceful shutdown is idempotent, emits receipt once, and reverses deps
	sd, err := root.Shutdown(DefaultShutdownPlan(), nil)
	if err != nil || sd == nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	sd2, err2 := root.Shutdown(DefaultShutdownPlan(), nil)
	if err2 != nil || sd2 == nil || sd2.ReceiptSHA384 != sd.ReceiptSHA384 {
		t.Fatalf("idempotent Shutdown mismatch: sd=%+v sd2=%+v err=%v", sd, sd2, err2)
	}
	if strings.Join(released, ",") != "b,a" {
		t.Fatalf("reverse dep release wrong: %v", released)
	}
	if child.Phase() != PhaseClosed || root.Phase() != PhaseClosed {
		t.Fatalf("I11 expected all closed, got root=%s child=%s", root.Phase(), child.Phase())
	}

	// I9 history gate refuses Quarantine reboot without reset evidence
	if _, _, _, err := BootScope(context.Background(), baseBootCfg("go-root", nil, sd, nil)); err == nil {
		t.Fatalf("I9 expected Quarantine boot refusal")
	}
	reset, err := NewResetEvidence("urn:ckx:scope:go-root", sd.ReceiptSHA384, "human:secops", "patched")
	if err != nil {
		t.Fatalf("NewResetEvidence: %v", err)
	}
	rebooted, ready2, _, err := BootScope(context.Background(), baseBootCfg("go-root", nil, sd, reset))
	if err != nil || ready2 == nil || rebooted.Phase() != PhaseServing {
		t.Fatalf("I9 expected valid reset to allow boot: %v", err)
	}
	_, _ = rebooted.Shutdown(DefaultShutdownPlan(), nil)
}

func TestExecuteGraphQLScopedParity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := []byte(`{"data":{"go_scoped":"ok"}}`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	for _, target := range sharedLibPaths(t) {
		t.Run(target.name, func(t *testing.T) {
			api, err := Open(target.path)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer func() { _ = api.Close() }()
			if err := api.Init(CryptoCnsa2Strict, false, false, ""); err != nil {
				t.Fatalf("Init: %v", err)
			}
			cli, err := api.OpenClient(srv.URL + "/query")
			if err != nil {
				t.Fatalf("OpenClient: %v", err)
			}
			defer cli.Close()

			scope, _, _, err := BootScope(context.Background(), baseBootCfg("ffi-"+target.name, nil, nil, nil))
			if err != nil {
				t.Fatalf("BootScope: %v", err)
			}
			resp, cancelRec, err := cli.ExecuteGraphQLScoped(context.Background(), scope, "{go_scoped}")
			if err != nil || cancelRec != nil || !bytes.Contains(resp, []byte(`"go_scoped":"ok"`)) {
				t.Fatalf("ExecuteGraphQLScoped ok path failed: resp=%s rec=%+v err=%v", resp, cancelRec, err)
			}

			// Cancelling only caller ctx must NOT cancel the shared scope.
			callerCtx, callerCancel := context.WithCancel(context.Background())
			callerCancel()
			if _, _, err := cli.ExecuteGraphQLScoped(callerCtx, scope, "{go_scoped}"); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled on pre-cancelled caller ctx, got %v", err)
			}
			if scope.CancelRecord() != nil {
				t.Fatalf("caller cancellation must not cancel shared scope: %+v", scope.CancelRecord())
			}

			scope.Cancel(CancelCause{Kind: CauseRevoked, Detail: "test-revoke"}, CancelHard)
			_, cancelRec, err = cli.ExecuteGraphQLScoped(context.Background(), scope, "{go_scoped}")
			var cc CancelCause
			if !errors.As(err, &cc) || cc.Kind != CauseRevoked || cancelRec == nil {
				t.Fatalf("expected cancelled error with receipt, got rec=%+v err=%v", cancelRec, err)
			}
			_, _ = scope.Shutdown(DefaultShutdownPlan(), nil)
		})
	}
}

func checkWithoutCancelAST(filePath string, src []byte, allowFunc string) error {
	fset := token.NewFileSet()
	node, err := parser.ParseFile(fset, filePath, src, 0)
	if err != nil {
		return err
	}
	var badPos []token.Pos
	for _, decl := range node.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		if allowFunc != "" && fn.Name.Name == allowFunc {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if sel.Sel.Name == "WithoutCancel" {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "context" {
					badPos = append(badPos, sel.Pos())
				}
			}
			return true
		})
	}
	if len(badPos) > 0 {
		return errors.New("unauthorized context.WithoutCancel call outside " + allowFunc)
	}
	return nil
}

func TestWithoutCancelLintRule(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(".", name))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		allow := ""
		if name == "scope.go" {
			allow = "newEvidenceContext"
		}
		if err := checkWithoutCancelAST(name, raw, allow); err != nil {
			t.Fatalf("lint failed on %s: %v", name, err)
		}
	}

	// Negative test: synthetic illegal call must be rejected.
	illegal := []byte("package p\nimport \"context\"\nfunc bad(c context.Context) context.Context { return context.WithoutCancel(c) }\n")
	if err := checkWithoutCancelAST("illegal.go", illegal, "newEvidenceContext"); err == nil {
		t.Fatalf("expected WithoutCancel lint rule to reject illegal.go")
	}
}

func TestObservabilityTapReplaySnapshotAndStudioPush(t *testing.T) {
	var studioMu sync.Mutex
	var studioHit bool
	var studioBody string
	studio := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/traces" {
			buf := new(bytes.Buffer)
			_, _ = buf.ReadFrom(r.Body)
			studioMu.Lock()
			studioHit = true
			studioBody = buf.String()
			studioMu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"ingested"}`))
			return
		}
		if r.URL.Path == "/redirect/v1/traces" {
			http.Redirect(w, r, "http://example.com/steal", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer studio.Close()

	var obsMu sync.Mutex
	var live []ScopeObservabilityEvent
	cfg := baseBootCfg("go-obs", nil, nil, nil)
	cfg.InitialObserver = ScopeObserverFunc(func(ev ScopeObservabilityEvent) {
		obsMu.Lock()
		live = append(live, ev)
		obsMu.Unlock()
	})
	root, _, _, err := BootScope(context.Background(), cfg)
	if err != nil {
		t.Fatalf("BootScope: %v", err)
	}
	childAuth := baseGoAuth(PoolIsolatedPrRo, time.Now().Add(30*time.Minute))
	childAuth.AllowedSecretSchemes = []string{"vault://"}
	childAuth.AllowNetwork = false
	childAuth.AllowedMounts = []string{"/workspace/sub"}
	child, err := root.Derive(Attenuation{
		ChildLeaseID:     "go-obs-child",
		ChildScopeURN:    "urn:ckx:scope:go-obs-child",
		Kind:             LeaseKindCapability,
		Authority:        childAuth,
		Deadline:         5 * time.Second,
		Budget:           ScopeBudget{Steps: 5},
		EvidenceDeadline: time.Second,
	})
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	_ = child.RecordHeartbeat(true, false)
	root.Cancel(CancelCause{Kind: CauseQuarantine, Detail: "go-obs-q"}, CancelHard)
	_, _ = root.Shutdown(DefaultShutdownPlan(), nil)

	var replayed []ScopeObservabilityEvent
	detach := root.TapWithReplay(ScopeObserverFunc(func(ev ScopeObservabilityEvent) {
		obsMu.Lock()
		replayed = append(replayed, ev)
		obsMu.Unlock()
	}))
	defer detach()

	obsMu.Lock()
	liveLen := len(live)
	replayedLen := len(replayed)
	liveSnap := append([]ScopeObservabilityEvent(nil), live...)
	obsMu.Unlock()

	if liveLen == 0 || replayedLen != liveLen {
		t.Fatalf("expected matching live/replay counts, got live=%d replayed=%d", liveLen, replayedLen)
	}
	channels := map[TruthChannel]bool{}
	for _, ev := range liveSnap {
		channels[ev.Channel] = true
	}
	for _, ch := range []TruthChannel{ChannelTelemetry, ChannelExecution, ChannelDecision, ChannelEvidence} {
		if !channels[ch] {
			t.Fatalf("missing truth channel %s in live events", ch)
		}
	}

	snap := root.Snapshot()
	if snap.Phase != PhaseClosed || len(snap.Children) != 1 || snap.Children[0].LeaseID != "go-obs-child" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	if err := root.PushToStudio(studio.URL, "go-obs-run", "dagger-stack", "epoch-2026-04", "trust-2026-04"); err != nil {
		t.Fatalf("PushToStudio failed: %v", err)
	}
	studioMu.Lock()
	gotHit := studioHit
	gotBody := studioBody
	studioMu.Unlock()
	if !gotHit || !strings.Contains(gotBody, "ckx.scope.lease_id") || !strings.Contains(gotBody, "quarantine:go-obs-q") {
		t.Fatalf("studio did not receive expected Leased Scope OTLP payload")
	}
	for _, badURL := range []string{
		"http://example.com:8787",
		"https://127.0.0.1:8787",
		"http://user:pass@127.0.0.1:8787",
		"http://127.0.0.1:8787?foo=bar",
		"http://127.0.0.1:8787#frag",
		studio.URL + "/redirect",
	} {
		if err := root.PushToStudio(badURL, "bad", "dagger-stack", "ep", "tr"); err == nil {
			t.Fatalf("expected PushToStudio to reject %q", badURL)
		}
	}
	// Negative TimestampUnixMs must clamp to 0 without uint64 wrap.
	root.hub.emit(ScopeObservabilityEvent{
		TimestampUnixMs: -500,
		Channel:         ChannelTelemetry,
		EventKind:       "scope.neg_ts",
		ScopeURN:        root.ScopeURN(),
		LeaseID:         root.LeaseID(),
		Trace:           root.trace,
		StatusOK:        true,
	})
	otlp, err := root.ExportOTLPJSON("neg-run", "dagger-stack", "ep", "tr")
	if err != nil || !bytes.Contains(otlp, []byte(`"startTimeUnixNano":"0"`)) {
		t.Fatalf("expected negative timestamp clamped to 0, err=%v otlp=%s", err, otlp)
	}
}

func TestGateHeartbeatAndRemoteQuarantineCascade(t *testing.T) {
	var modeMu sync.Mutex
	mode := "alive"
	setMode := func(m string) {
		modeMu.Lock()
		mode = m
		modeMu.Unlock()
	}
	getMode := func() string {
		modeMu.Lock()
		defer modeMu.Unlock()
		return mode
	}
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/scope/register":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"admitted":true}`))
		case "/v1/scope/heartbeat":
			switch getMode() {
			case "alive":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"alive":true,"revoked":false,"quarantined":false}`))
			case "revoked":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"alive":false,"revoked":true,"quarantined":false,"effective_cause":"gate-revoke"}`))
			case "quarantine":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"alive":false,"revoked":true,"quarantined":true,"effective_cause":"quarantine:gate-alert"}`))
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gate.Close()

	// Non-loopback rejected
	s1, _, _, err := BootScope(context.Background(), baseBootCfg("hb-1", nil, nil, nil))
	if err != nil {
		t.Fatalf("BootScope: %v", err)
	}
	if err := s1.RegisterWithGate("http://example.com:9999"); err == nil {
		t.Fatalf("expected non-loopback gate rejection")
	}
	if err := s1.RegisterWithGate(gate.URL); err != nil {
		t.Fatalf("RegisterWithGate: %v", err)
	}
	alive, err := s1.PollGateHeartbeat(gate.URL)
	if err != nil || !alive {
		t.Fatalf("expected alive heartbeat, got alive=%v err=%v", alive, err)
	}

	// Remote quarantine cancels parent + cascaded child
	childAuth := baseGoAuth(PoolIsolatedPrRo, time.Now().Add(30*time.Minute))
	childAuth.AllowedSecretSchemes = []string{"vault://"}
	childAuth.AllowNetwork = false
	childAuth.AllowedMounts = []string{"/workspace/sub"}
	child, err := s1.Derive(Attenuation{
		ChildLeaseID:     "hb-child",
		ChildScopeURN:    "urn:ckx:scope:hb-child",
		Kind:             LeaseKindCapability,
		Authority:        childAuth,
		Deadline:         5 * time.Second,
		Budget:           ScopeBudget{Steps: 5},
		EvidenceDeadline: time.Second,
	})
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	setMode("quarantine")
	alive, err = s1.PollGateHeartbeat(gate.URL)
	if err != nil || alive {
		t.Fatalf("expected revoked=false heartbeat, got alive=%v err=%v", alive, err)
	}
	if !s1.CancelRecord().IsQuarantine() || !child.CancelRecord().IsQuarantine() {
		t.Fatalf("expected quarantine cascade to child")
	}
	if len(s1.CancelRecord().History) != 1 {
		t.Fatalf("expected single cancel history entry without duplicate CauseRevoked, got %+v", s1.CancelRecord().History)
	}
	_, _ = s1.Shutdown(DefaultShutdownPlan(), nil)

	// Remote revocation records exactly one CauseRevoked entry.
	sRev, _, _, err := BootScope(context.Background(), baseBootCfg("hb-rev", nil, nil, nil))
	if err != nil {
		t.Fatalf("BootScope sRev: %v", err)
	}
	setMode("revoked")
	if alive, err := sRev.PollGateHeartbeat(gate.URL); err != nil || alive {
		t.Fatalf("expected revoked heartbeat, got alive=%v err=%v", alive, err)
	}
	if len(sRev.CancelRecord().History) != 1 || sRev.CancelRecord().FirstCause.Kind != CauseRevoked {
		t.Fatalf("expected single CauseRevoked entry, got %+v", sRev.CancelRecord().History)
	}
	_, _ = sRev.Shutdown(DefaultShutdownPlan(), nil)

	// 4 consecutive 503 heartbeats trip missed > 3 auto-cancel (I5)
	s2, _, _, err := BootScope(context.Background(), baseBootCfg("hb-2", nil, nil, nil))
	if err != nil {
		t.Fatalf("BootScope s2: %v", err)
	}
	setMode("down")
	for i := 0; i < 4; i++ {
		_, _ = s2.PollGateHeartbeat(gate.URL)
	}
	if s2.CancelRecord() == nil {
		t.Fatalf("I5 expected 4 missed gate heartbeats to cancel scope")
	}
	_, _ = s2.Shutdown(DefaultShutdownPlan(), nil)
}

func TestWaitQuiescentNoGoroutineLeakOnTimeout(t *testing.T) {
	scope, _, _, err := BootScope(context.Background(), baseBootCfg("quiescent-noleak", nil, nil, nil))
	if err != nil {
		t.Fatalf("BootScope: %v", err)
	}
	defer func() {
		_, _ = scope.Shutdown(DefaultShutdownPlan(), nil)
	}()

	before := runtime.NumGoroutine()
	scope.mu.Lock()
	scope.beginTaskLocked()
	scope.mu.Unlock()
	for i := 0; i < 20; i++ {
		if scope.waitQuiescent(2 * time.Millisecond) {
			t.Fatalf("expected waitQuiescent timeout while task is active (iter=%d)", i)
		}
	}
	after := runtime.NumGoroutine()
	if after > before+1 {
		t.Fatalf("waitQuiescent leaked goroutines on timeout: before=%d after=%d", before, after)
	}

	scope.endTask()
	if !scope.waitQuiescent(100 * time.Millisecond) {
		t.Fatalf("expected waitQuiescent to return true immediately after endTask")
	}
}
