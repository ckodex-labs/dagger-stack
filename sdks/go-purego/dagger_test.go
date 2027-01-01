package gopurego

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

func sharedExt() string {
	switch runtime.GOOS {
	case "darwin":
		return "dylib"
	case "windows":
		return "dll"
	default:
		return "so"
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func sharedLibPaths(t *testing.T) []struct {
	name string
	path string
} {
	t.Helper()
	root := repoRoot(t)
	ext := sharedExt()
	var all []struct {
		name string
		path string
	}
	if runtime.GOOS == "windows" {
		all = []struct {
			name string
			path string
		}{
			{
				name: "rust-ffi",
				path: filepath.Join(root, "client-core/rust/target-cabi/debug", "libdagger_ffi."+ext),
			},
			{
				name: "zig-cabi",
				path: filepath.Join(root, "client-core/zig/libdagger-zig/zig-out/bin", "dagger_zig."+ext),
			},
		}
	} else {
		all = []struct {
			name string
			path string
		}{
			{
				name: "rust-ffi",
				path: filepath.Join(root, "client-core/rust/target-cabi/debug", "liblibdagger_ffi."+ext),
			},
			{
				name: "zig-cabi",
				path: filepath.Join(root, "client-core/zig/libdagger-zig/zig-out/lib", "libdagger_zig."+ext),
			},
		}
	}
	if rustOverride := strings.TrimSpace(os.Getenv("CKX_RUST_LIB")); rustOverride != "" {
		all[0].path = rustOverride
	}
	if zigOverride := strings.TrimSpace(os.Getenv("CKX_ZIG_LIB")); zigOverride != "" {
		all[1].path = zigOverride
	}
	filter := strings.TrimSpace(os.Getenv("CKX_CABI_TARGETS"))
	if filter == "" {
		return all
	}
	allowed := make(map[string]bool)
	for _, item := range strings.Split(filter, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			allowed[trimmed] = true
		}
	}
	var selected []struct {
		name string
		path string
	}
	for _, cand := range all {
		if allowed[cand.name] {
			selected = append(selected, cand)
		}
	}
	if len(selected) == 0 {
		t.Fatalf("CKX_CABI_TARGETS=%q matched no known targets", filter)
	}
	return selected
}

func TestStructLayoutAlignment(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("LP64 64-bit alignment check only")
	}

	if got := unsafe.Sizeof(DaggerBytes{}); got != 16 {
		t.Fatalf("DaggerBytes size = %d, want 16", got)
	}
	if got := unsafe.Offsetof(DaggerBytes{}.Len); got != 8 {
		t.Fatalf("DaggerBytes.Len offset = %d, want 8", got)
	}

	if got := unsafe.Sizeof(DaggerFipsInfo{}); got != 24 {
		t.Fatalf("DaggerFipsInfo size = %d, want 24", got)
	}
	if got := unsafe.Offsetof(DaggerFipsInfo{}.ActiveProfile); got != 8 {
		t.Fatalf("DaggerFipsInfo.ActiveProfile offset = %d, want 8", got)
	}
	if got := unsafe.Offsetof(DaggerFipsInfo{}.ModuleName); got != 16 {
		t.Fatalf("DaggerFipsInfo.ModuleName offset = %d, want 16", got)
	}

	if got := unsafe.Sizeof(DaggerInitOptions{}); got != 32 {
		t.Fatalf("DaggerInitOptions size = %d, want 32", got)
	}
	if got := unsafe.Offsetof(DaggerInitOptions{}.TrustedRootPath); got != 24 {
		t.Fatalf("DaggerInitOptions.TrustedRootPath offset = %d, want 24", got)
	}

	if got := unsafe.Sizeof(DaggerClientOptions{}); got != 56 {
		t.Fatalf("DaggerClientOptions size = %d, want 56", got)
	}
	if got := unsafe.Offsetof(DaggerClientOptions{}.AllowPrivateNetworkIssuer); got != 48 {
		t.Fatalf("DaggerClientOptions.AllowPrivateNetworkIssuer offset = %d, want 48", got)
	}

	if got := unsafe.Sizeof(DaggerSecretOptions{}); got != 48 {
		t.Fatalf("DaggerSecretOptions size = %d, want 48", got)
	}
	if got := unsafe.Sizeof(DaggerVerifyOptions{}); got != 48 {
		t.Fatalf("DaggerVerifyOptions size = %d, want 48", got)
	}
	if got := unsafe.Offsetof(DaggerVerifyOptions{}.RequireOffline); got != 40 {
		t.Fatalf("DaggerVerifyOptions.RequireOffline offset = %d, want 40", got)
	}

	if got := unsafe.Sizeof(DaggerEvent{}); got != 32 {
		t.Fatalf("DaggerEvent size = %d, want 32", got)
	}
	if got := unsafe.Offsetof(DaggerEvent{}.Status); got != 8 {
		t.Fatalf("DaggerEvent.Status offset = %d, want 8", got)
	}
	if got := unsafe.Offsetof(DaggerEvent{}.Payload); got != 16 {
		t.Fatalf("DaggerEvent.Payload offset = %d, want 16", got)
	}

	if got := unsafe.Sizeof(DaggerScopeOptions{}); got != 120 {
		t.Fatalf("DaggerScopeOptions size = %d, want 120", got)
	}
	if got := unsafe.Sizeof(DaggerScopeDeriveOptions{}); got != 88 {
		t.Fatalf("DaggerScopeDeriveOptions size = %d, want 88", got)
	}
	if got := unsafe.Sizeof(DaggerScopeShutdownOptions{}); got != 64 {
		t.Fatalf("DaggerScopeShutdownOptions size = %d, want 64", got)
	}
	if got := unsafe.Sizeof(DaggerScopeStatus{}); got != 56 {
		t.Fatalf("DaggerScopeStatus size = %d, want 56", got)
	}
}

func TestUniversalCabiRustAndZig(t *testing.T) {
	for _, target := range sharedLibPaths(t) {
		t.Run(target.name, func(t *testing.T) {
			if _, err := os.Stat(target.path); err != nil {
				t.Fatalf("missing shared library %s: %v", target.path, err)
			}

			api, err := Open(target.path)
			if err != nil {
				t.Fatalf("Open(%s): %v", target.path, err)
			}
			defer func() { _ = api.Close() }()

			if ver := api.ABIVersion(); ver != ABIVersionExpected {
				t.Fatalf("ABIVersion = 0x%x, want 0x%x", ver, ABIVersionExpected)
			}

			// 1. Fail-closed FIPS POST check
			err = api.Init(CryptoCnsa2Strict, true, true, "")
			var abiErr *AbiError
			if !errors.As(err, &abiErr) || abiErr.Status != StatusErrFipsPostFailed {
				t.Fatalf("expected StatusErrFipsPostFailed, got %v", err)
			}

			// 2. Strict CNSA 2.0 init & truthful FipsStatus (non-FIPS debug rejects requireFipsPost=true)
			if err := api.Init(CryptoCnsa2Strict, true, false, ""); !errors.As(err, &abiErr) || abiErr.Status != StatusErrFipsPostFailed {
				t.Fatalf("expected StatusErrFipsPostFailed on non-FIPS debug lib with requireFipsPost=true, got %v", err)
			}
			if err := api.Init(CryptoCnsa2Strict, false, false, ""); err != nil {
				t.Fatalf("Init(requireFipsPost=false): %v", err)
			}
			info, err := api.FipsStatus()
			if err != nil {
				t.Fatalf("FipsStatus: %v", err)
			}
			if info.PostVerified || info.FipsVersion != 0 {
				t.Fatalf("expected truthful non-FIPS debug status (post_verified=false, fips_version=0), got %+v", info)
			}

			// 3. Reject plaintext tcp://
			_, err = api.OpenClient("tcp://10.0.0.1:1234")
			if !errors.As(err, &abiErr) || abiErr.Status != StatusErrCryptoPolicy {
				t.Fatalf("expected StatusErrCryptoPolicy for tcp://, got %v", err)
			}

			// 4. Loopback GraphQL server + QueryBuilder + PollFD + DrainEvents + Secrets + Verify
			var sawScopeHeaders atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("x-ckx-lease-id") != "" &&
					r.Header.Get("traceparent") != "" &&
					r.Header.Get("x-ckx-lease-token") != "" {
					sawScopeHeaders.Store(true)
				}
				body := []byte(`{"data":{"go_purego":"ok"}}`)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(body)
			}))
			defer srv.Close()

			cli, err := api.OpenClient(srv.URL + "/query")
			if err != nil {
				t.Fatalf("OpenClient: %v", err)
			}
			defer cli.Close()

			qb, err := api.NewQueryBuilder()
			if err != nil {
				t.Fatalf("NewQueryBuilder: %v", err)
			}
			if err := qb.Select("directory"); err != nil {
				t.Fatalf("Select: %v", err)
			}
			if err := qb.Select("withNewFile"); err != nil {
				t.Fatalf("Select: %v", err)
			}
			if err := qb.ArgStr("path", "go.txt"); err != nil {
				t.Fatalf("ArgStr: %v", err)
			}
			if err := qb.Select("id"); err != nil {
				t.Fatalf("Select: %v", err)
			}
			gql, err := qb.Build()
			qb.Close()
			if err != nil {
				t.Fatalf("Build: %v", err)
			}

			resp, err := cli.ExecuteGraphQL(gql, nil)
			if err != nil {
				t.Fatalf("ExecuteGraphQL: %v", err)
			}
			if !bytes.Contains(resp, []byte(`"go_purego":"ok"`)) {
				t.Fatalf("unexpected ExecuteGraphQL response: %s", resp)
			}

			// Async eval without C-to-Go callbacks + PollFD/WaitHandle + DrainEvents
			verifyWaitHandleContract(t, cli)
			if err := cli.EvalAsyncNoCallback("{version}", nil); err != nil {
				t.Fatalf("EvalAsyncNoCallback: %v", err)
			}
			pfd := cli.PollFD()
			if pfd < 0 {
				t.Fatalf("PollFD = %d, want >= 0", pfd)
			}
			if err := waitClientReady(cli, 2000); err != nil {
				t.Fatalf("waitClientReady(EvalAsyncNoCallback): %v", err)
			}
			events, err := cli.DrainEvents(4)
			if err != nil {
				t.Fatalf("DrainEvents: %v", err)
			}
			if len(events) != 1 || events[0].Status != StatusOK || !bytes.Contains(events[0].Payload, []byte(`"go_purego":"ok"`)) {
				t.Fatalf("unexpected events: %+v", events)
			}

			// LIBDAGGER_1.2: EvalSubmit non-blocking async submission against delayed loopback server
			delaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(500 * time.Millisecond)
				body := []byte(`{"data":{"submit":"ok"}}`)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(body)
			}))
			defer delaySrv.Close()

			delayCli, err := api.OpenClient(delaySrv.URL + "/query")
			if err != nil {
				t.Fatalf("OpenClient(delaySrv): %v", err)
			}
			defer delayCli.Close()
			verifyWaitHandleContract(t, delayCli)

			t0 := time.Now()
			reqID, err := delayCli.EvalSubmit("{version}", nil)
			elapsed := time.Since(t0)
			if err != nil {
				t.Fatalf("EvalSubmit(delayed): %v", err)
			}
			if reqID == 0 {
				t.Fatalf("EvalSubmit(delayed) returned reqID = 0, want > 0")
			}
			if elapsed >= 250*time.Millisecond {
				t.Fatalf("EvalSubmit(delayed) blocked for %v against 500ms server, want < 250ms", elapsed)
			}
			if err := waitClientReady(delayCli, 5000); err != nil {
				t.Fatalf("waitClientReady(EvalSubmit delayed): %v", err)
			}
			subEvents, err := delayCli.DrainEvents(4)
			if err != nil {
				t.Fatalf("DrainEvents(EvalSubmit delayed): %v", err)
			}
			if len(subEvents) != 1 || subEvents[0].RequestID != reqID || subEvents[0].Status != StatusOK || !bytes.Contains(subEvents[0].Payload, []byte(`"submit":"ok"`)) {
				t.Fatalf("unexpected EvalSubmit events: %+v (want reqID=%d)", subEvents, reqID)
			}

			// LIBDAGGER_1.2: EvalSubmit queues failure event for closed port
			failCli, err := api.OpenClient("http://127.0.0.1:1/query")
			if err != nil {
				t.Fatalf("OpenClient(fail): %v", err)
			}
			defer failCli.Close()
			failID, err := failCli.EvalSubmit("{version}", nil)
			if err != nil {
				t.Fatalf("EvalSubmit(fail): %v", err)
			}
			if failID == 0 {
				t.Fatalf("EvalSubmit(fail) returned reqID = 0, want > 0")
			}
			if err := waitClientReady(failCli, 5000); err != nil {
				t.Fatalf("waitClientReady(EvalSubmit fail): %v", err)
			}
			failEvents, err := failCli.DrainEvents(4)
			if err != nil {
				t.Fatalf("DrainEvents(EvalSubmit fail): %v", err)
			}
			if len(failEvents) != 1 || failEvents[0].RequestID != failID || failEvents[0].Status == StatusOK {
				t.Fatalf("expected failure event for reqID=%d, got %+v", failID, failEvents)
			}

			// Cancellation
			tok, err := api.NewCancelToken()
			if err != nil {
				t.Fatalf("NewCancelToken: %v", err)
			}
			tok.Cancel()
			_, err = cli.ExecuteGraphQL("{version}", tok)
			tok.Close()
			if !errors.As(err, &abiErr) || abiErr.Status != StatusErrCancelled {
				t.Fatalf("expected StatusErrCancelled, got %v", err)
			}

			// Secret 11-scheme parity & legacy rejection (Close()-able handle wrapper)
			sh, err := cli.SetSecretHandle("vault://secret/ci/app.token", "k1", []byte("s3cr3t"))
			if err != nil {
				t.Fatalf("SetSecretHandle(vault://): %v", err)
			}
			sh.Close()
			sh.Close()

			if _, err := cli.SetSecret("env:LEGACY", "", []byte("bad")); err == nil {
				t.Fatalf("expected legacy env: secret URI to fail closed")
			}

			// Offline SLSA L3 digest check (real ML-DSA-87 fixture + fail-closed missing file)
			root := repoRoot(t)
			bundleFix := filepath.Join(root, "specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json")
			rootFix := filepath.Join(root, "specs/conformance/airgap-fixtures/trusted-root.json")
			digestRef := "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6"
			if err := cli.VerifyArtifact(digestRef, "/nonexistent/bundle.json", rootFix, true); err == nil {
				t.Fatalf("expected missing bundle_path to fail closed")
			}
			if err := cli.VerifyArtifact(digestRef, bundleFix, rootFix, true); err != nil {
				t.Fatalf("VerifyArtifact: %v", err)
			}

			// LIBDAGGER_1.1: Leased Scope parity (I9, I10, I1-I3, I5-I8, I11-I12)
			_, qRcpt, err := cli.lib.BootScope("go-q", "urn:ckx:scope:go-purego", 5000, 500, 10, 5000, 4096, CabiPoolIsolatedPrRo, CabiCancelCauseQuarantine, "", false)
			if !errors.As(err, &abiErr) || abiErr.Status != StatusErrScopeQuarantined || !bytes.Contains(qRcpt, []byte("init_failed")) {
				t.Fatalf("expected I9 quarantine refusal with init_failed receipt, got err=%v rcpt=%s", err, qRcpt)
			}
			rootScope, bootRcpt, err := cli.lib.BootScope("go-root", "urn:ckx:scope:go-purego", 5000, 500, 10, 5000, 4096, CabiPoolIsolatedPrRo, CabiCancelCauseNone, "", false)
			if err != nil || !bytes.Contains(bootRcpt, []byte("readiness")) {
				t.Fatalf("BootScope failed: err=%v rcpt=%s", err, bootRcpt)
			}
			defer rootScope.Close()
			if _, err := rootScope.Derive("go-esc", "urn:ckx:scope:go-esc", 2000, 250, 4, 2000, 1024, CabiPoolProtectedRw, false); !errors.As(err, &abiErr) || abiErr.Status != StatusErrScopeAuthority {
				t.Fatalf("expected I1 authority violation, got %v", err)
			}
			childScope, err := rootScope.Derive("go-child", "urn:ckx:scope:go-child", 2000, 250, 6, 2000, 1024, CabiPoolIsolatedPrRo, false)
			if err != nil {
				t.Fatalf("Derive: %v", err)
			}
			defer childScope.Close()
			if _, err := rootScope.Derive("go-over", "urn:ckx:scope:go-over", 2000, 250, 6, 2000, 1024, CabiPoolIsolatedPrRo, false); !errors.As(err, &abiErr) || abiErr.Status != StatusErrScopeBudget {
				t.Fatalf("expected I3 budget exhausted, got %v", err)
			}
			if resp, _, err := cli.ExecuteGraphQLCabiScoped(childScope, "{version}"); err != nil || !bytes.Contains(resp, []byte(`"go_purego":"ok"`)) {
				t.Fatalf("ExecuteGraphQLCabiScoped failed: err=%v resp=%s", err, resp)
			}
			if !sawScopeHeaders.Load() {
				t.Fatalf("expected x-ckx-lease-id, traceparent, and x-ckx-lease-token headers on scoped request")
			}
			if err := rootScope.Cancel(CabiCancelCauseDeadline, CabiCancelLevelSoft, "t"); err != nil {
				t.Fatalf("Cancel(Deadline): %v", err)
			}
			if err := rootScope.Cancel(CabiCancelCauseQuarantine, CabiCancelLevelHard, "q"); err != nil {
				t.Fatalf("Cancel(Quarantine): %v", err)
			}
			st, err := rootScope.Status()
			if err != nil || st.FirstCause != int32(CabiCancelCauseDeadline) || st.EffectiveCause != int32(CabiCancelCauseQuarantine) {
				t.Fatalf("unexpected dual-cause status: err=%v st=%+v", err, st)
			}
			if _, cRcpt, err := cli.ExecuteGraphQLCabiScoped(rootScope, "{version}"); !errors.As(err, &abiErr) || abiErr.Status != StatusErrCancelled || !bytes.Contains(cRcpt, []byte("cancelled_action")) {
				t.Fatalf("expected I8 cancelled receipt, got err=%v rcpt=%s", err, cRcpt)
			}
			obs, err := rootScope.ExportObservability()
			if err != nil || !bytes.Contains(obs, []byte("telemetry")) || !bytes.Contains(obs, []byte("evidence")) {
				t.Fatalf("ExportObservability failed: err=%v obs=%s", err, obs)
			}
			sdRcpt, err := rootScope.Shutdown(DaggerScopeShutdownOptions{
				ShutdownDeadlineMs: 1000,
				SettleMs:           300,
				CancelMs:           200,
				AbortMs:            200,
				FinalizeMs:         200,
				ReleaseMs:          100,
			})
			if err != nil || !bytes.Contains(sdRcpt, []byte("shutdown")) {
				t.Fatalf("Shutdown failed: err=%v rcpt=%s", err, sdRcpt)
			}
			closedSt, err := rootScope.Status()
			if err != nil || closedSt.Phase != int32(CabiScopePhaseClosed) || closedSt.OpenChildren != 0 {
				t.Fatalf("expected closed with 0 orphans: err=%v st=%+v", err, closedSt)
			}
		})
	}
}

func TestLiveDaggerEngine(t *testing.T) {
	port := os.Getenv("DAGGER_SESSION_PORT")
	if port == "" {
		t.Skip("DAGGER_SESSION_PORT not set; run under `dagger api with-session`")
	}

	for _, target := range sharedLibPaths(t) {
		t.Run(target.name, func(t *testing.T) {
			api, err := Open(target.path)
			if err != nil {
				t.Fatalf("Open(%s): %v", target.path, err)
			}
			defer func() { _ = api.Close() }()
			if err := api.Init(CryptoCnsa2Strict, false, false, ""); err != nil {
				t.Fatalf("Init: %v", err)
			}
			cli, err := api.OpenClient(fmt.Sprintf("http://127.0.0.1:%s/query", port))
			if err != nil {
				t.Fatalf("OpenClient: %v", err)
			}
			defer cli.Close()

			vResp, err := cli.ExecuteGraphQL("{version}", nil)
			if err != nil {
				t.Fatalf("ExecuteGraphQL({version}): %v", err)
			}
			expectedVer := os.Getenv("EXPECTED_DAGGER_VERSION")
			if expectedVer == "" {
				expectedVer = "v1.0."
			}
			if !strings.Contains(string(vResp), expectedVer) {
				t.Fatalf("unexpected live version response: %s (expected %s)", vResp, expectedVer)
			}

			dResp, err := cli.ExecuteGraphQL(
				`{directory{withNewFile(path:"go-purego.txt",contents:"go-purego-live"){file(path:"go-purego.txt"){contents}}}}`,
				nil,
			)
			if err != nil {
				t.Fatalf("ExecuteGraphQL(directory): %v", err)
			}
			if !strings.Contains(string(dResp), "go-purego-live") {
				t.Fatalf("unexpected live directory response: %s", dResp)
			}
			t.Logf("LIVE PASS: Go purego (CGO_ENABLED=0) -> %s -> Dagger engine (%s)", target.name, strings.TrimSpace(string(vResp)))
		})
	}
}

func TestCrossLibraryCancelTokenRejected(t *testing.T) {
	targets := sharedLibPaths(t)
	if len(targets) < 2 {
		t.Skip("need both rust-ffi and zig-cabi libraries for cross-library token test")
	}

	libs := make([]*LibDagger, 0, len(targets))
	clients := make([]*Client, 0, len(targets))
	tokens := make([]*CancelToken, 0, len(targets))
	scopes := make([]*CabiScope, 0, len(targets))
	defer func() {
		for _, tok := range tokens {
			tok.Close()
		}
		for _, sc := range scopes {
			sc.Close()
		}
		for _, cli := range clients {
			cli.Close()
		}
		for _, lib := range libs {
			_ = lib.Close()
		}
	}()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := []byte(`{"data":{"ok":true}}`)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	for _, target := range targets {
		if _, err := os.Stat(target.path); err != nil {
			t.Fatalf("missing shared library %s: %v", target.path, err)
		}
		api, err := Open(target.path)
		if err != nil {
			t.Fatalf("Open(%s): %v", target.path, err)
		}
		libs = append(libs, api)
		if err := api.Init(CryptoCnsa2Strict, false, false, ""); err != nil {
			t.Fatalf("Init(%s): %v", target.name, err)
		}
		cli, err := api.OpenClient(srv.URL + "/query")
		if err != nil {
			t.Fatalf("OpenClient(%s): %v", target.name, err)
		}
		clients = append(clients, cli)
		tok, err := api.NewCancelToken()
		if err != nil {
			t.Fatalf("NewCancelToken(%s): %v", target.name, err)
		}
		tokens = append(tokens, tok)
		sc, _, err := api.BootScope("cross-"+target.name, "urn:ckx:scope:cross-"+target.name, 5000, 500, 4, 5000, 4096, CabiPoolIsolatedPrRo, CabiCancelCauseNone, "", false)
		if err != nil {
			t.Fatalf("BootScope(%s): %v", target.name, err)
		}
		scopes = append(scopes, sc)
	}

	pairs := [][2]int{{0, 1}, {1, 0}}
	for _, pair := range pairs {
		cliIdx, otherIdx := pair[0], pair[1]
		name := fmt.Sprintf("%s_with_%s_handles", targets[cliIdx].name, targets[otherIdx].name)
		t.Run(name, func(t *testing.T) {
			var abiErr *AbiError
			if _, err := clients[cliIdx].ExecuteGraphQL("{version}", tokens[otherIdx]); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("ExecuteGraphQL cross-lib token: got %v, want StatusErrInvalidArg", err)
			}
			if err := clients[cliIdx].EvalAsyncNoCallback("{version}", tokens[otherIdx]); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("EvalAsyncNoCallback cross-lib token: got %v, want StatusErrInvalidArg", err)
			}
			if _, err := clients[cliIdx].EvalSubmit("{version}", tokens[otherIdx]); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("EvalSubmit cross-lib token: got %v, want StatusErrInvalidArg", err)
			}
			if _, _, err := clients[cliIdx].ExecuteGraphQLCabiScoped(scopes[otherIdx], "{version}"); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("ExecuteGraphQLCabiScoped cross-lib scope: got %v, want StatusErrInvalidArg", err)
			}
		})
	}
}

func TestDeferredLibraryCloseWhileClientOpen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := []byte(`{"data":{"deferred_close":"ok"}}`)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	for _, target := range sharedLibPaths(t) {
		t.Run(target.name, func(t *testing.T) {
			api, err := Open(target.path)
			if err != nil {
				t.Fatalf("Open(%s): %v", target.path, err)
			}
			if err := api.Init(CryptoCnsa2Strict, false, false, ""); err != nil {
				_ = api.Close()
				t.Fatalf("Init: %v", err)
			}
			cli, err := api.OpenClient(srv.URL + "/query")
			if err != nil {
				_ = api.Close()
				t.Fatalf("OpenClient: %v", err)
			}

			// Request library close while client is active; unload must be deferred.
			if err := api.Close(); err != nil {
				cli.Close()
				t.Fatalf("LibDagger.Close() while client open: %v", err)
			}
			if !api.closeRequested.Load() {
				cli.Close()
				t.Fatalf("expected closeRequested=true after LibDagger.Close()")
			}
			if api.activeHandles.Load() != 1 {
				cli.Close()
				t.Fatalf("expected activeHandles=1, got %d", api.activeHandles.Load())
			}
			if api.handle.Load() == 0 {
				cli.Close()
				t.Fatalf("expected library handle to remain loaded while client is open")
			}

			// New clients must be rejected once Close() has been requested.
			var abiErr *AbiError
			if _, err := api.OpenClient(srv.URL + "/query"); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				cli.Close()
				t.Fatalf("expected OpenClient after Close() to fail with StatusErrInvalidArg, got %v", err)
			}

			// Existing open client can still complete work and close cleanly.
			resp, err := cli.ExecuteGraphQL("{version}", nil)
			if err != nil {
				cli.Close()
				t.Fatalf("ExecuteGraphQL on open client after deferred LibDagger.Close(): %v", err)
			}
			if !bytes.Contains(resp, []byte(`"deferred_close":"ok"`)) {
				cli.Close()
				t.Fatalf("unexpected ExecuteGraphQL response: %s", resp)
			}

			// Async EvalSubmit must also complete cleanly while dlclose is deferred.
			reqID, err := cli.EvalSubmit("{version}", nil)
			if err != nil {
				cli.Close()
				t.Fatalf("EvalSubmit on open client after deferred LibDagger.Close(): %v", err)
			}
			if reqID == 0 {
				cli.Close()
				t.Fatalf("expected non-zero request ID from EvalSubmit")
			}
			if err := waitClientReady(cli, 5000); err != nil {
				cli.Close()
				t.Fatalf("waitClientReady(EvalSubmit) after deferred LibDagger.Close(): %v", err)
			}
			events, err := cli.DrainEvents(4)
			if err != nil {
				cli.Close()
				t.Fatalf("DrainEvents(EvalSubmit) after deferred LibDagger.Close(): %v", err)
			}
			if len(events) != 1 || events[0].RequestID != reqID || events[0].Status != StatusOK || !bytes.Contains(events[0].Payload, []byte(`"deferred_close":"ok"`)) {
				cli.Close()
				t.Fatalf("unexpected EvalSubmit events during deferred close: %+v (want reqID=%d)", events, reqID)
			}

			// Copying Client by value shares clientState; closing the copy must not double-close or double-decrement.
			cliCopy := *cli
			cliCopy.Close()
			cli.Close()
			cli.Close() // Double-close must be safe no-op.

			if api.activeHandles.Load() != 0 {
				t.Fatalf("expected activeHandles=0 after Client.Close(), got %d", api.activeHandles.Load())
			}
			if api.handle.Load() != 0 {
				t.Fatalf("expected library handle=0 after last Client.Close()")
			}
			if err := api.Close(); err != nil {
				t.Fatalf("second LibDagger.Close() after deferred unload: %v", err)
			}
		})
	}
}

func TestDeferredDlcloseAllHandles(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := []byte(`{"data":{"deferred_all":"ok"}}`)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	for _, target := range sharedLibPaths(t) {
		t.Run(target.name, func(t *testing.T) {
			api, err := Open(target.path)
			if err != nil {
				t.Fatalf("Open(%s): %v", target.path, err)
			}
			if err := api.Init(CryptoCnsa2Strict, false, false, ""); err != nil {
				_ = api.Close()
				t.Fatalf("Init: %v", err)
			}

			cli, err := api.OpenClient(srv.URL + "/query")
			if err != nil {
				_ = api.Close()
				t.Fatalf("OpenClient: %v", err)
			}
			sh, err := cli.SetSecretHandle("vault://secret/ci/deferred.token", "k-deferred", []byte("s3cr3t"))
			if err != nil {
				cli.Close()
				_ = api.Close()
				t.Fatalf("SetSecretHandle: %v", err)
			}
			tok, err := api.NewCancelToken()
			if err != nil {
				sh.Close()
				cli.Close()
				_ = api.Close()
				t.Fatalf("NewCancelToken: %v", err)
			}
			qb, err := api.NewQueryBuilder()
			if err != nil {
				tok.Close()
				sh.Close()
				cli.Close()
				_ = api.Close()
				t.Fatalf("NewQueryBuilder: %v", err)
			}
			scope, _, err := api.BootScopeWithOptions(BootScopeOptions{
				LeaseID:            "deferred-dlclose-root",
				ScopeURN:           "urn:ckx:scope:deferred:root",
				DeadlineMs:         5000,
				EvidenceDeadlineMs: 500,
				BudgetWallMs:       5000,
				BudgetOutputBytes:  4096,
				BudgetSteps:        10,
				BudgetCheckpoints:  4,
				BudgetBranches:     2,
				AllowedPool:        CabiPoolIsolatedPrRo,
			})
			if err != nil {
				qb.Close()
				tok.Close()
				sh.Close()
				cli.Close()
				_ = api.Close()
				t.Fatalf("BootScopeWithOptions: %v", err)
			}

			if api.activeHandles.Load() != 5 {
				scope.Close()
				qb.Close()
				tok.Close()
				sh.Close()
				cli.Close()
				_ = api.Close()
				t.Fatalf("expected activeHandles=5, got %d", api.activeHandles.Load())
			}

			// Request close while Client, SecretHandle, CancelToken, QueryBuilder, and CabiScope are open.
			if err := api.Close(); err != nil {
				scope.Close()
				qb.Close()
				tok.Close()
				sh.Close()
				cli.Close()
				t.Fatalf("LibDagger.Close(): %v", err)
			}
			if api.handle.Load() == 0 {
				scope.Close()
				qb.Close()
				tok.Close()
				sh.Close()
				cli.Close()
				t.Fatalf("expected handle to remain loaded while handles are open")
			}

			// All new handle creation (including SetSecretHandle and Derive) must fail with StatusErrInvalidArg.
			var abiErr *AbiError
			if _, err := cli.SetSecretHandle("vault://secret/ci/rejected.token", "k-rej", []byte("nope")); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected SetSecretHandle after Close() to fail with StatusErrInvalidArg, got %v", err)
			}
			if _, err := api.NewCancelToken(); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected NewCancelToken after Close() to fail with StatusErrInvalidArg, got %v", err)
			}
			if _, err := api.NewQueryBuilder(); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected NewQueryBuilder after Close() to fail with StatusErrInvalidArg, got %v", err)
			}
			if _, _, err := api.BootScopeWithOptions(BootScopeOptions{
				LeaseID:            "rejected",
				ScopeURN:           "urn:ckx:scope:rejected",
				DeadlineMs:         1000,
				EvidenceDeadlineMs: 100,
				BudgetWallMs:       1000,
				BudgetOutputBytes:  256,
				BudgetSteps:        1,
				BudgetCheckpoints:  1,
				BudgetBranches:     1,
				AllowedPool:        CabiPoolIsolatedPrRo,
			}); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected BootScopeWithOptions after Close() to fail with StatusErrInvalidArg, got %v", err)
			}
			if _, err := scope.Derive("child", "urn:ckx:scope:child", 1000, 100, 1, 1000, 256, CabiPoolIsolatedPrRo, false); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected CabiScope.Derive after Close() to fail with StatusErrInvalidArg, got %v", err)
			}

			// Closing handles one by one must keep handle loaded until the very last one (SecretHandle) closes.
			tok.Close()
			tok.Close()
			if api.activeHandles.Load() != 4 || api.handle.Load() == 0 {
				t.Fatalf("expected activeHandles=4 and loaded handle after CancelToken.Close(), got count=%d handle=%d", api.activeHandles.Load(), api.handle.Load())
			}

			qb.Close()
			qb.Close()
			if api.activeHandles.Load() != 3 || api.handle.Load() == 0 {
				t.Fatalf("expected activeHandles=3 and loaded handle after QueryBuilder.Close(), got count=%d handle=%d", api.activeHandles.Load(), api.handle.Load())
			}

			scope.Close()
			scope.Close()
			if api.activeHandles.Load() != 2 || api.handle.Load() == 0 {
				t.Fatalf("expected activeHandles=2 and loaded handle after CabiScope.Close(), got count=%d handle=%d", api.activeHandles.Load(), api.handle.Load())
			}

			cli.Close()
			cli.Close()
			if api.activeHandles.Load() != 1 || api.handle.Load() == 0 {
				t.Fatalf("expected activeHandles=1 and loaded handle after Client.Close() with SecretHandle still open, got count=%d handle=%d", api.activeHandles.Load(), api.handle.Load())
			}

			sh.Close()
			sh.Close()
			if api.activeHandles.Load() != 0 || api.handle.Load() != 0 {
				t.Fatalf("expected activeHandles=0 and unloaded handle after last SecretHandle.Close(), got count=%d handle=%d", api.activeHandles.Load(), api.handle.Load())
			}
		})
	}
}
