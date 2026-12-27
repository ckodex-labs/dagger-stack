package gopurego

import (
	"context"
	"errors"
	"math"
	"os"
	"sync"
	"testing"
	"time"
)

func TestIsRetryableStatusFailClosed(t *testing.T) {
	if !IsRetryableStatus(StatusErrIO) {
		t.Fatalf("StatusErrIO must be retryable")
	}
	nonRetryable := []Status{
		StatusOK,
		StatusErrInvalidArg,
		StatusErrStructSize,
		StatusErrUnknownFlags,
		StatusErrFipsPostFailed,
		StatusErrCryptoPolicy,
		StatusErrSecretTooLarge,
		StatusErrSecretURIInvalid,
		StatusErrSpiffeUnavailable,
		StatusErrOidcForbidden,
		StatusErrSlsaUnverified,
		StatusErrCancelled,
		StatusErrInternal,
		StatusErrScopeDraining,
		StatusErrScopeBudget,
		StatusErrScopeQuarantined,
		StatusErrScopeAuthority,
	}
	for _, st := range nonRetryable {
		if IsRetryableStatus(st) {
			t.Fatalf("status %d MUST fail closed (non-retryable)", st)
		}
	}
}

func TestRetryPolicyDelayAndJitterDeterministic(t *testing.T) {
	p := RetryPolicy{
		MaxAttempts:   5,
		BaseDelay:     10 * time.Millisecond,
		MaxDelay:      50 * time.Millisecond,
		JitterPercent: 25,
	}
	d0a := p.DelayForAttempt(0)
	d0b := p.DelayForAttempt(0)
	if d0a != d0b {
		t.Fatalf("jitter must be deterministic: %v != %v", d0a, d0b)
	}
	if d0a < 10*time.Millisecond || d0a > 50*time.Millisecond {
		t.Fatalf("attempt 0 delay out of bounds: %v", d0a)
	}
	for i := 0; i < 10; i++ {
		d := p.DelayForAttempt(i)
		if d > p.MaxDelay {
			t.Fatalf("attempt %d delay %v exceeded MaxDelay %v", i, d, p.MaxDelay)
		}
	}
	// Saturating backoff math at extreme durations and attempt index.
	extreme := RetryPolicy{
		MaxAttempts:   MaxRetryAttempts + 100,
		BaseDelay:     time.Duration(math.MaxInt64 - 1),
		MaxDelay:      time.Duration(math.MaxInt64),
		JitterPercent: 100,
	}
	if d := extreme.DelayForAttempt(math.MaxInt); d < extreme.BaseDelay || d > extreme.MaxDelay {
		t.Fatalf("extreme delay out of bounds: %v", d)
	}
}

func TestExecuteResilientReleasesProbeOnPanicAndCapsAttempts(t *testing.T) {
	now := time.Unix(1000, 0)
	cb := NewCircuitBreaker(1, 5*time.Second)
	cb.nowFn = func() time.Time { return now }
	cb.RecordFailure()
	now = now.Add(5 * time.Second)
	if cb.State() != CircuitHalfOpen {
		t.Fatalf("expected half-open breaker")
	}

	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatalf("expected panic to propagate")
			}
		}()
		_, _ = ExecuteResilient(context.Background(), DefaultRetryPolicy(), cb, func() ([]byte, error) {
			panic("probe-boom")
		})
	}()
	if cb.State() != CircuitHalfOpen || !cb.Allow() {
		t.Fatalf("half-open probe must be released when fn panics")
	}

	calls := 0
	policy := RetryPolicy{MaxAttempts: 1000, BaseDelay: 0, MaxDelay: 0, JitterPercent: 0}
	_, _ = ExecuteResilient(context.Background(), policy, nil, func() ([]byte, error) {
		calls++
		return nil, &AbiError{Status: StatusErrIO, Message: "retry"}
	})
	if calls != MaxRetryAttempts {
		t.Fatalf("expected MaxRetryAttempts=%d cap, got calls=%d", MaxRetryAttempts, calls)
	}
}

func TestGoStringFromCStrLargeAndBounds(t *testing.T) {
	big := make([]byte, 8192)
	for i := range big {
		big[i] = 'x'
	}
	big[len(big)-1] = 0
	got := goStringFromCStr(&big[0])
	if len(got) != 8191 {
		t.Fatalf("expected full 8191-byte C string without 4096B truncation, got %d", len(got))
	}
	if _, err := copyBytesChecked(&big[0], uintptr(math.MaxInt)+1); err == nil {
		t.Fatalf("expected copyBytesChecked to reject len > math.MaxInt")
	}
}

func TestCircuitBreakerTransitions(t *testing.T) {
	now := time.Unix(1000, 0)
	cb := NewCircuitBreaker(2, 5*time.Second)
	cb.nowFn = func() time.Time { return now }

	if cb.State() != CircuitClosed || !cb.Allow() {
		t.Fatalf("breaker should start closed and allow")
	}
	cb.RecordFailure()
	if cb.State() != CircuitClosed {
		t.Fatalf("breaker should stay closed after 1 failure")
	}
	cb.RecordFailure()
	if cb.State() != CircuitOpen || cb.Allow() {
		t.Fatalf("breaker should open after threshold failures")
	}
	now = now.Add(4 * time.Second)
	if cb.State() != CircuitOpen || cb.Allow() {
		t.Fatalf("breaker should remain open before cooldown")
	}
	now = now.Add(1 * time.Second)
	if cb.State() != CircuitHalfOpen || !cb.Allow() {
		t.Fatalf("breaker should enter half-open after cooldown")
	}
	cb.RecordFailure()
	if cb.State() != CircuitOpen {
		t.Fatalf("breaker should reopen on half-open failure")
	}
	now = now.Add(5 * time.Second)
	if cb.State() != CircuitHalfOpen {
		t.Fatalf("breaker should re-enter half-open after second cooldown")
	}
	if !cb.Allow() {
		t.Fatalf("first half-open probe must be allowed")
	}
	if cb.Allow() {
		t.Fatalf("concurrent second half-open probe must be rejected")
	}
	cb.ReleaseProbe()
	if cb.State() != CircuitHalfOpen || !cb.Allow() {
		t.Fatalf("released half-open probe must allow next probe")
	}
	cb.RecordSuccess()
	if cb.State() != CircuitClosed || !cb.Allow() {
		t.Fatalf("breaker should close after half-open success")
	}
}

func TestExecuteResilientRetriesAndCancel(t *testing.T) {
	policy := RetryPolicy{
		MaxAttempts:   4,
		BaseDelay:     1 * time.Millisecond,
		MaxDelay:      5 * time.Millisecond,
		JitterPercent: 0,
	}

	// 1. Transient IO succeeds on 3rd attempt
	attempts := 0
	cb := NewCircuitBreaker(5, 10*time.Second)
	res, err := ExecuteResilient(context.Background(), policy, cb, func() ([]byte, error) {
		attempts++
		if attempts < 3 {
			return nil, &AbiError{Status: StatusErrIO, Message: "transient"}
		}
		return []byte(`{"data":{"ok":true}}`), nil
	})
	if err != nil || attempts != 3 || string(res) != `{"data":{"ok":true}}` {
		t.Fatalf("expected success on attempt 3, got res=%s err=%v attempts=%d", res, err, attempts)
	}

	// 2. Security error fails closed immediately (1 attempt)
	for _, st := range []Status{
		StatusErrFipsPostFailed,
		StatusErrCryptoPolicy,
		StatusErrSlsaUnverified,
		StatusErrScopeQuarantined,
		StatusErrCancelled,
	} {
		calls := 0
		_, err := ExecuteResilient(context.Background(), policy, cb, func() ([]byte, error) {
			calls++
			return nil, &AbiError{Status: st, Message: "security"}
		})
		var abiErr *AbiError
		if !errors.As(err, &abiErr) || abiErr.Status != st || calls != 1 {
			t.Fatalf("status %d must abort immediately on attempt 1, got calls=%d err=%v", st, calls, err)
		}
	}

	// 3. Context cancellation mid-retry
	ctx, cancel := context.WithCancel(context.Background())
	slowPolicy := RetryPolicy{
		MaxAttempts:   5,
		BaseDelay:     200 * time.Millisecond,
		MaxDelay:      200 * time.Millisecond,
		JitterPercent: 0,
	}
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err = ExecuteResilient(ctx, slowPolicy, nil, func() ([]byte, error) {
		return nil, &AbiError{Status: StatusErrIO, Message: "retry-me"}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if time.Since(start) >= 180*time.Millisecond {
		t.Fatalf("expected prompt cancellation mid-backoff, elapsed=%v", time.Since(start))
	}
}

func TestMemSafetyAndResilienceOnRustAndZig(t *testing.T) {
	for _, target := range sharedLibPaths(t) {
		t.Run(target.name, func(t *testing.T) {
			if _, err := os.Stat(target.path); err != nil {
				t.Fatalf("missing shared library %s: %v", target.path, err)
			}
			api, err := Open(target.path)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer func() { _ = api.Close() }()
			if err := api.Init(CryptoCnsa2Strict, false, false, ""); err != nil {
				t.Fatalf("Init: %v", err)
			}

			// 1. Client double-close & use-after-close fail-closed
			cli, err := api.OpenClient("http://127.0.0.1:1/query")
			if err != nil {
				t.Fatalf("OpenClient: %v", err)
			}
			cli.Close()
			cli.Close()
			if fd := cli.PollFD(); fd != -1 {
				t.Fatalf("closed client PollFD = %d, want -1", fd)
			}
			var abiErr *AbiError
			if _, err := cli.ExecuteGraphQL("{version}", nil); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected StatusErrInvalidArg on ExecuteGraphQL after Close, got %v", err)
			}
			if _, err := cli.DrainEvents(4); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected StatusErrInvalidArg on DrainEvents after Close, got %v", err)
			}
			if _, err := cli.SetSecret("vault://k", "", []byte("s")); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected StatusErrInvalidArg on SetSecret after Close, got %v", err)
			}

			// 2. QueryBuilder double-close & use-after-close
			qb, err := api.NewQueryBuilder()
			if err != nil {
				t.Fatalf("NewQueryBuilder: %v", err)
			}
			qb.Close()
			qb.Close()
			if err := qb.Select("version"); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected StatusErrInvalidArg on QueryBuilder.Select after Close, got %v", err)
			}
			if _, err := qb.Build(); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected StatusErrInvalidArg on QueryBuilder.Build after Close, got %v", err)
			}

			// 3. CancelToken double-close & Cancel after Close is safe no-op
			tok, err := api.NewCancelToken()
			if err != nil {
				t.Fatalf("NewCancelToken: %v", err)
			}
			tok.Close()
			tok.Close()
			tok.Cancel()

			// 4. CabiScope double-close & use-after-close
			sc, _, err := api.BootScope("ms-root", "urn:ckx:scope:ms", 5000, 500, 10, 5000, 4096, CabiPoolIsolatedPrRo, CabiCancelCauseNone, "", false)
			if err != nil {
				t.Fatalf("BootScope: %v", err)
			}
			sc.Close()
			sc.Close()
			if _, err := sc.Status(); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected StatusErrInvalidArg on CabiScope.Status after Close, got %v", err)
			}
			if err := sc.Cancel(CabiCancelCauseDeadline, CabiCancelLevelSoft, "t"); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected StatusErrInvalidArg on CabiScope.Cancel after Close, got %v", err)
			}

			// 5. Oversized secret & interior NUL rejection
			liveCli, err := api.OpenClient("http://127.0.0.1:1/query")
			if err != nil {
				t.Fatalf("OpenClient: %v", err)
			}
			defer liveCli.Close()

			oversized := make([]byte, SecretMaxBytes+1)
			if _, err := liveCli.SetSecret("env://TOO_BIG", "", oversized); !errors.As(err, &abiErr) || abiErr.Status != StatusErrSecretTooLarge {
				t.Fatalf("expected StatusErrSecretTooLarge, got %v", err)
			}
			// Interior NUL in provider URI truncates before scheme separator -> rejected
			if _, err := liveCli.SetSecret("vault\x00://secret/x", "", []byte("abc")); err == nil {
				t.Fatalf("expected interior NUL provider URI to be rejected")
			}
			if _, err := liveCli.DrainEvents(0); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected StatusErrInvalidArg on DrainEvents(0), got %v", err)
			}
			if _, err := liveCli.DrainEvents(-3); !errors.As(err, &abiErr) || abiErr.Status != StatusErrInvalidArg {
				t.Fatalf("expected StatusErrInvalidArg on DrainEvents(-3), got %v", err)
			}

			// 6. Concurrent Close() + operations stress test (must not panic or crash)
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				stressCli, err := api.OpenClient("http://127.0.0.1:1/query")
				if err != nil {
					t.Fatalf("OpenClient stress: %v", err)
				}
				wg.Add(3)
				go func() {
					defer wg.Done()
					_, _ = stressCli.DrainEvents(2)
				}()
				go func() {
					defer wg.Done()
					_ = stressCli.PollFD()
				}()
				go func() {
					defer wg.Done()
					stressCli.Close()
					stressCli.Close()
				}()
			}
			wg.Wait()

			// 7. ExecuteGraphQLResilient returns ErrCircuitOpen when breaker is open
			openCB := NewCircuitBreaker(1, 10*time.Second)
			openCB.RecordFailure()
			_, err = liveCli.ExecuteGraphQLResilient(context.Background(), "{version}", nil, DefaultRetryPolicy(), openCB)
			if !errors.Is(err, ErrCircuitOpen) {
				t.Fatalf("expected ErrCircuitOpen, got %v", err)
			}
		})
	}
}
