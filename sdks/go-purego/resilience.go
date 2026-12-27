package gopurego

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrCircuitOpen is returned immediately when the circuit breaker is open.
var ErrCircuitOpen = errors.New("circuit breaker open")

// IsRetryableStatus returns true ONLY for transient I/O failures (StatusErrIO).
// All security, policy, FIPS, SLSA, scope, cancellation, and invalid-argument
// statuses fail closed immediately.
func IsRetryableStatus(status Status) bool {
	return status == StatusErrIO
}

// MaxRetryAttempts bounds the maximum number of attempts allowed by RetryPolicy.
const MaxRetryAttempts = 32

// RetryPolicy configures bounded exponential backoff with deterministic jitter.
type RetryPolicy struct {
	MaxAttempts   int
	BaseDelay     time.Duration
	MaxDelay      time.Duration
	JitterPercent uint8
}

// DefaultRetryPolicy returns a bounded conservative retry policy.
func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{
		MaxAttempts:   3,
		BaseDelay:     50 * time.Millisecond,
		MaxDelay:      2 * time.Second,
		JitterPercent: 20,
	}
}

// DelayForAttempt computes the bounded backoff delay for a zero-based retry
// index using a deterministic splitmix-style hash jitter (no global RNG state).
func (p RetryPolicy) DelayForAttempt(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	base := p.BaseDelay
	if base <= 0 {
		return 0
	}
	maxDelay := p.MaxDelay
	if maxDelay <= 0 || maxDelay < base {
		maxDelay = base
	}
	delay := base
	for i := 0; i < attempt; i++ {
		if delay > maxDelay/2 {
			delay = maxDelay
			break
		}
		delay *= 2
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	if p.JitterPercent == 0 {
		return delay
	}
	pct := uint64(p.JitterPercent)
	if pct > 100 {
		pct = 100
	}
	// Deterministic LCG/splitmix64 mixing of attempt index.
	h := (uint64(attempt)+1)*0x9e3779b97f4a7c15 + 0xbf58476d1ce4e5b9
	h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9
	h = (h ^ (h >> 27)) * 0x94d049bb133111eb
	h = h ^ (h >> 31)
	d := uint64(delay)
	span := (d/100)*pct + ((d%100)*pct)/100
	if span == 0 {
		return delay
	}
	jitter := h % (span + 1)
	maxJitter := uint64(maxDelay - delay)
	if jitter > maxJitter {
		return maxDelay
	}
	return delay + time.Duration(jitter)
}

// CircuitState represents the circuit breaker state machine.
type CircuitState int

const (
	CircuitClosed CircuitState = iota
	CircuitOpen
	CircuitHalfOpen
)

// CircuitBreaker is a mutex-guarded Closed / Open / HalfOpen breaker.
type CircuitBreaker struct {
	mu                    sync.Mutex
	state                 CircuitState
	failureThreshold      int
	openCooldown          time.Duration
	consecutiveFails      int
	openedAt              time.Time
	halfOpenProbeInFlight bool
	nowFn                 func() time.Time
}

// NewCircuitBreaker constructs a CircuitBreaker with bounded defaults.
func NewCircuitBreaker(failureThreshold int, openCooldown time.Duration) *CircuitBreaker {
	if failureThreshold <= 0 {
		failureThreshold = 3
	}
	if openCooldown <= 0 {
		openCooldown = 5 * time.Second
	}
	return &CircuitBreaker{
		state:            CircuitClosed,
		failureThreshold: failureThreshold,
		openCooldown:     openCooldown,
		nowFn:            time.Now,
	}
}

// State returns the current breaker state, transitioning Open -> HalfOpen once cooldown elapses.
func (cb *CircuitBreaker) State() CircuitState {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.refreshLocked(cb.nowFn())
	return cb.state
}

func (cb *CircuitBreaker) refreshLocked(now time.Time) {
	if cb.state == CircuitOpen && now.Sub(cb.openedAt) >= cb.openCooldown {
		cb.state = CircuitHalfOpen
		cb.halfOpenProbeInFlight = false
	}
}

// Allow returns true if a call is permitted under the current breaker state.
func (cb *CircuitBreaker) Allow() bool {
	if cb == nil {
		return true
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.refreshLocked(cb.nowFn())
	switch cb.state {
	case CircuitClosed:
		return true
	case CircuitOpen:
		return false
	case CircuitHalfOpen:
		if cb.halfOpenProbeInFlight {
			return false
		}
		cb.halfOpenProbeInFlight = true
		return true
	default:
		return false
	}
}

// RecordSuccess transitions HalfOpen -> Closed and resets failure counters.
func (cb *CircuitBreaker) RecordSuccess() {
	if cb == nil {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.consecutiveFails = 0
	cb.state = CircuitClosed
	cb.halfOpenProbeInFlight = false
}

// RecordFailure increments consecutive failures and opens the breaker at threshold
// (or immediately when in HalfOpen).
func (cb *CircuitBreaker) RecordFailure() {
	if cb == nil {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.consecutiveFails++
	if cb.state == CircuitHalfOpen || cb.consecutiveFails >= cb.failureThreshold {
		cb.state = CircuitOpen
		cb.openedAt = cb.nowFn()
		cb.halfOpenProbeInFlight = false
	}
}

// ReleaseProbe clears an in-flight HalfOpen probe slot without opening or closing the breaker.
func (cb *CircuitBreaker) ReleaseProbe() {
	if cb == nil {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.state == CircuitHalfOpen {
		cb.halfOpenProbeInFlight = false
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ExecuteResilient runs fn under the provided RetryPolicy, CircuitBreaker, and Context.
// Non-retryable AbiErrors (including all security/FIPS/SLSA/scope/cancel statuses)
// fail closed immediately without retrying.
func ExecuteResilient(
	ctx context.Context,
	policy RetryPolicy,
	breaker *CircuitBreaker,
	fn func() ([]byte, error),
) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	maxAttempts := policy.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 1
	} else if maxAttempts > MaxRetryAttempts {
		maxAttempts = MaxRetryAttempts
	}
	runAttempt := func() ([]byte, bool, error) {
		if breaker != nil && !breaker.Allow() {
			return nil, false, ErrCircuitOpen
		}
		probeSettled := false
		if breaker != nil {
			defer func() {
				if !probeSettled {
					breaker.ReleaseProbe()
				}
			}()
		}
		res, err := fn()
		if err == nil {
			if breaker != nil {
				breaker.RecordSuccess()
			}
			probeSettled = true
			return res, false, nil
		}
		var abiErr *AbiError
		if !errors.As(err, &abiErr) || !IsRetryableStatus(abiErr.Status) {
			if breaker != nil {
				breaker.ReleaseProbe()
			}
			probeSettled = true
			return nil, false, err
		}
		if breaker != nil {
			breaker.RecordFailure()
		}
		probeSettled = true
		return nil, true, err
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, retryable, err := runAttempt()
		if err == nil {
			return res, nil
		}
		if !retryable {
			return nil, err
		}
		lastErr = err
		if attempt+1 < maxAttempts {
			if err := sleepWithContext(ctx, policy.DelayForAttempt(attempt)); err != nil {
				return nil, err
			}
		}
	}
	return nil, lastErr
}

// ExecuteGraphQLResilient executes a GraphQL query with bounded retry, circuit breaking,
// and cooperative context cancellation.
func (c *Client) ExecuteGraphQLResilient(
	ctx context.Context,
	query string,
	cancel *CancelToken,
	policy RetryPolicy,
	breaker *CircuitBreaker,
) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var stop func() bool
	if cancel != nil {
		stop = context.AfterFunc(ctx, cancel.Cancel)
		defer stop()
	}
	return ExecuteResilient(ctx, policy, breaker, func() ([]byte, error) {
		return c.ExecuteGraphQL(query, cancel)
	})
}
