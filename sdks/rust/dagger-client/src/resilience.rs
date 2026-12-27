#![forbid(unsafe_code)]
//! Bounded retry, deterministic jitter, and circuit breaker resilience primitives
//! for [`crate::DaggerClient`].
//!
//! Security, cryptographic, FIPS, SLSA, scope-authority, invalid-argument, and
//! cancellation errors are strictly non-retryable and fail closed immediately.

use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use libdagger_ffi::DaggerStatus;

use crate::{CancelToken, DaggerClient, SdkError};

/// Hard upper bound on retry attempts to prevent unbounded retry loops.
pub const MAX_RETRY_ATTEMPTS: u32 = 32;

/// Dedicated non-retryable status code emitted when the circuit breaker is open.
pub const CIRCUIT_OPEN_STATUS: i32 = -1;

/// Typed error returned by [`ResilientExecutor::execute_typed`] and
/// [`ResilientExecutor::execute_with_cancel_typed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResilienceError {
    /// Circuit breaker is open; request was rejected without invoking the operation.
    CircuitOpen,
    /// Underlying SDK or cancellation error.
    Sdk(SdkError),
}

impl fmt::Display for ResilienceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CircuitOpen => write!(f, "circuit breaker open: failing fast"),
            Self::Sdk(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ResilienceError {}

impl From<ResilienceError> for SdkError {
    fn from(value: ResilienceError) -> Self {
        match value {
            ResilienceError::CircuitOpen => Self {
                code: CIRCUIT_OPEN_STATUS,
                message: "circuit breaker open: failing fast".to_string(),
            },
            ResilienceError::Sdk(err) => err,
        }
    }
}

/// Returns `true` ONLY for transient transport I/O failures (`DAGGER_ERR_IO = 12`).
///
/// Strictly returns `false` for invalid arguments, struct-size/flag mismatches,
/// FIPS POST failures, CNSA 2.0 policy violations, secret validation errors,
/// SPIFFE/OIDC/SLSA verification failures, cancellation, and all Leased Scope
/// authority/budget/quarantine/draining errors.
#[must_use]
pub const fn is_retryable_status(code: i32) -> bool {
    code == DaggerStatus::ErrIo as i32
}

/// Deterministic bounded retry policy with exponential backoff and splitmix64 jitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub jitter_percent: u8,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_millis(50),
            max_delay: Duration::from_secs(2),
            jitter_percent: 20,
        }
    }
}

impl RetryPolicy {
    #[must_use]
    pub const fn new(
        max_attempts: u32,
        base_delay: Duration,
        max_delay: Duration,
        jitter_percent: u8,
    ) -> Self {
        let capped = if max_attempts == 0 {
            1
        } else if max_attempts > MAX_RETRY_ATTEMPTS {
            MAX_RETRY_ATTEMPTS
        } else {
            max_attempts
        };
        Self {
            max_attempts: capped,
            base_delay,
            max_delay,
            jitter_percent,
        }
    }

    /// Computes deterministic backoff delay for 0-indexed `attempt` using splitmix64 mixing.
    #[must_use]
    pub fn delay_for_attempt(&self, attempt: u32, seed: u64) -> Duration {
        let base_ms = u64::try_from(self.base_delay.as_millis()).unwrap_or(u64::MAX);
        let max_ms = u64::try_from(self.max_delay.as_millis()).unwrap_or(u64::MAX);
        let shift = attempt.min(31);
        let exp_ms = base_ms.saturating_mul(1u64 << shift).min(max_ms);

        let jitter_pct = u64::from(self.jitter_percent.min(100));
        if jitter_pct == 0 || exp_ms == 0 {
            return Duration::from_millis(exp_ms);
        }

        // Deterministic splitmix64 hash (zero external RNG dependencies).
        let mut z = seed.wrapping_add((u64::from(attempt)).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;

        let span = exp_ms.saturating_mul(jitter_pct) / 100;
        let offset = if span == 0 {
            0
        } else {
            span.checked_add(1).map_or(z, |denom| z % denom)
        };
        Duration::from_millis(exp_ms.checked_add(offset).unwrap_or(max_ms).min(max_ms))
    }
}

/// Circuit breaker operational state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

struct CircuitInner {
    state: CircuitState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    half_open_probe_in_flight: bool,
}

/// Thread-safe circuit breaker (`Closed -> Open -> HalfOpen -> Closed`).
pub struct CircuitBreaker {
    failure_threshold: u32,
    open_cooldown: Duration,
    inner: Mutex<CircuitInner>,
}

impl CircuitBreaker {
    #[must_use]
    pub fn new(failure_threshold: u32, open_cooldown: Duration) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            open_cooldown,
            inner: Mutex::new(CircuitInner {
                state: CircuitState::Closed,
                consecutive_failures: 0,
                opened_at: None,
                half_open_probe_in_flight: false,
            }),
        }
    }

    #[must_use]
    pub fn state(&self) -> CircuitState {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.refresh_state(&mut guard);
        guard.state
    }

    fn refresh_state(&self, guard: &mut CircuitInner) {
        if guard.state == CircuitState::Open
            && let Some(opened_at) = guard.opened_at
            && opened_at.elapsed() >= self.open_cooldown
        {
            guard.state = CircuitState::HalfOpen;
            guard.half_open_probe_in_flight = false;
        }
    }

    /// Returns `true` if a call is permitted under the current breaker state.
    #[must_use]
    pub fn allow_request(&self) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.refresh_state(&mut guard);
        match guard.state {
            CircuitState::Closed => true,
            CircuitState::Open => false,
            CircuitState::HalfOpen => {
                if guard.half_open_probe_in_flight {
                    false
                } else {
                    guard.half_open_probe_in_flight = true;
                    true
                }
            }
        }
    }

    /// Records a successful execution, closing the breaker.
    pub fn record_success(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.state = CircuitState::Closed;
        guard.consecutive_failures = 0;
        guard.opened_at = None;
        guard.half_open_probe_in_flight = false;
    }

    /// Records a retryable transport failure, opening the breaker when threshold is reached
    /// or immediately reopening from `HalfOpen`.
    pub fn record_failure(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.state {
            CircuitState::HalfOpen => {
                guard.state = CircuitState::Open;
                guard.opened_at = Some(Instant::now());
                guard.half_open_probe_in_flight = false;
            }
            CircuitState::Closed => {
                guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
                if guard.consecutive_failures >= self.failure_threshold {
                    guard.state = CircuitState::Open;
                    guard.opened_at = Some(Instant::now());
                    guard.half_open_probe_in_flight = false;
                }
            }
            CircuitState::Open => {
                // Preserve the original `opened_at` timestamp so cooldown expires deterministically.
                guard.half_open_probe_in_flight = false;
            }
        }
    }

    /// Releases an in-flight `HalfOpen` probe slot without opening or closing the breaker.
    pub fn release_probe(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.state == CircuitState::HalfOpen {
            guard.half_open_probe_in_flight = false;
        }
    }
}

struct ProbeGuard<'a> {
    breaker: &'a CircuitBreaker,
    active: bool,
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.breaker.release_probe();
        }
    }
}

/// Composed bounded retry + circuit breaker executor.
pub struct ResilientExecutor {
    policy: RetryPolicy,
    breaker: CircuitBreaker,
}

impl ResilientExecutor {
    #[must_use]
    pub fn new(policy: RetryPolicy, breaker: CircuitBreaker) -> Self {
        Self { policy, breaker }
    }

    #[must_use]
    pub fn policy(&self) -> RetryPolicy {
        self.policy
    }

    #[must_use]
    pub fn breaker(&self) -> &CircuitBreaker {
        &self.breaker
    }

    /// Executes `op` with bounded retries and circuit breaking without cancellation.
    pub fn execute<T, F>(&self, op: F) -> Result<T, SdkError>
    where
        F: FnMut() -> Result<T, SdkError>,
    {
        self.execute_with_cancel(|| false, op)
    }

    /// Executes `op` with bounded retries and circuit breaking, returning typed [`ResilienceError`].
    pub fn execute_typed<T, F>(&self, op: F) -> Result<T, ResilienceError>
    where
        F: FnMut() -> Result<T, SdkError>,
    {
        self.execute_with_cancel_typed(|| false, op)
    }

    /// Executes `op` with bounded retries, circuit breaking, and cooperative cancellation
    /// checked before every attempt and during retry backoff sleep.
    pub fn execute_with_cancel<T, F>(
        &self,
        is_cancelled: impl Fn() -> bool,
        op: F,
    ) -> Result<T, SdkError>
    where
        F: FnMut() -> Result<T, SdkError>,
    {
        self.execute_with_cancel_typed(is_cancelled, op)
            .map_err(Into::into)
    }

    /// Executes `op` with bounded retries, circuit breaking, and cooperative cancellation,
    /// returning typed [`ResilienceError`].
    pub fn execute_with_cancel_typed<T, F>(
        &self,
        is_cancelled: impl Fn() -> bool,
        mut op: F,
    ) -> Result<T, ResilienceError>
    where
        F: FnMut() -> Result<T, SdkError>,
    {
        let attempts = self.policy.max_attempts.clamp(1, MAX_RETRY_ATTEMPTS);
        let mut last_err: Option<SdkError> = None;

        for attempt in 0..attempts {
            if is_cancelled() {
                return Err(ResilienceError::Sdk(SdkError {
                    code: DaggerStatus::ErrCancelled as i32,
                    message: "operation cancelled before attempt".to_string(),
                }));
            }
            if !self.breaker.allow_request() {
                return Err(ResilienceError::CircuitOpen);
            }

            let mut probe_guard = ProbeGuard {
                breaker: &self.breaker,
                active: true,
            };
            match op() {
                Ok(val) => {
                    probe_guard.active = false;
                    self.breaker.record_success();
                    return Ok(val);
                }
                Err(err) => {
                    if !is_retryable_status(err.code) {
                        drop(probe_guard);
                        return Err(ResilienceError::Sdk(err));
                    }
                    probe_guard.active = false;
                    self.breaker.record_failure();
                    let is_last = attempt.saturating_add(1) >= attempts;
                    last_err = Some(err);
                    if is_last {
                        break;
                    }
                    let delay = self
                        .policy
                        .delay_for_attempt(attempt, 0xD466_E200_0000_0001);
                    if sleep_cancellable(delay, &is_cancelled) {
                        return Err(ResilienceError::Sdk(SdkError {
                            code: DaggerStatus::ErrCancelled as i32,
                            message: "operation cancelled during retry backoff".to_string(),
                        }));
                    }
                }
            }
        }

        Err(ResilienceError::Sdk(last_err.unwrap_or_else(|| SdkError {
            code: DaggerStatus::ErrIo as i32,
            message: "retry attempts exhausted".to_string(),
        })))
    }
}

fn sleep_cancellable(total: Duration, is_cancelled: &impl Fn() -> bool) -> bool {
    const SLICE: Duration = Duration::from_millis(5);
    let start = Instant::now();
    let deadline = start.checked_add(total);
    loop {
        if is_cancelled() {
            return true;
        }
        let remaining = if let Some(dl) = deadline {
            let now = Instant::now();
            if now >= dl {
                return false;
            }
            dl.saturating_duration_since(now)
        } else {
            let elapsed = start.elapsed();
            if elapsed >= total {
                return false;
            }
            total.saturating_sub(elapsed)
        };
        std::thread::sleep(remaining.min(SLICE));
    }
}

impl DaggerClient {
    /// Executes a GraphQL query using bounded retries and circuit breaking,
    /// honoring `cancel` before and between attempts.
    pub fn execute_graphql_resilient(
        &self,
        query: &str,
        cancel: Option<&CancelToken>,
        executor: &ResilientExecutor,
    ) -> Result<String, SdkError> {
        executor.execute_with_cancel(
            || cancel.is_some_and(CancelToken::is_cancelled),
            || self.execute_graphql(query, cancel),
        )
    }
}
