use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use dagger_client::resilience::{
    CIRCUIT_OPEN_STATUS, CircuitBreaker, CircuitState, MAX_RETRY_ATTEMPTS, ResilienceError,
    ResilientExecutor, RetryPolicy, is_retryable_status,
};
use dagger_client::{
    CancelToken, CryptoProfile, DaggerClient, DaggerRuntime, QueryBuilder, SdkError,
};
use libdagger_ffi::DaggerStatus;

fn init_test_runtime() {
    let _ =
        DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2TransitionalX509, cfg!(feature = "fips"));
}

#[test]
fn retry_succeeds_on_transient_io_failure() {
    let policy = RetryPolicy::new(3, Duration::from_millis(1), Duration::from_millis(10), 0);
    let breaker = CircuitBreaker::new(5, Duration::from_millis(50));
    let exec = ResilientExecutor::new(policy, breaker);

    let calls = AtomicU32::new(0);
    let res = exec.execute(|| {
        let n = calls.fetch_add(1, Ordering::SeqCst);
        if n < 2 {
            Err(SdkError {
                code: DaggerStatus::ErrIo as i32,
                message: "transient socket reset".to_string(),
            })
        } else {
            Ok("ok".to_string())
        }
    });

    assert_eq!(res.unwrap(), "ok");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(exec.breaker().state(), CircuitState::Closed);
}

#[test]
fn fails_closed_immediately_on_non_retryable_status_codes() {
    let non_retryable = [
        DaggerStatus::ErrInvalidArg,
        DaggerStatus::ErrStructSize,
        DaggerStatus::ErrUnknownFlags,
        DaggerStatus::ErrFipsPostFailed,
        DaggerStatus::ErrCryptoPolicyViolation,
        DaggerStatus::ErrSecretTooLarge,
        DaggerStatus::ErrSecretUriInvalid,
        DaggerStatus::ErrSpiffeUnavailable,
        DaggerStatus::ErrOidcForbidden,
        DaggerStatus::ErrSlsaUnverified,
        DaggerStatus::ErrCancelled,
        DaggerStatus::ErrInternal,
        DaggerStatus::ErrScopeDraining,
        DaggerStatus::ErrScopeBudgetExhausted,
        DaggerStatus::ErrScopeQuarantined,
        DaggerStatus::ErrScopeAuthorityViolation,
    ];

    assert!(is_retryable_status(DaggerStatus::ErrIo as i32));

    for st in non_retryable {
        assert!(
            !is_retryable_status(st as i32),
            "{st:?} must not be retryable"
        );
        let exec = ResilientExecutor::new(
            RetryPolicy::new(4, Duration::from_millis(1), Duration::from_millis(5), 0),
            CircuitBreaker::new(1, Duration::from_millis(50)),
        );
        let calls = AtomicU32::new(0);
        let err = exec
            .execute::<(), _>(|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(SdkError {
                    code: st as i32,
                    message: "fatal".to_string(),
                })
            })
            .unwrap_err();
        assert_eq!(err.code, st as i32);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "{st:?} must fail on attempt 1"
        );
        assert_eq!(
            exec.breaker().state(),
            CircuitState::Closed,
            "non-retryable error {st:?} must not trip circuit breaker"
        );
    }
}

#[test]
fn circuit_breaker_transitions_closed_open_half_open_closed() {
    let breaker = CircuitBreaker::new(2, Duration::from_millis(25));
    assert_eq!(breaker.state(), CircuitState::Closed);
    assert!(breaker.allow_request());

    breaker.record_failure();
    assert_eq!(breaker.state(), CircuitState::Closed);
    breaker.record_failure();
    assert_eq!(breaker.state(), CircuitState::Open);
    assert!(!breaker.allow_request());

    std::thread::sleep(Duration::from_millis(35));
    assert_eq!(breaker.state(), CircuitState::HalfOpen);
    assert!(breaker.allow_request());
    // Single-probe admission blocks concurrent second probe in HalfOpen.
    assert!(!breaker.allow_request());
    // Release clears probe slot without closing/opening the breaker.
    breaker.release_probe();
    assert_eq!(breaker.state(), CircuitState::HalfOpen);
    assert!(breaker.allow_request());

    // Failure in HalfOpen reopens immediately.
    breaker.record_failure();
    assert_eq!(breaker.state(), CircuitState::Open);

    std::thread::sleep(Duration::from_millis(35));
    assert_eq!(breaker.state(), CircuitState::HalfOpen);
    // Non-retryable error in ResilientExecutor releases the HalfOpen probe.
    let exec = ResilientExecutor::new(
        RetryPolicy::new(2, Duration::from_millis(1), Duration::from_millis(5), 0),
        breaker,
    );
    let _ = exec.execute::<(), _>(|| {
        Err(SdkError {
            code: DaggerStatus::ErrInvalidArg as i32,
            message: "bad input".to_string(),
        })
    });
    assert_eq!(exec.breaker().state(), CircuitState::HalfOpen);
    assert!(exec.breaker().allow_request());
    exec.breaker().record_success();
    assert_eq!(exec.breaker().state(), CircuitState::Closed);
}

#[test]
fn cancel_mid_retry_stops_immediately() {
    let exec = ResilientExecutor::new(
        RetryPolicy::new(5, Duration::from_millis(50), Duration::from_millis(200), 0),
        CircuitBreaker::new(10, Duration::from_secs(1)),
    );
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancel_flag = Arc::clone(&cancelled);
    let calls = AtomicU32::new(0);

    let err = exec
        .execute_with_cancel(
            || cancelled.load(Ordering::SeqCst),
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                cancel_flag.store(true, Ordering::SeqCst);
                Err::<(), _>(SdkError {
                    code: DaggerStatus::ErrIo as i32,
                    message: "transient".to_string(),
                })
            },
        )
        .unwrap_err();

    assert_eq!(err.code, DaggerStatus::ErrCancelled as i32);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn deterministic_jitter_is_reproducible_and_bounded() {
    let policy = RetryPolicy::new(4, Duration::from_millis(10), Duration::from_millis(50), 25);
    let d1 = policy.delay_for_attempt(0, 42);
    let d2 = policy.delay_for_attempt(0, 42);
    assert_eq!(d1, d2);
    assert!(d1 >= Duration::from_millis(10));
    assert!(d1 <= Duration::from_millis(12));

    let capped = policy.delay_for_attempt(10, 42);
    assert!(capped <= Duration::from_millis(50));

    let max_pol = RetryPolicy::new(u32::MAX, Duration::MAX, Duration::MAX, 100);
    assert_eq!(max_pol.max_attempts, MAX_RETRY_ATTEMPTS);
    assert_eq!(
        max_pol.delay_for_attempt(5, 7),
        Duration::from_millis(u64::MAX)
    );
}

#[test]
fn breaker_panic_releases_half_open_probe_and_open_preserves_timestamp_and_returns_circuit_open() {
    let breaker = CircuitBreaker::new(1, Duration::from_millis(30));
    breaker.record_failure();
    assert_eq!(breaker.state(), CircuitState::Open);

    // Repeated failure while Open must NOT reset opened_at and extend cooldown indefinitely.
    std::thread::sleep(Duration::from_millis(20));
    breaker.record_failure();
    std::thread::sleep(Duration::from_millis(15));
    assert_eq!(breaker.state(), CircuitState::HalfOpen);

    // Panicking during HalfOpen probe must release the probe slot via Drop guard.
    let exec = ResilientExecutor::new(
        RetryPolicy::new(1, Duration::from_millis(1), Duration::from_millis(5), 0),
        breaker,
    );
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = exec.execute::<(), _>(|| panic!("simulated probe panic"));
    }));
    assert!(panicked.is_err());
    assert_eq!(exec.breaker().state(), CircuitState::HalfOpen);
    assert!(exec.breaker().allow_request());
    // While probe is held, typed execute returns ResilienceError::CircuitOpen
    // and non-typed execute returns non-retryable CIRCUIT_OPEN_STATUS.
    let err_typed = exec.execute_typed(|| Ok("unreachable")).unwrap_err();
    assert_eq!(err_typed, ResilienceError::CircuitOpen);
    let err_sdk = exec.execute(|| Ok("unreachable")).unwrap_err();
    assert_eq!(err_sdk.code, CIRCUIT_OPEN_STATUS);
    assert!(!is_retryable_status(err_sdk.code));
}

#[test]
fn retry_backoff_duration_max_cancels_without_overflow_panic() {
    let exec = ResilientExecutor::new(
        RetryPolicy::new(2, Duration::MAX, Duration::MAX, 0),
        CircuitBreaker::new(5, Duration::from_secs(1)),
    );
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancel_bg = Arc::clone(&cancelled);
    let handle = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(15));
        cancel_bg.store(true, Ordering::SeqCst);
    });
    let err = exec
        .execute_with_cancel(
            || cancelled.load(Ordering::SeqCst),
            || {
                Err::<(), _>(SdkError {
                    code: DaggerStatus::ErrIo as i32,
                    message: "transient".to_string(),
                })
            },
        )
        .unwrap_err();
    handle.join().unwrap();
    assert_eq!(err.code, DaggerStatus::ErrCancelled as i32);
}

#[test]
fn secret_oversized_interior_nul_and_handle_lifecycle() {
    init_test_runtime();
    let client = DaggerClient::open("unix:///tmp/nonexistent-resilience-test.sock").unwrap();

    // Oversized secret (128_001 bytes)
    let big = vec![b'x'; 128_001];
    let err = match client.set_secret("vault://secret/big", Some("k"), &big) {
        Ok(_) => panic!("expected ErrSecretTooLarge"),
        Err(e) => e,
    };
    assert_eq!(err.code, DaggerStatus::ErrSecretTooLarge as i32);

    // Interior NUL in provider URI and cache key
    let err_uri = match client.set_secret("vault://secret/\0bad", None, b"v") {
        Ok(_) => panic!("expected ErrInvalidArg for interior NUL"),
        Err(e) => e,
    };
    assert_eq!(err_uri.code, DaggerStatus::ErrInvalidArg as i32);

    let err_key = match client.set_secret("vault://secret/ok", Some("k\0bad"), b"v") {
        Ok(_) => panic!("expected ErrInvalidArg for interior NUL"),
        Err(e) => e,
    };
    assert_eq!(err_key.code, DaggerStatus::ErrInvalidArg as i32);

    // Interior NUL in QueryBuilder
    let err_qb = match QueryBuilder::new().unwrap().select("a\0b") {
        Ok(_) => panic!("expected ErrInvalidArg for interior NUL"),
        Err(e) => e,
    };
    assert_eq!(err_qb.code, DaggerStatus::ErrInvalidArg as i32);

    // Double-cancel and pre-cancelled resilient execute
    let tok = CancelToken::new().unwrap();
    assert!(!tok.is_cancelled());
    tok.cancel();
    tok.cancel();
    assert!(tok.is_cancelled());

    let exec = ResilientExecutor::new(
        RetryPolicy::new(3, Duration::from_millis(1), Duration::from_millis(5), 0),
        CircuitBreaker::new(2, Duration::from_millis(50)),
    );
    let err_cancel = client
        .execute_graphql_resilient("{version}", Some(&tok), &exec)
        .unwrap_err();
    assert_eq!(err_cancel.code, DaggerStatus::ErrCancelled as i32);

    // Handle dropped after client (tests Weak upgrade safety)
    let h = client
        .set_secret("vault://secret/late", Some("k1"), b"pw")
        .unwrap();
    drop(client);
    drop(h);
}
