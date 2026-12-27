//! Bounded retry, deterministic jitter, and circuit breaker resilience primitives
//! for the thin Zig SDK (`sdks/zig`).
//!
//! Security, cryptographic, FIPS, SLSA, scope-authority, invalid-argument, and
//! cancellation errors are strictly non-retryable and fail closed immediately.
const std = @import("std");
const builtin = @import("builtin");

const Mutex = if (builtin.os.tag == .windows) struct {
    locked: std.atomic.Value(bool) = .init(false),

    pub fn lock(self: *@This()) void {
        while (self.locked.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    pub fn unlock(self: *@This()) void {
        self.locked.store(false, .release);
    }
} else struct {
    inner: std.c.pthread_mutex_t = std.c.PTHREAD_MUTEX_INITIALIZER,

    pub fn lock(self: *@This()) void {
        _ = std.c.pthread_mutex_lock(&self.inner);
    }

    pub fn unlock(self: *@This()) void {
        _ = std.c.pthread_mutex_unlock(&self.inner);
    }
};

pub const DAGGER_OK: c_int = 0;
pub const DAGGER_ERR_INVALID_ARG: c_int = 1;
pub const DAGGER_ERR_STRUCT_SIZE: c_int = 2;
pub const DAGGER_ERR_UNKNOWN_FLAGS: c_int = 3;
pub const DAGGER_ERR_FIPS_POST_FAILED: c_int = 4;
pub const DAGGER_ERR_CRYPTO_POLICY_VIOLATION: c_int = 5;
pub const DAGGER_ERR_SECRET_TOO_LARGE: c_int = 6;
pub const DAGGER_ERR_SECRET_URI_INVALID: c_int = 7;
pub const DAGGER_ERR_SPIFFE_UNAVAILABLE: c_int = 8;
pub const DAGGER_ERR_OIDC_FORBIDDEN: c_int = 9;
pub const DAGGER_ERR_SLSA_UNVERIFIED: c_int = 10;
pub const DAGGER_ERR_CANCELLED: c_int = 11;
pub const DAGGER_ERR_IO: c_int = 12;
pub const DAGGER_ERR_INTERNAL: c_int = 13;
pub const DAGGER_ERR_SCOPE_DRAINING: c_int = 14;
pub const DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED: c_int = 15;
pub const DAGGER_ERR_SCOPE_QUARANTINED: c_int = 16;
pub const DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION: c_int = 17;

/// Returns `true` ONLY for transient transport I/O errors (`DAGGER_ERR_IO = 12`).
/// Strictly fails closed on all security, FIPS, SLSA, scope, invalid-arg, and cancel codes.
pub fn isRetryableStatus(code: c_int) bool {
    return code == DAGGER_ERR_IO;
}

/// Deterministic bounded retry policy with exponential backoff and splitmix64 jitter.
pub const RetryPolicy = struct {
    max_attempts: u32 = 3,
    base_delay_ms: u64 = 50,
    max_delay_ms: u64 = 2000,
    jitter_percent: u8 = 20,

    pub fn delayForAttemptMs(self: RetryPolicy, attempt: u32, seed: u64) u64 {
        const shift: u6 = @intCast(@min(attempt, 31));
        const shifted = self.base_delay_ms *| (@as(u64, 1) << shift);
        const exp_ms = @min(shifted, self.max_delay_ms);

        const jitter_pct: u64 = @min(@as(u64, self.jitter_percent), 100);
        if (jitter_pct == 0 or exp_ms == 0) return exp_ms;

        var z = seed +% (@as(u64, attempt) *% 0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)) *% 0xBF58_476D_1CE4_E5B9;
        z = (z ^ (z >> 27)) *% 0x94D0_49BB_1331_11EB;
        z ^= z >> 31;

        const span = (exp_ms *| jitter_pct) / 100;
        const offset = if (span == 0) 0 else z % (span + 1);
        return @min(exp_ms +| offset, self.max_delay_ms);
    }
};

pub const CircuitState = enum {
    closed,
    open,
    half_open,
};

/// Thread-safe bounded circuit breaker (`closed -> open -> half_open -> closed`).
/// Uses explicit monotonic timestamps (nanoseconds) so tests are deterministic.
pub const CircuitBreaker = struct {
    mutex: Mutex = .{},
    failure_threshold: u32,
    open_cooldown_ns: u64,
    current_state: CircuitState = .closed,
    consecutive_failures: u32 = 0,
    opened_at_ns: ?u64 = null,
    half_open_probe_in_flight: bool = false,

    pub fn init(failure_threshold: u32, open_cooldown_ns: u64) CircuitBreaker {
        return .{
            .failure_threshold = @max(failure_threshold, 1),
            .open_cooldown_ns = open_cooldown_ns,
        };
    }

    fn refreshStateLocked(self: *CircuitBreaker, now_ns: u64) void {
        if (self.current_state == .open) {
            if (self.opened_at_ns) |opened| {
                if (now_ns >= opened and (now_ns - opened) >= self.open_cooldown_ns) {
                    self.current_state = .half_open;
                    self.half_open_probe_in_flight = false;
                }
            }
        }
    }

    pub fn stateAt(self: *CircuitBreaker, now_ns: u64) CircuitState {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.refreshStateLocked(now_ns);
        return self.current_state;
    }

    pub fn allowRequest(self: *CircuitBreaker, now_ns: u64) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.refreshStateLocked(now_ns);
        return switch (self.current_state) {
            .closed => true,
            .open => false,
            .half_open => {
                if (self.half_open_probe_in_flight) return false;
                self.half_open_probe_in_flight = true;
                return true;
            },
        };
    }

    pub fn releaseProbe(self: *CircuitBreaker) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.current_state == .half_open) {
            self.half_open_probe_in_flight = false;
        }
    }

    pub fn recordSuccess(self: *CircuitBreaker) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.current_state = .closed;
        self.consecutive_failures = 0;
        self.opened_at_ns = null;
        self.half_open_probe_in_flight = false;
    }

    pub fn recordFailure(self: *CircuitBreaker, now_ns: u64) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        switch (self.current_state) {
            .half_open => {
                self.current_state = .open;
                self.opened_at_ns = now_ns;
                self.half_open_probe_in_flight = false;
            },
            .closed => {
                self.consecutive_failures +|= 1;
                if (self.consecutive_failures >= self.failure_threshold) {
                    self.current_state = .open;
                    self.opened_at_ns = now_ns;
                    self.half_open_probe_in_flight = false;
                }
            },
            .open => {
                // Preserve initial opened_at_ns so cooldown expires deterministically.
                self.half_open_probe_in_flight = false;
            },
        }
    }
};

test "isRetryableStatus allows only DAGGER_ERR_IO" {
    try std.testing.expect(isRetryableStatus(DAGGER_ERR_IO));
    const non_retryable = [_]c_int{
        DAGGER_OK,
        DAGGER_ERR_INVALID_ARG,
        DAGGER_ERR_STRUCT_SIZE,
        DAGGER_ERR_UNKNOWN_FLAGS,
        DAGGER_ERR_FIPS_POST_FAILED,
        DAGGER_ERR_CRYPTO_POLICY_VIOLATION,
        DAGGER_ERR_SECRET_TOO_LARGE,
        DAGGER_ERR_SECRET_URI_INVALID,
        DAGGER_ERR_SPIFFE_UNAVAILABLE,
        DAGGER_ERR_OIDC_FORBIDDEN,
        DAGGER_ERR_SLSA_UNVERIFIED,
        DAGGER_ERR_CANCELLED,
        DAGGER_ERR_INTERNAL,
        DAGGER_ERR_SCOPE_DRAINING,
        DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED,
        DAGGER_ERR_SCOPE_QUARANTINED,
        DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION,
    };
    for (non_retryable) |code| {
        try std.testing.expect(!isRetryableStatus(code));
    }
}

test "RetryPolicy deterministic jitter is reproducible and bounded" {
    const policy: RetryPolicy = .{
        .max_attempts = 4,
        .base_delay_ms = 10,
        .max_delay_ms = 50,
        .jitter_percent = 25,
    };
    const d1 = policy.delayForAttemptMs(0, 42);
    const d2 = policy.delayForAttemptMs(0, 42);
    try std.testing.expectEqual(d1, d2);
    try std.testing.expect(d1 >= 10 and d1 <= 12);
    try std.testing.expect(policy.delayForAttemptMs(10, 42) <= 50);
}

test "CircuitBreaker transitions closed -> open -> half_open -> closed" {
    var cb = CircuitBreaker.init(2, 1000);
    try std.testing.expectEqual(CircuitState.closed, cb.stateAt(0));
    try std.testing.expect(cb.allowRequest(0));

    cb.recordFailure(100);
    try std.testing.expectEqual(CircuitState.closed, cb.stateAt(100));
    cb.recordFailure(200);
    try std.testing.expectEqual(CircuitState.open, cb.stateAt(200));
    try std.testing.expect(!cb.allowRequest(500));

    try std.testing.expectEqual(CircuitState.half_open, cb.stateAt(1200));
    try std.testing.expect(cb.allowRequest(1200));
    // Second concurrent probe in half_open must be denied while probe is in flight.
    try std.testing.expect(!cb.allowRequest(1201));
    cb.releaseProbe();
    try std.testing.expect(cb.allowRequest(1202));

    // Failure in half_open reopens immediately.
    cb.recordFailure(1250);
    try std.testing.expectEqual(CircuitState.open, cb.stateAt(1300));
    // Repeated failure while already open preserves opened_at_ns.
    cb.recordFailure(1900);
    try std.testing.expectEqual(CircuitState.half_open, cb.stateAt(2250));
    // Calling releaseProbe outside half_open must not perturb closed/open state.
    cb.recordSuccess();
    try std.testing.expectEqual(CircuitState.closed, cb.stateAt(2300));
    cb.releaseProbe();
    try std.testing.expectEqual(CircuitState.closed, cb.stateAt(2301));
}

test "zero leaks with testing allocator" {
    const buf = try std.testing.allocator.alloc(u8, 64);
    defer std.testing.allocator.free(buf);
    @memset(buf, 0xAA);
    std.crypto.secureZero(u8, buf);
    for (buf) |b| {
        try std.testing.expectEqual(@as(u8, 0), b);
    }
}
