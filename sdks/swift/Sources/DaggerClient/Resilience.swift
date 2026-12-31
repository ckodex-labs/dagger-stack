import Foundation

/// Returns true ONLY for transient I/O status (`DaggerStatusCode.io`).
/// Security, FIPS, policy, SLSA, scope, cancellation, and invalid-arg statuses fail closed.
public func isRetryableStatus(_ code: Int32) -> Bool {
    code == DaggerStatusCode.io.rawValue
}

/// Maximum number of attempts permitted by `RetryPolicy`.
public let daggerMaxRetryAttempts: Int = 32

/// Bounded exponential backoff policy with deterministic hash jitter.
public struct RetryPolicy: Sendable, Equatable {
    public let maxAttempts: Int
    public let baseDelayMs: UInt64
    public let maxDelayMs: UInt64
    public let jitterPercent: UInt8

    public init(
        maxAttempts: Int = 3,
        baseDelayMs: UInt64 = 50,
        maxDelayMs: UInt64 = 2000,
        jitterPercent: UInt8 = 20
    ) {
        self.maxAttempts = min(daggerMaxRetryAttempts, max(1, maxAttempts))
        self.baseDelayMs = baseDelayMs
        self.maxDelayMs = max(baseDelayMs, maxDelayMs)
        self.jitterPercent = min(100, jitterPercent)
    }

    public func delayMs(forAttempt attempt: Int) -> UInt64 {
        guard baseDelayMs > 0 else { return 0 }
        let idx = max(0, attempt)
        var delay = baseDelayMs
        for _ in 0..<idx {
            if delay > maxDelayMs / 2 {
                delay = maxDelayMs
                break
            }
            delay *= 2
        }
        if delay > maxDelayMs {
            delay = maxDelayMs
        }
        guard jitterPercent > 0 else { return delay }
        var h = (UInt64(idx) &+ 1) &* 0x9e37_79b9_7f4a_7c15 &+ 0xbf58_476d_1ce4_e5b9
        h = (h ^ (h >> 30)) &* 0xbf58_476d_1ce4_e5b9
        h = (h ^ (h >> 27)) &* 0x94d0_49bb_1331_11eb
        h = h ^ (h >> 31)
        let pct = UInt64(jitterPercent)
        let span = (delay / 100) * pct + ((delay % 100) * pct) / 100
        if span == 0 { return delay }
        let jitter = span == UInt64.max ? h : (h % (span + 1))
        let maxJitter = maxDelayMs - delay
        return jitter > maxJitter ? maxDelayMs : delay + jitter
    }
}

public enum CircuitState: Sendable, Equatable {
    case closed
    case open
    case halfOpen
}

/// Lock-guarded Closed / Open / HalfOpen circuit breaker using monotonic time.
public final class CircuitBreaker: @unchecked Sendable {
    private let lock = NSLock()
    private var _state: CircuitState = .closed
    private let failureThreshold: Int
    private let openCooldown: TimeInterval
    private var consecutiveFailures: Int = 0
    private var openedAt: TimeInterval?
    private var halfOpenProbeInFlight = false
    private let nowProvider: @Sendable () -> TimeInterval

    public init(
        failureThreshold: Int = 3,
        openCooldownSeconds: TimeInterval = 5.0,
        nowProvider: @escaping @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }
    ) {
        self.failureThreshold = max(1, failureThreshold)
        self.openCooldown = max(0.001, openCooldownSeconds)
        self.nowProvider = nowProvider
    }

    public var state: CircuitState {
        lock.lock()
        defer { lock.unlock() }
        refreshLocked(now: nowProvider())
        return _state
    }

    private func refreshLocked(now: TimeInterval) {
        if _state == .open, let opened = openedAt, now >= opened, (now - opened) >= openCooldown {
            _state = .halfOpen
            halfOpenProbeInFlight = false
        }
    }

    public func allow() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        refreshLocked(now: nowProvider())
        switch _state {
        case .closed:
            return true
        case .open:
            return false
        case .halfOpen:
            if halfOpenProbeInFlight {
                return false
            }
            halfOpenProbeInFlight = true
            return true
        }
    }

    public func recordSuccess() {
        lock.lock()
        defer { lock.unlock() }
        consecutiveFailures = 0
        _state = .closed
        openedAt = nil
        halfOpenProbeInFlight = false
    }

    public func recordFailure() {
        lock.lock()
        defer { lock.unlock() }
        consecutiveFailures += 1
        if _state == .halfOpen || consecutiveFailures >= failureThreshold {
            _state = .open
            openedAt = nowProvider()
            halfOpenProbeInFlight = false
        }
    }

    public func releaseProbe() {
        lock.lock()
        defer { lock.unlock() }
        if _state == .halfOpen {
            halfOpenProbeInFlight = false
        }
    }
}

public func executeResilient<T>(
    policy: RetryPolicy = RetryPolicy(),
    breaker: CircuitBreaker? = nil,
    operation: () throws -> T
) throws -> T {
    var lastError: Swift.Error?
    for attempt in 0..<policy.maxAttempts {
        if let breaker, !breaker.allow() {
            throw DaggerError.circuitOpen
        }
        do {
            let result = try operation()
            breaker?.recordSuccess()
            return result
        } catch let err as DaggerError {
            lastError = err
            guard let code = err.statusCode, isRetryableStatus(code) else {
                breaker?.releaseProbe()
                throw err
            }
            breaker?.recordFailure()
            if attempt + 1 < policy.maxAttempts {
                let waitMs = policy.delayMs(forAttempt: attempt)
                if waitMs > 0 {
                    Thread.sleep(forTimeInterval: TimeInterval(waitMs) / 1000.0)
                }
            }
        } catch {
            breaker?.releaseProbe()
            throw error
        }
    }
    throw lastError ?? DaggerError.ioError("resilient execution exhausted")
}

extension DaggerClient {
    public func executeGraphQLResilient(
        _ query: String,
        cancelToken: CancelToken? = nil,
        policy: RetryPolicy = RetryPolicy(),
        breaker: CircuitBreaker? = nil
    ) throws -> String {
        try executeResilient(policy: policy, breaker: breaker) {
            try executeGraphQL(query, cancelToken: cancelToken)
        }
    }
}
