#nullable enable

using System;
using System.Threading;

namespace Ckodex.Dagger
{
    public enum CircuitState
    {
        Closed = 0,
        Open = 1,
        HalfOpen = 2,
    }

    public sealed class RetryPolicy
    {
        public int MaxAttempts { get; }
        public int BaseDelayMs { get; }
        public int MaxDelayMs { get; }

        public RetryPolicy(int maxAttempts = 3, int baseDelayMs = 25, int maxDelayMs = 500)
        {
            if (maxAttempts < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(maxAttempts), "MaxAttempts must be >= 1.");
            }
            if (baseDelayMs < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(baseDelayMs), "BaseDelayMs must be >= 0.");
            }
            if (maxDelayMs < baseDelayMs)
            {
                throw new ArgumentOutOfRangeException(nameof(maxDelayMs), "MaxDelayMs must be >= BaseDelayMs.");
            }
            MaxAttempts = maxAttempts;
            BaseDelayMs = baseDelayMs;
            MaxDelayMs = maxDelayMs;
        }

        /// <summary>
        /// Strictly fail-closed retry predicate: ONLY transient I/O errors are retryable.
        /// Security, FIPS, SLSA, scope, cancellation, and argument errors MUST never be retried.
        /// </summary>
        public static bool IsRetryableStatus(DaggerStatus status) => status == DaggerStatus.ErrIo;

        public int ComputeDelayMs(int attempt)
        {
            if (attempt <= 1 || BaseDelayMs == 0)
            {
                return BaseDelayMs;
            }
            long delay = BaseDelayMs;
            for (int i = 1; i < attempt && delay < MaxDelayMs; i++)
            {
                delay *= 2;
            }
            return delay > MaxDelayMs ? MaxDelayMs : (int)delay;
        }
    }

    public sealed class CircuitBreaker
    {
        private readonly object _gate = new();
        private readonly int _failureThreshold;
        private readonly TimeSpan _openDuration;
        private readonly Func<long> _clockMs;

        private CircuitState _state = CircuitState.Closed;
        private int _consecutiveFailures;
        private long _openedAtMs;
        private bool _halfOpenProbeInFlight;

        public CircuitBreaker(
            int failureThreshold = 5,
            int openDurationMs = 5000,
            Func<long>? clockMs = null)
        {
            if (failureThreshold < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(failureThreshold), "FailureThreshold must be >= 1.");
            }
            if (openDurationMs < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(openDurationMs), "OpenDurationMs must be >= 0.");
            }
            _failureThreshold = failureThreshold;
            _openDuration = TimeSpan.FromMilliseconds(openDurationMs);
            _clockMs = clockMs ?? (() => Environment.TickCount64);
        }

        public CircuitState State
        {
            get
            {
                lock (_gate)
                {
                    return _state;
                }
            }
        }

        public int ConsecutiveFailures
        {
            get
            {
                lock (_gate)
                {
                    return _consecutiveFailures;
                }
            }
        }

        public bool AllowRequest()
        {
            lock (_gate)
            {
                switch (_state)
                {
                    case CircuitState.Closed:
                        return true;
                    case CircuitState.Open:
                        long elapsed = _clockMs() - _openedAtMs;
                        if (elapsed >= (long)_openDuration.TotalMilliseconds)
                        {
                            _state = CircuitState.HalfOpen;
                            _halfOpenProbeInFlight = true;
                            return true;
                        }
                        return false;
                    case CircuitState.HalfOpen:
                        if (!_halfOpenProbeInFlight)
                        {
                            _halfOpenProbeInFlight = true;
                            return true;
                        }
                        return false;
                    default:
                        return false;
                }
            }
        }

        public void RecordSuccess()
        {
            lock (_gate)
            {
                _consecutiveFailures = 0;
                _state = CircuitState.Closed;
                _halfOpenProbeInFlight = false;
            }
        }

        public void ReleaseProbe()
        {
            lock (_gate)
            {
                if (_state == CircuitState.HalfOpen)
                {
                    _halfOpenProbeInFlight = false;
                }
            }
        }

        public void RecordFailure()
        {
            lock (_gate)
            {
                if (_consecutiveFailures < int.MaxValue)
                {
                    _consecutiveFailures++;
                }
                if (_state == CircuitState.HalfOpen || _consecutiveFailures >= _failureThreshold)
                {
                    _state = CircuitState.Open;
                    _openedAtMs = _clockMs();
                    _halfOpenProbeInFlight = false;
                }
            }
        }
    }

    public static class DaggerResilience
    {
        public static string ExecuteGraphQlResilient(
            this DaggerClient client,
            string query,
            RetryPolicy? retryPolicy = null,
            CircuitBreaker? circuitBreaker = null,
            DaggerCancelToken? cancelToken = null,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(client);
            ArgumentNullException.ThrowIfNull(query);
            return ExecuteWithResilience(
                () => client.ExecuteGraphQl(query, cancelToken),
                retryPolicy,
                circuitBreaker,
                cancellationToken);
        }

        internal static T ExecuteWithResilience<T>(
            Func<T> operation,
            RetryPolicy? retryPolicy = null,
            CircuitBreaker? circuitBreaker = null,
            CancellationToken cancellationToken = default)
        {
            RetryPolicy policy = retryPolicy ?? new RetryPolicy();
            Exception? lastException = null;
            for (int attempt = 1; ; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (circuitBreaker is not null && !circuitBreaker.AllowRequest())
                {
                    throw new DaggerException(
                        DaggerStatus.ErrIo,
                        "circuit breaker is open; request rejected fast",
                        innerException: lastException);
                }

                try
                {
                    T result = operation();
                    circuitBreaker?.RecordSuccess();
                    return result;
                }
                catch (DaggerException ex) when (RetryPolicy.IsRetryableStatus(ex.Status))
                {
                    lastException = ex;
                    circuitBreaker?.RecordFailure();
                    if (attempt >= policy.MaxAttempts)
                    {
                        throw;
                    }
                    int delayMs = policy.ComputeDelayMs(attempt);
                    if (delayMs > 0)
                    {
                        if (cancellationToken.WaitHandle.WaitOne(delayMs))
                        {
                            throw new OperationCanceledException(cancellationToken);
                        }
                    }
                }
                catch
                {
                    circuitBreaker?.ReleaseProbe();
                    throw;
                }
            }
        }
    }
}
