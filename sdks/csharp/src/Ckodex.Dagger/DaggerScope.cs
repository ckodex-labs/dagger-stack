#nullable enable

using System;
using System.Threading;

namespace Ckodex.Dagger
{
    public sealed unsafe class DaggerScope : IDisposable
    {
        private readonly NativeFunctionTable _fn;
        internal NativeFunctionTable Functions => _fn;
        internal readonly DaggerScopeSafeHandle Handle;
        private int _disposed;

        internal DaggerScope(NativeFunctionTable fn, DaggerScopeSafeHandle handle)
        {
            _fn = fn;
            Handle = handle;
        }

        internal void EnsureNotDisposed()
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        }

        public DaggerScope Derive(DaggerScopeDeriveOptions options)
        {
            EnsureNotDisposed();
            ArgumentNullException.ThrowIfNull(options);
            using var cidStr = Utf8NativeString.CreateRequired(options.ChildLeaseId);
            using var curnStr = Utf8NativeString.CreateRequired(options.ChildScopeUrn);
            bool added = false;
            try
            {
                Handle.DangerousAddRef(ref added);
                var nativeOpts = new NativeDaggerScopeDeriveOptions
                {
                    StructSize = (nuint)DaggerAbiStructSizes.ScopeDeriveOptions,
                    Flags = 0,
                    ChildLeaseId = cidStr.Pointer,
                    ChildScopeUrn = curnStr.Pointer,
                    DeadlineMs = options.DeadlineMs,
                    EvidenceDeadlineMs = options.EvidenceDeadlineMs,
                    BudgetWallMs = options.BudgetWallMs,
                    BudgetOutputBytes = options.BudgetOutputBytes,
                    BudgetSteps = options.BudgetSteps,
                    BudgetCheckpoints = options.BudgetCheckpoints,
                    BudgetBranches = options.BudgetBranches,
                    AllowedPool = (int)options.AllowedPool,
                    AllowNetwork = options.AllowNetwork ? (byte)1 : (byte)0,
                };
                nint childPtr = 0;
                nint errPtr = 0;
                int st = _fn.ScopeDerive(Handle.DangerousGetHandle(), &nativeOpts, &childPtr, &errPtr);
                _fn.CheckStatus(st, errPtr);
                if (childPtr == 0)
                {
                    throw new DaggerException(DaggerStatus.ErrInternal, "dagger_scope_derive returned null handle");
                }
                return new DaggerScope(_fn, new DaggerScopeSafeHandle(_fn, childPtr));
            }
            finally
            {
                if (added) Handle.DangerousRelease();
            }
        }

        public void Cancel(DaggerCancelCause cause, DaggerCancelLevel level, string detail = "")
        {
            EnsureNotDisposed();
            using var detStr = Utf8NativeString.CreateOptional(detail);
            bool added = false;
            try
            {
                Handle.DangerousAddRef(ref added);
                nint errPtr = 0;
                int st = _fn.ScopeCancel(Handle.DangerousGetHandle(), (int)cause, (int)level, detStr.Pointer, &errPtr);
                _fn.CheckStatus(st, errPtr);
            }
            finally
            {
                if (added) Handle.DangerousRelease();
            }
        }

        public void Heartbeat(bool acked, bool remoteRevoked = false)
        {
            EnsureNotDisposed();
            bool added = false;
            try
            {
                Handle.DangerousAddRef(ref added);
                nint errPtr = 0;
                int st = _fn.ScopeHeartbeat(
                    Handle.DangerousGetHandle(),
                    acked ? (byte)1 : (byte)0,
                    remoteRevoked ? (byte)1 : (byte)0,
                    &errPtr);
                _fn.CheckStatus(st, errPtr);
            }
            finally
            {
                if (added) Handle.DangerousRelease();
            }
        }

        public DaggerScopeStatus GetStatus()
        {
            EnsureNotDisposed();
            bool added = false;
            try
            {
                Handle.DangerousAddRef(ref added);
                NativeDaggerScopeStatus raw = default;
                nint errPtr = 0;
                int st = _fn.ScopeStatus(Handle.DangerousGetHandle(), &raw, &errPtr);
                _fn.CheckStatus(st, errPtr);
                return new DaggerScopeStatus(
                    (DaggerScopePhase)raw.Phase,
                    (DaggerCancelCause)raw.FirstCause,
                    (DaggerCancelCause)raw.EffectiveCause,
                    (DaggerCancelLevel)raw.CancelLevel,
                    raw.DeadlineRemainingMs,
                    raw.BudgetWallMsRemaining,
                    raw.BudgetOutputBytesRemaining,
                    raw.BudgetStepsRemaining,
                    raw.HeartbeatMissed,
                    raw.OpenChildren,
                    raw.Cancelled != 0);
            }
            finally
            {
                if (added) Handle.DangerousRelease();
            }
        }

        public string ExportObservabilityJson()
        {
            EnsureNotDisposed();
            bool added = false;
            try
            {
                Handle.DangerousAddRef(ref added);
                NativeDaggerBytes jsonOut = default;
                nint errPtr = 0;
                int st = _fn.ScopeExportObservability(Handle.DangerousGetHandle(), &jsonOut, &errPtr);
                string json;
                try
                {
                    json = _fn.TakeAndFreeBytes(ref jsonOut);
                }
                catch
                {
                    _fn.FreeError(ref errPtr);
                    throw;
                }
                _fn.CheckStatus(st, errPtr);
                return json;
            }
            finally
            {
                if (added) Handle.DangerousRelease();
            }
        }

        public string Shutdown(DaggerScopeShutdownOptions? options = null)
        {
            EnsureNotDisposed();
            DaggerScopeShutdownOptions o = options ?? new DaggerScopeShutdownOptions();
            bool added = false;
            try
            {
                Handle.DangerousAddRef(ref added);
                var nativeOpts = new NativeDaggerScopeShutdownOptions
                {
                    StructSize = (nuint)DaggerAbiStructSizes.ScopeShutdownOptions,
                    Flags = 0,
                    ShutdownDeadlineMs = o.ShutdownDeadlineMs,
                    SettleMs = o.SettleMs,
                    CancelMs = o.CancelMs,
                    AbortMs = o.AbortMs,
                    FinalizeMs = o.FinalizeMs,
                    ReleaseMs = o.ReleaseMs,
                };
                NativeDaggerBytes receiptOut = default;
                nint errPtr = 0;
                int st = _fn.ScopeShutdown(Handle.DangerousGetHandle(), &nativeOpts, &receiptOut, &errPtr);
                string receipt;
                try
                {
                    receipt = _fn.TakeAndFreeBytes(ref receiptOut);
                }
                catch
                {
                    _fn.FreeError(ref errPtr);
                    throw;
                }
                _fn.CheckStatus(st, errPtr, string.IsNullOrEmpty(receipt) ? null : receipt);
                return receipt;
            }
            finally
            {
                if (added) Handle.DangerousRelease();
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                Handle.Dispose();
            }
        }
    }
}
