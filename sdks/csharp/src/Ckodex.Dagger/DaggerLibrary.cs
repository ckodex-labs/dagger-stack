#nullable enable

using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace Ckodex.Dagger
{
    public sealed unsafe class DaggerLibrary : IDisposable
    {
        internal NativeFunctionTable Functions { get; }
        private int _disposed;

        public DaggerLibrary(string libraryPath)
        {
            Functions = new NativeFunctionTable(libraryPath);
        }

        public static DaggerLibrary LoadDefault(DaggerBackendKind backend, string repoRoot) =>
            new(NativeFunctionTable.DefaultLibraryPath(backend, repoRoot));

        private void EnsureNotDisposed()
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        }

        private NativeFunctionTable AcquireFunctions()
        {
            EnsureNotDisposed();
            if (!Functions.TryAddRef())
            {
                throw new ObjectDisposedException(nameof(DaggerLibrary));
            }
            return Functions;
        }

        public uint AbiVersion()
        {
            var fn = AcquireFunctions();
            try
            {
                return fn.AbiVersion();
            }
            finally
            {
                fn.ReleaseRef();
            }
        }

        public void Initialize(
            DaggerCryptoProfile profile = DaggerCryptoProfile.Cnsa2Strict,
            bool requireFipsPost = true,
            bool simulatePostFailure = false,
            string? trustedRootPath = null)
        {
            var fn = AcquireFunctions();
            try
            {
                using var rootStr = Utf8NativeString.CreateOptional(trustedRootPath);
                var opts = new NativeDaggerInitOptions
                {
                    StructSize = (nuint)DaggerAbiStructSizes.InitOptions,
                    Flags = 0,
                    CryptoProfile = (int)profile,
                    RequireFipsPost = requireFipsPost ? (byte)1 : (byte)0,
                    SimulatePostFailure = simulatePostFailure ? (byte)1 : (byte)0,
                    TrustedRootPath = rootStr.Pointer,
                };
                nint errPtr = 0;
                int st = fn.Init(&opts, &errPtr);
                fn.CheckStatus(st, errPtr);
            }
            finally
            {
                fn.ReleaseRef();
            }
        }

        public DaggerFipsInfo GetFipsStatus()
        {
            var fn = AcquireFunctions();
            try
            {
                NativeDaggerFipsInfo info = default;
                nint errPtr = 0;
                int st = fn.FipsStatus(&info, &errPtr);
                fn.CheckStatus(st, errPtr);
                string modName = info.ModuleName != 0
                    ? Marshal.PtrToStringUTF8(info.ModuleName) ?? string.Empty
                    : string.Empty;
                return new DaggerFipsInfo(
                    info.FipsVersion,
                    info.PostVerified != 0,
                    (DaggerCryptoProfile)info.ActiveProfile,
                    modName);
            }
            finally
            {
                fn.ReleaseRef();
            }
        }

        public DaggerClient OpenClient(
            string engineUri,
            string? spiffeSocketPath = null,
            string? caPemPath = null,
            string? oidcJwksPath = null,
            bool allowPrivateNetworkIssuer = false)
        {
            var fn = AcquireFunctions();
            try
            {
                using var uriStr = Utf8NativeString.CreateRequired(engineUri);
                using var spiffeStr = Utf8NativeString.CreateOptional(spiffeSocketPath);
                using var caStr = Utf8NativeString.CreateOptional(caPemPath);
                using var jwksStr = Utf8NativeString.CreateOptional(oidcJwksPath);
                var opts = new NativeDaggerClientOptions
                {
                    StructSize = (nuint)DaggerAbiStructSizes.ClientOptions,
                    Flags = 0,
                    EngineUri = uriStr.Pointer,
                    SpiffeSocketPath = spiffeStr.Pointer,
                    CaPemPath = caStr.Pointer,
                    OidcJwksPath = jwksStr.Pointer,
                    AllowPrivateNetworkIssuer = allowPrivateNetworkIssuer ? (byte)1 : (byte)0,
                };
                nint cliPtr = 0;
                nint errPtr = 0;
                int st = fn.ClientOpen(&opts, &cliPtr, &errPtr);
                fn.CheckStatus(st, errPtr);
                if (cliPtr == 0)
                {
                    throw new DaggerException(DaggerStatus.ErrInternal, "dagger_client_open returned null handle");
                }
                return new DaggerClient(fn, new DaggerClientSafeHandle(fn, cliPtr));
            }
            finally
            {
                fn.ReleaseRef();
            }
        }

        public DaggerQueryBuilder NewQueryBuilder()
        {
            var fn = AcquireFunctions();
            try
            {
                nint qbPtr = 0;
                nint errPtr = 0;
                int st = fn.QueryBuilderNew(&qbPtr, &errPtr);
                fn.CheckStatus(st, errPtr);
                if (qbPtr == 0)
                {
                    throw new DaggerException(DaggerStatus.ErrInternal, "dagger_query_builder_new returned null handle");
                }
                return new DaggerQueryBuilder(fn, new DaggerQueryBuilderSafeHandle(fn, qbPtr));
            }
            finally
            {
                fn.ReleaseRef();
            }
        }

        public DaggerCancelToken NewCancelToken()
        {
            var fn = AcquireFunctions();
            try
            {
                nint tokPtr = 0;
                nint errPtr = 0;
                int st = fn.CancelTokenNew(&tokPtr, &errPtr);
                fn.CheckStatus(st, errPtr);
                if (tokPtr == 0)
                {
                    throw new DaggerException(DaggerStatus.ErrInternal, "dagger_cancel_token_new returned null handle");
                }
                return new DaggerCancelToken(fn, new DaggerCancelTokenSafeHandle(fn, tokPtr));
            }
            finally
            {
                fn.ReleaseRef();
            }
        }

        public (DaggerScope Scope, string ReceiptJson) BootScope(DaggerScopeBootOptions options)
        {
            var fn = AcquireFunctions();
            try
            {
                if (options is null) throw new ArgumentNullException(nameof(options));
                using var leaseStr = Utf8NativeString.CreateRequired(options.LeaseId);
                using var urnStr = Utf8NativeString.CreateRequired(options.ScopeUrn);
                using var lockStr = Utf8NativeString.CreateOptional(options.CapabilityLockSha384);
                using var policyStr = Utf8NativeString.CreateOptional(options.PolicyBundleSha384);
                using var resetStr = Utf8NativeString.CreateOptional(options.ResetEvidenceJson);

                var nativeOpts = new NativeDaggerScopeOptions
                {
                    StructSize = (nuint)DaggerAbiStructSizes.ScopeOptions,
                    Flags = 0,
                    LeaseId = leaseStr.Pointer,
                    ScopeUrn = urnStr.Pointer,
                    CapabilityLockSha384 = lockStr.Pointer,
                    PolicyBundleSha384 = policyStr.Pointer,
                    ResetEvidenceJson = resetStr.Pointer,
                    DeadlineMs = options.DeadlineMs,
                    EvidenceDeadlineMs = options.EvidenceDeadlineMs,
                    HeartbeatIntervalMs = options.HeartbeatIntervalMs,
                    BudgetWallMs = options.BudgetWallMs,
                    BudgetOutputBytes = options.BudgetOutputBytes,
                    BudgetSteps = options.BudgetSteps,
                    BudgetCheckpoints = options.BudgetCheckpoints,
                    BudgetBranches = options.BudgetBranches,
                    AllowedPool = (int)options.AllowedPool,
                    LastShutdownCause = (int)options.LastShutdownCause,
                    AllowNetwork = options.AllowNetwork ? (byte)1 : (byte)0,
                };

                nint scopePtr = 0;
                NativeDaggerBytes receipt = default;
                nint errPtr = 0;
                int st = fn.ScopeBoot(&nativeOpts, &scopePtr, &receipt, &errPtr);
                string receiptJson;
                try
                {
                    receiptJson = fn.TakeAndFreeBytes(ref receipt);
                }
                catch
                {
                    fn.FreeError(ref errPtr);
                    throw;
                }
                fn.CheckStatus(st, errPtr, receiptJson);
                if (scopePtr == 0)
                {
                    throw new DaggerException(DaggerStatus.ErrInternal, "dagger_scope_boot returned null handle", receiptJson);
                }
                return (new DaggerScope(fn, new DaggerScopeSafeHandle(fn, scopePtr)), receiptJson);
            }
            finally
            {
                fn.ReleaseRef();
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                Functions.ReleaseRef();
            }
        }
    }
}
