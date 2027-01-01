#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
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

        private const string FeedUrl = "https://ckodex-labs.github.io/dagger-stack/";

        public static string ResolveBundledLibraryPath(DaggerBackendKind backend = DaggerBackendKind.RustFfi)
        {
            string arch = RuntimeInformation.ProcessArchitecture switch
            {
                Architecture.Arm64 => "arm64",
                Architecture.X64 => "x64",
                var other => other.ToString().ToLowerInvariant(),
            };
            string ridPrefix;
            string[] rustNames;
            string[] zigNames;
            if (OperatingSystem.IsMacOS())
            {
                ridPrefix = "osx";
                rustNames = ["liblibdagger_ffi.dylib"];
                zigNames = ["libdagger_zig.dylib"];
            }
            else if (OperatingSystem.IsWindows())
            {
                ridPrefix = "win";
                rustNames = ["libdagger_ffi.dll"];
                zigNames = ["dagger_zig.dll"];
            }
            else
            {
                ridPrefix = "linux";
                rustNames = ["libdagger.so.1", "liblibdagger_ffi.so"];
                zigNames = ["libdagger_zig.so", "libdagger.so.1"];
            }
            string platformDir = OperatingSystem.IsMacOS()
                ? $"darwin-{arch}"
                : OperatingSystem.IsWindows()
                    ? $"win-{arch}"
                    : $"linux-{arch}";
            string rid = $"{ridPrefix}-{arch}";
            string[] libNames = backend == DaggerBackendKind.RustFfi ? rustNames : zigNames;

            var candidates = new List<string>();
            foreach (string name in libNames)
            {
                candidates.Add(Path.Combine(AppContext.BaseDirectory, "runtimes", rid, "native", name));
                candidates.Add(Path.Combine(AppContext.BaseDirectory, name));
            }
            string? envOverride = Environment.GetEnvironmentVariable("DAGGER_LIB_PATH");
            if (!string.IsNullOrWhiteSpace(envOverride))
            {
                candidates.Add(envOverride.Trim());
            }
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(home))
            {
                foreach (string name in libNames)
                {
                    candidates.Add(Path.Combine(home, ".local", "lib", "ckodex-dagger", platformDir, name));
                }
            }

            foreach (string candidate in candidates)
            {
                if (System.IO.File.Exists(candidate))
                {
                    return candidate;
                }
            }

            throw new FileNotFoundException(
                $"Native libdagger library ({string.Join(", ", libNames)}) not found; searched: {string.Join(", ", candidates)}. " +
                $"Install a signed native bundle from {FeedUrl} or set DAGGER_LIB_PATH.");
        }

        public static DaggerLibrary OpenBundled(DaggerBackendKind backend = DaggerBackendKind.RustFfi) =>
            new(ResolveBundledLibraryPath(backend));

        private void EnsureNotDisposed()
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        }

        private NativeFunctionTable AcquireFunctions()
        {
            EnsureNotDisposed();
            ObjectDisposedException.ThrowIf(!Functions.TryAddRef(), this);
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
                ArgumentNullException.ThrowIfNull(options);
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
