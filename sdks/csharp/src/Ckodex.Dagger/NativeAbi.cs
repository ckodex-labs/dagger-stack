#nullable enable

using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

[assembly: InternalsVisibleTo("Ckodex.Dagger.Tests")]

namespace Ckodex.Dagger
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeDaggerBytes
    {
        public nint Data;
        public nuint Len;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeDaggerFipsInfo
    {
        public uint FipsVersion;
        public byte PostVerified;
        public int ActiveProfile;
        public nint ModuleName;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeDaggerInitOptions
    {
        public nuint StructSize;
        public ulong Flags;
        public int CryptoProfile;
        public byte RequireFipsPost;
        public byte SimulatePostFailure;
        public nint TrustedRootPath;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeDaggerClientOptions
    {
        public nuint StructSize;
        public ulong Flags;
        public nint EngineUri;
        public nint SpiffeSocketPath;
        public nint CaPemPath;
        public nint OidcJwksPath;
        public byte AllowPrivateNetworkIssuer;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeDaggerSecretOptions
    {
        public nuint StructSize;
        public ulong Flags;
        public nint ProviderUri;
        public nint CacheKey;
        public nint Plaintext;
        public nuint PlaintextLen;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeDaggerVerifyOptions
    {
        public nuint StructSize;
        public ulong Flags;
        public nint ArtifactDigestRef;
        public nint BundlePath;
        public nint TrustedRootPath;
        public byte RequireOffline;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeDaggerEvent
    {
        public ulong RequestId;
        public int Status;
        public NativeDaggerBytes Payload;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeDaggerScopeOptions
    {
        public nuint StructSize;
        public ulong Flags;
        public nint LeaseId;
        public nint ScopeUrn;
        public nint CapabilityLockSha384;
        public nint PolicyBundleSha384;
        public nint ResetEvidenceJson;
        public ulong DeadlineMs;
        public ulong EvidenceDeadlineMs;
        public ulong HeartbeatIntervalMs;
        public ulong BudgetWallMs;
        public ulong BudgetOutputBytes;
        public uint BudgetSteps;
        public uint BudgetCheckpoints;
        public uint BudgetBranches;
        public int AllowedPool;
        public int LastShutdownCause;
        public byte AllowNetwork;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeDaggerScopeDeriveOptions
    {
        public nuint StructSize;
        public ulong Flags;
        public nint ChildLeaseId;
        public nint ChildScopeUrn;
        public ulong DeadlineMs;
        public ulong EvidenceDeadlineMs;
        public ulong BudgetWallMs;
        public ulong BudgetOutputBytes;
        public uint BudgetSteps;
        public uint BudgetCheckpoints;
        public uint BudgetBranches;
        public int AllowedPool;
        public byte AllowNetwork;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeDaggerScopeShutdownOptions
    {
        public nuint StructSize;
        public ulong Flags;
        public ulong ShutdownDeadlineMs;
        public ulong SettleMs;
        public ulong CancelMs;
        public ulong AbortMs;
        public ulong FinalizeMs;
        public ulong ReleaseMs;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeDaggerScopeStatus
    {
        public int Phase;
        public int FirstCause;
        public int EffectiveCause;
        public int CancelLevel;
        public ulong DeadlineRemainingMs;
        public ulong BudgetWallMsRemaining;
        public ulong BudgetOutputBytesRemaining;
        public uint BudgetStepsRemaining;
        public uint HeartbeatMissed;
        public uint OpenChildren;
        public byte Cancelled;
    }

    public static class DaggerAbiStructSizes
    {
        public static int Bytes => Marshal.SizeOf<NativeDaggerBytes>();
        public static int FipsInfo => Marshal.SizeOf<NativeDaggerFipsInfo>();
        public static int InitOptions => Marshal.SizeOf<NativeDaggerInitOptions>();
        public static int ClientOptions => Marshal.SizeOf<NativeDaggerClientOptions>();
        public static int SecretOptions => Marshal.SizeOf<NativeDaggerSecretOptions>();
        public static int VerifyOptions => Marshal.SizeOf<NativeDaggerVerifyOptions>();
        public static int Event => Marshal.SizeOf<NativeDaggerEvent>();
        public static int ScopeOptions => Marshal.SizeOf<NativeDaggerScopeOptions>();
        public static int ScopeDeriveOptions => Marshal.SizeOf<NativeDaggerScopeDeriveOptions>();
        public static int ScopeShutdownOptions => Marshal.SizeOf<NativeDaggerScopeShutdownOptions>();
        public static int ScopeStatus => Marshal.SizeOf<NativeDaggerScopeStatus>();
    }

    internal sealed unsafe class Utf8NativeString : IDisposable
    {
        private nint _ptr;
        private int _byteCount;
        private bool _sensitive;

        public nint Pointer => _ptr;

        private Utf8NativeString(nint ptr, int byteCount, bool sensitive)
        {
            _ptr = ptr;
            _byteCount = byteCount;
            _sensitive = sensitive;
        }

        public static Utf8NativeString CreateOptional(string? value, bool sensitive = false)
        {
            if (value is null)
            {
                return new Utf8NativeString(0, 0, sensitive);
            }
            return CreateRequired(value, sensitive);
        }

        public static Utf8NativeString CreateRequired(string value, bool sensitive = false)
        {
            if (value.Contains('\0', StringComparison.Ordinal))
            {
                throw new ArgumentException("Embedded NUL byte rejected at C ABI boundary.", nameof(value));
            }
            int len = Encoding.UTF8.GetByteCount(value);
            nuint allocBytes = checked((nuint)len + 1);
            nint ptr = (nint)NativeMemory.Alloc(allocBytes);
            try
            {
                var span = new Span<byte>((void*)ptr, len + 1);
                Encoding.UTF8.GetBytes(value, span.Slice(0, len));
                span[len] = 0;
                return new Utf8NativeString(ptr, len + 1, sensitive);
            }
            catch
            {
                if (sensitive)
                {
                    CryptographicOperations.ZeroMemory(new Span<byte>((void*)ptr, len + 1));
                }
                NativeMemory.Free((void*)ptr);
                throw;
            }
        }

        public void Dispose()
        {
            nint p = Interlocked.Exchange(ref _ptr, 0);
            if (p != 0)
            {
                if (_sensitive && _byteCount > 0)
                {
                    CryptographicOperations.ZeroMemory(new Span<byte>((void*)p, _byteCount));
                }
                NativeMemory.Free((void*)p);
                _byteCount = 0;
            }
        }
    }

    internal sealed unsafe class NativeFunctionTable
    {
        private nint _dlHandle;
        private int _refCount = 1;

        public readonly delegate* unmanaged[Cdecl]<uint> AbiVersion;
        public readonly delegate* unmanaged[Cdecl]<NativeDaggerInitOptions*, nint*, int> Init;
        public readonly delegate* unmanaged[Cdecl]<NativeDaggerFipsInfo*, nint*, int> FipsStatus;
        public readonly delegate* unmanaged[Cdecl]<NativeDaggerClientOptions*, nint*, nint*, int> ClientOpen;
        public readonly delegate* unmanaged[Cdecl]<nint, void> ClientClose;
        public readonly delegate* unmanaged[Cdecl]<nint, int> ClientPollFd;
        public readonly delegate* unmanaged[Cdecl]<nint, nint> ClientWaitHandle;
        public readonly delegate* unmanaged[Cdecl]<nint, NativeDaggerEvent*, nuint, nuint*, nint*, int> ClientDrainEvents;
        public readonly delegate* unmanaged[Cdecl]<nint, NativeDaggerSecretOptions*, nint*, nint*, int> ClientSetSecret;
        public readonly delegate* unmanaged[Cdecl]<nint*, nint*, int> QueryBuilderNew;
        public readonly delegate* unmanaged[Cdecl]<nint, nint, nint*, int> QueryBuilderSelect;
        public readonly delegate* unmanaged[Cdecl]<nint, nint, nint, nint*, int> QueryBuilderArgStr;
        public readonly delegate* unmanaged[Cdecl]<nint, NativeDaggerBytes*, nint*, int> QueryBuilderBuild;
        public readonly delegate* unmanaged[Cdecl]<nint, void> QueryBuilderFree;
        public readonly delegate* unmanaged[Cdecl]<nint, byte*, nuint, nint, NativeDaggerBytes*, nint*, int> ExecuteGraphQl;
        public readonly delegate* unmanaged[Cdecl]<
            nint,
            byte*,
            nuint,
            nint,
            delegate* unmanaged[Cdecl]<nint, int, NativeDaggerBytes, nint, void>,
            delegate* unmanaged[Cdecl]<nint, byte*, nuint, void>,
            nint,
            nint*,
            int> EvalAsync;
        public readonly delegate* unmanaged[Cdecl]<nint, byte*, nuint, nint, ulong*, nint*, int> EvalSubmit;
        public readonly delegate* unmanaged[Cdecl]<nint*, nint*, int> CancelTokenNew;
        public readonly delegate* unmanaged[Cdecl]<nint, void> CancelTokenCancel;
        public readonly delegate* unmanaged[Cdecl]<nint, void> CancelTokenFree;
        public readonly delegate* unmanaged[Cdecl]<nint, NativeDaggerVerifyOptions*, nint*, int> VerifyArtifact;
        public readonly delegate* unmanaged[Cdecl]<NativeDaggerScopeOptions*, nint*, NativeDaggerBytes*, nint*, int> ScopeBoot;
        public readonly delegate* unmanaged[Cdecl]<nint, NativeDaggerScopeDeriveOptions*, nint*, nint*, int> ScopeDerive;
        public readonly delegate* unmanaged[Cdecl]<nint, int, int, nint, nint*, int> ScopeCancel;
        public readonly delegate* unmanaged[Cdecl]<nint, byte, byte, nint*, int> ScopeHeartbeat;
        public readonly delegate* unmanaged[Cdecl]<nint, NativeDaggerScopeStatus*, nint*, int> ScopeStatus;
        public readonly delegate* unmanaged[Cdecl]<nint, NativeDaggerBytes*, nint*, int> ScopeExportObservability;
        public readonly delegate* unmanaged[Cdecl]<nint, nint, byte*, nuint, NativeDaggerBytes*, NativeDaggerBytes*, nint*, int> ExecuteGraphQlScoped;
        public readonly delegate* unmanaged[Cdecl]<nint, NativeDaggerScopeShutdownOptions*, NativeDaggerBytes*, nint*, int> ScopeShutdown;
        public readonly delegate* unmanaged[Cdecl]<nint, void> ScopeFree;
        public readonly delegate* unmanaged[Cdecl]<nint, void> HandleRelease;
        public readonly delegate* unmanaged[Cdecl]<NativeDaggerBytes*, void> BytesFree;
        public readonly delegate* unmanaged[Cdecl]<nint, nint> ErrorMessage;
        public readonly delegate* unmanaged[Cdecl]<nint, void> ErrorFree;

        public NativeFunctionTable(string libraryPath)
        {
            if (string.IsNullOrWhiteSpace(libraryPath))
            {
                throw new ArgumentException("Library path must not be empty.", nameof(libraryPath));
            }
            nint handle = NativeLibrary.Load(libraryPath);
            _dlHandle = handle;
            try
            {
                AbiVersion = (delegate* unmanaged[Cdecl]<uint>)NativeLibrary.GetExport(handle, "dagger_abi_version");
                Init = (delegate* unmanaged[Cdecl]<NativeDaggerInitOptions*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_init");
                FipsStatus = (delegate* unmanaged[Cdecl]<NativeDaggerFipsInfo*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_fips_status");
                ClientOpen = (delegate* unmanaged[Cdecl]<NativeDaggerClientOptions*, nint*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_client_open");
                ClientClose = (delegate* unmanaged[Cdecl]<nint, void>)NativeLibrary.GetExport(handle, "dagger_client_close");
                ClientPollFd = (delegate* unmanaged[Cdecl]<nint, int>)NativeLibrary.GetExport(handle, "dagger_client_poll_fd");
                ClientWaitHandle = (delegate* unmanaged[Cdecl]<nint, nint>)NativeLibrary.GetExport(handle, "dagger_client_wait_handle");
                ClientDrainEvents = (delegate* unmanaged[Cdecl]<nint, NativeDaggerEvent*, nuint, nuint*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_client_drain_events");
                ClientSetSecret = (delegate* unmanaged[Cdecl]<nint, NativeDaggerSecretOptions*, nint*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_client_set_secret");
                QueryBuilderNew = (delegate* unmanaged[Cdecl]<nint*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_query_builder_new");
                QueryBuilderSelect = (delegate* unmanaged[Cdecl]<nint, nint, nint*, int>)NativeLibrary.GetExport(handle, "dagger_query_builder_select");
                QueryBuilderArgStr = (delegate* unmanaged[Cdecl]<nint, nint, nint, nint*, int>)NativeLibrary.GetExport(handle, "dagger_query_builder_arg_str");
                QueryBuilderBuild = (delegate* unmanaged[Cdecl]<nint, NativeDaggerBytes*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_query_builder_build");
                QueryBuilderFree = (delegate* unmanaged[Cdecl]<nint, void>)NativeLibrary.GetExport(handle, "dagger_query_builder_free");
                ExecuteGraphQl = (delegate* unmanaged[Cdecl]<nint, byte*, nuint, nint, NativeDaggerBytes*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_execute_graphql");
                EvalAsync = (delegate* unmanaged[Cdecl]<
                    nint,
                    byte*,
                    nuint,
                    nint,
                    delegate* unmanaged[Cdecl]<nint, int, NativeDaggerBytes, nint, void>,
                    delegate* unmanaged[Cdecl]<nint, byte*, nuint, void>,
                    nint,
                    nint*,
                    int>)NativeLibrary.GetExport(handle, "dagger_eval_async");
                EvalSubmit = (delegate* unmanaged[Cdecl]<nint, byte*, nuint, nint, ulong*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_eval_submit");
                CancelTokenNew = (delegate* unmanaged[Cdecl]<nint*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_cancel_token_new");
                CancelTokenCancel = (delegate* unmanaged[Cdecl]<nint, void>)NativeLibrary.GetExport(handle, "dagger_cancel_token_cancel");
                CancelTokenFree = (delegate* unmanaged[Cdecl]<nint, void>)NativeLibrary.GetExport(handle, "dagger_cancel_token_free");
                VerifyArtifact = (delegate* unmanaged[Cdecl]<nint, NativeDaggerVerifyOptions*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_verify_artifact");
                ScopeBoot = (delegate* unmanaged[Cdecl]<NativeDaggerScopeOptions*, nint*, NativeDaggerBytes*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_scope_boot");
                ScopeDerive = (delegate* unmanaged[Cdecl]<nint, NativeDaggerScopeDeriveOptions*, nint*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_scope_derive");
                ScopeCancel = (delegate* unmanaged[Cdecl]<nint, int, int, nint, nint*, int>)NativeLibrary.GetExport(handle, "dagger_scope_cancel");
                ScopeHeartbeat = (delegate* unmanaged[Cdecl]<nint, byte, byte, nint*, int>)NativeLibrary.GetExport(handle, "dagger_scope_heartbeat");
                ScopeStatus = (delegate* unmanaged[Cdecl]<nint, NativeDaggerScopeStatus*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_scope_status");
                ScopeExportObservability = (delegate* unmanaged[Cdecl]<nint, NativeDaggerBytes*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_scope_export_observability");
                ExecuteGraphQlScoped = (delegate* unmanaged[Cdecl]<nint, nint, byte*, nuint, NativeDaggerBytes*, NativeDaggerBytes*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_execute_graphql_scoped");
                ScopeShutdown = (delegate* unmanaged[Cdecl]<nint, NativeDaggerScopeShutdownOptions*, NativeDaggerBytes*, nint*, int>)NativeLibrary.GetExport(handle, "dagger_scope_shutdown");
                ScopeFree = (delegate* unmanaged[Cdecl]<nint, void>)NativeLibrary.GetExport(handle, "dagger_scope_free");
                HandleRelease = (delegate* unmanaged[Cdecl]<nint, void>)NativeLibrary.GetExport(handle, "dagger_handle_release");
                BytesFree = (delegate* unmanaged[Cdecl]<NativeDaggerBytes*, void>)NativeLibrary.GetExport(handle, "dagger_bytes_free");
                ErrorMessage = (delegate* unmanaged[Cdecl]<nint, nint>)NativeLibrary.GetExport(handle, "dagger_error_message");
                ErrorFree = (delegate* unmanaged[Cdecl]<nint, void>)NativeLibrary.GetExport(handle, "dagger_error_free");
            }
            catch
            {
                _dlHandle = 0;
                NativeLibrary.Free(handle);
                throw;
            }
        }

        public void AddRef() => Interlocked.Increment(ref _refCount);

        public bool TryAddRef()
        {
            while (true)
            {
                int current = Volatile.Read(ref _refCount);
                if (current <= 0)
                {
                    return false;
                }
                if (Interlocked.CompareExchange(ref _refCount, current + 1, current) == current)
                {
                    return true;
                }
            }
        }

        public void ReleaseRef()
        {
            if (Interlocked.Decrement(ref _refCount) == 0)
            {
                nint h = Interlocked.Exchange(ref _dlHandle, 0);
                if (h != 0)
                {
                    NativeLibrary.Free(h);
                }
            }
        }

        public void FreeBytes(ref NativeDaggerBytes bytes)
        {
            try
            {
                if (bytes.Data != 0)
                {
                    fixed (NativeDaggerBytes* bp = &bytes)
                    {
                        BytesFree(bp);
                    }
                }
            }
            finally
            {
                bytes.Data = 0;
                bytes.Len = 0;
            }
        }

        public string TakeAndFreeBytes(ref NativeDaggerBytes bytes)
        {
            try
            {
                if (bytes.Data == 0 || bytes.Len == 0)
                {
                    return string.Empty;
                }
                int len = checked((int)bytes.Len);
                return Encoding.UTF8.GetString((byte*)bytes.Data, len);
            }
            finally
            {
                FreeBytes(ref bytes);
            }
        }

        public void FreeError(ref nint errPtr)
        {
            nint p = errPtr;
            errPtr = 0;
            if (p != 0)
            {
                ErrorFree(p);
            }
        }

        public void CheckStatus(int statusCode, nint errPtr, string? receiptJson = null)
        {
            try
            {
                if (statusCode != (int)DaggerStatus.Ok)
                {
                    string message = $"dagger C ABI error code {statusCode}";
                    if (errPtr != 0)
                    {
                        nint msgPtr = ErrorMessage(errPtr);
                        if (msgPtr != 0)
                        {
                            message = Marshal.PtrToStringUTF8(msgPtr) ?? message;
                        }
                    }
                    throw new DaggerException((DaggerStatus)statusCode, message, receiptJson);
                }
            }
            finally
            {
                if (errPtr != 0)
                {
                    ErrorFree(errPtr);
                }
            }
        }

        public static string DefaultLibraryPath(DaggerBackendKind backend, string repoRoot)
        {
            if (OperatingSystem.IsWindows())
            {
                return backend switch
                {
                    DaggerBackendKind.RustFfi => Path.Combine(repoRoot, "artifacts", "windows-x86_64", "libdagger_ffi.dll"),
                    DaggerBackendKind.ZigCabi => Path.Combine(repoRoot, "client-core", "zig", "libdagger-zig", "zig-out", "bin", "dagger_zig.dll"),
                    _ => throw new ArgumentOutOfRangeException(nameof(backend)),
                };
            }

            string ext = OperatingSystem.IsMacOS() ? "dylib" : "so";
            return backend switch
            {
                DaggerBackendKind.RustFfi => Path.Combine(repoRoot, "client-core", "rust", "target-cabi", "debug", $"liblibdagger_ffi.{ext}"),
                DaggerBackendKind.ZigCabi => Path.Combine(repoRoot, "client-core", "zig", "libdagger-zig", "zig-out", "lib", $"libdagger_zig.{ext}"),
                _ => throw new ArgumentOutOfRangeException(nameof(backend)),
            };
        }
    }
}
