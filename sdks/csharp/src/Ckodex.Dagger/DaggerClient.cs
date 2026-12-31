#nullable enable

using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Ckodex.Dagger
{
    public sealed unsafe class DaggerCancelToken : IDisposable
    {
        private readonly NativeFunctionTable _fn;
        internal NativeFunctionTable Functions => _fn;
        internal readonly DaggerCancelTokenSafeHandle Handle;
        private int _disposed;

        internal DaggerCancelToken(NativeFunctionTable fn, DaggerCancelTokenSafeHandle handle)
        {
            _fn = fn;
            Handle = handle;
        }

        internal void EnsureNotDisposed()
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        }

        public void Cancel()
        {
            EnsureNotDisposed();
            bool added = false;
            try
            {
                Handle.DangerousAddRef(ref added);
                _fn.CancelTokenCancel(Handle.DangerousGetHandle());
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

    public sealed unsafe class DaggerSecretHandle : IDisposable
    {
        private readonly DaggerSecretSafeHandle _handle;
        private int _disposed;

        internal DaggerSecretHandle(DaggerSecretSafeHandle handle)
        {
            _handle = handle;
        }

        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _handle.Dispose();
            }
        }
    }

    public sealed unsafe class DaggerQueryBuilder : IDisposable
    {
        private readonly NativeFunctionTable _fn;
        private readonly DaggerQueryBuilderSafeHandle _handle;
        private int _disposed;

        internal DaggerQueryBuilder(NativeFunctionTable fn, DaggerQueryBuilderSafeHandle handle)
        {
            _fn = fn;
            _handle = handle;
        }

        private void EnsureNotDisposed()
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        }

        public DaggerQueryBuilder Select(string fieldName)
        {
            EnsureNotDisposed();
            using var fieldStr = Utf8NativeString.CreateRequired(fieldName);
            bool added = false;
            try
            {
                _handle.DangerousAddRef(ref added);
                nint errPtr = 0;
                int st = _fn.QueryBuilderSelect(_handle.DangerousGetHandle(), fieldStr.Pointer, &errPtr);
                _fn.CheckStatus(st, errPtr);
                return this;
            }
            finally
            {
                if (added) _handle.DangerousRelease();
            }
        }

        public DaggerQueryBuilder Arg(string name, string value)
        {
            EnsureNotDisposed();
            using var keyStr = Utf8NativeString.CreateRequired(name);
            using var valStr = Utf8NativeString.CreateRequired(value);
            bool added = false;
            try
            {
                _handle.DangerousAddRef(ref added);
                nint errPtr = 0;
                int st = _fn.QueryBuilderArgStr(_handle.DangerousGetHandle(), keyStr.Pointer, valStr.Pointer, &errPtr);
                _fn.CheckStatus(st, errPtr);
                return this;
            }
            finally
            {
                if (added) _handle.DangerousRelease();
            }
        }

        public string Build()
        {
            EnsureNotDisposed();
            bool added = false;
            try
            {
                _handle.DangerousAddRef(ref added);
                NativeDaggerBytes gql = default;
                nint errPtr = 0;
                int st = _fn.QueryBuilderBuild(_handle.DangerousGetHandle(), &gql, &errPtr);
                string built;
                try
                {
                    built = _fn.TakeAndFreeBytes(ref gql);
                }
                catch
                {
                    _fn.FreeError(ref errPtr);
                    throw;
                }
                _fn.CheckStatus(st, errPtr);
                return built;
            }
            finally
            {
                if (added) _handle.DangerousRelease();
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _handle.Dispose();
            }
        }
    }

    internal sealed class EvalAsyncCallbackState
    {
        public readonly NativeFunctionTable Fn;
        public readonly TaskCompletionSource<string> Tcs;
        public readonly Action<string>? OnLog;

        public EvalAsyncCallbackState(NativeFunctionTable fn, Action<string>? onLog)
        {
            Fn = fn;
            OnLog = onLog;
            Tcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    public sealed unsafe class DaggerClient : IDisposable
    {
        private readonly NativeFunctionTable _fn;
        private readonly DaggerClientSafeHandle _handle;
        private int _disposed;

        internal DaggerClient(NativeFunctionTable fn, DaggerClientSafeHandle handle)
        {
            _fn = fn;
            _handle = handle;
        }

        private void EnsureNotDisposed()
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        }

        public int PollFd
        {
            get
            {
                EnsureNotDisposed();
                bool added = false;
                try
                {
                    _handle.DangerousAddRef(ref added);
                    return _fn.ClientPollFd(_handle.DangerousGetHandle());
                }
                finally
                {
                    if (added) _handle.DangerousRelease();
                }
            }
        }

        public nint WaitHandle
        {
            get
            {
                EnsureNotDisposed();
                bool added = false;
                try
                {
                    _handle.DangerousAddRef(ref added);
                    return _fn.ClientWaitHandle(_handle.DangerousGetHandle());
                }
                finally
                {
                    if (added) _handle.DangerousRelease();
                }
            }
        }

        private void EnsureSameLibrary(DaggerCancelToken cancelToken)
        {
            if (!ReferenceEquals(cancelToken.Functions, _fn))
            {
                throw new ArgumentException("cancelToken belongs to a different LibDagger instance", nameof(cancelToken));
            }
        }

        private void EnsureSameLibrary(DaggerScope scope)
        {
            if (!ReferenceEquals(scope.Functions, _fn))
            {
                throw new ArgumentException("scope belongs to a different libdagger instance", nameof(scope));
            }
        }

        public ulong EvalSubmit(string query, DaggerCancelToken? cancelToken = null)
        {
            EnsureNotDisposed();
            byte[] qBytes = Encoding.UTF8.GetBytes(query);
            bool cliAdded = false;
            bool tokAdded = false;
            try
            {
                _handle.DangerousAddRef(ref cliAdded);
                nint tokPtr = 0;
                if (cancelToken is not null)
                {
                    cancelToken.EnsureNotDisposed();
                    EnsureSameLibrary(cancelToken);
                    cancelToken.Handle.DangerousAddRef(ref tokAdded);
                    tokPtr = cancelToken.Handle.DangerousGetHandle();
                }
                ulong requestId = 0;
                nint errPtr = 0;
                int st;
                fixed (byte* qPtr = qBytes)
                {
                    st = _fn.EvalSubmit(
                        _handle.DangerousGetHandle(),
                        qPtr,
                        (nuint)qBytes.Length,
                        tokPtr,
                        &requestId,
                        &errPtr);
                }
                _fn.CheckStatus(st, errPtr);
                return requestId;
            }
            finally
            {
                if (tokAdded && cancelToken is not null) cancelToken.Handle.DangerousRelease();
                if (cliAdded) _handle.DangerousRelease();
            }
        }

        public string ExecuteGraphQl(string query, DaggerCancelToken? cancelToken = null)
        {
            EnsureNotDisposed();
            byte[] qBytes = Encoding.UTF8.GetBytes(query);
            bool cliAdded = false;
            bool tokAdded = false;
            try
            {
                _handle.DangerousAddRef(ref cliAdded);
                nint tokPtr = 0;
                if (cancelToken is not null)
                {
                    cancelToken.EnsureNotDisposed();
                    EnsureSameLibrary(cancelToken);
                    cancelToken.Handle.DangerousAddRef(ref tokAdded);
                    tokPtr = cancelToken.Handle.DangerousGetHandle();
                }
                NativeDaggerBytes resp = default;
                nint errPtr = 0;
                int st;
                fixed (byte* qPtr = qBytes)
                {
                    st = _fn.ExecuteGraphQl(
                        _handle.DangerousGetHandle(),
                        qPtr,
                        (nuint)qBytes.Length,
                        tokPtr,
                        &resp,
                        &errPtr);
                }
                string body;
                try
                {
                    body = _fn.TakeAndFreeBytes(ref resp);
                }
                catch
                {
                    _fn.FreeError(ref errPtr);
                    throw;
                }
                _fn.CheckStatus(st, errPtr);
                return body;
            }
            finally
            {
                if (tokAdded && cancelToken is not null) cancelToken.Handle.DangerousRelease();
                if (cliAdded) _handle.DangerousRelease();
            }
        }

        [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
        private static void EvalCompleteTrampoline(nint userdata, int status, NativeDaggerBytes result, nint err)
        {
            if (userdata == 0) return;
            EvalAsyncCallbackState? capturedState = null;
            try
            {
                var gch = GCHandle.FromIntPtr(userdata);
                if (gch.Target is not EvalAsyncCallbackState state) return;
                capturedState = state;
                if (status == (int)DaggerStatus.Ok)
                {
                    string payload = (result.Data != 0 && result.Len > 0)
                        ? Encoding.UTF8.GetString((byte*)result.Data, checked((int)result.Len))
                        : string.Empty;
                    state.Tcs.TrySetResult(payload);
                }
                else
                {
                    string msg = $"async eval failed (code={status})";
                    if (err != 0)
                    {
                        nint mp = state.Fn.ErrorMessage(err);
                        if (mp != 0) msg = Marshal.PtrToStringUTF8(mp) ?? msg;
                    }
                    state.Tcs.TrySetException(new DaggerException((DaggerStatus)status, msg));
                }
            }
            catch (Exception ex)
            {
                // Never allow managed exceptions to unwind across the C11 FFI boundary.
                try { capturedState?.Tcs.TrySetException(ex); } catch { }
            }
        }

        [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
        private static void EvalLogTrampoline(nint userdata, byte* line, nuint lineLen)
        {
            if (userdata == 0 || line is null || lineLen == 0) return;
            try
            {
                var gch = GCHandle.FromIntPtr(userdata);
                if (gch.Target is not EvalAsyncCallbackState state || state.OnLog is null) return;
                string text = Encoding.UTF8.GetString(line, checked((int)lineLen));
                state.OnLog(text);
            }
            catch
            {
                // Never allow user log callbacks to unwind across the C11 FFI boundary.
            }
        }

        private void InvokeEvalAsyncSync(
            byte[] qBytes,
            DaggerCancelToken cancelTok,
            EvalAsyncCallbackState state)
        {
            GCHandle gch = GCHandle.Alloc(state);
            bool cliAdded = false;
            bool tokAdded = false;
            try
            {
                _handle.DangerousAddRef(ref cliAdded);
                cancelTok.Handle.DangerousAddRef(ref tokAdded);
                nint errPtr = 0;
                int st;
                fixed (byte* qPtr = qBytes)
                {
                    st = _fn.EvalAsync(
                        _handle.DangerousGetHandle(),
                        qPtr,
                        (nuint)qBytes.Length,
                        cancelTok.Handle.DangerousGetHandle(),
                        &EvalCompleteTrampoline,
                        &EvalLogTrampoline,
                        GCHandle.ToIntPtr(gch),
                        &errPtr);
                }
                _fn.CheckStatus(st, errPtr);
                state.Tcs.TrySetResult(string.Empty);
            }
            catch (Exception ex)
            {
                state.Tcs.TrySetException(ex);
            }
            finally
            {
                if (tokAdded) cancelTok.Handle.DangerousRelease();
                if (cliAdded) _handle.DangerousRelease();
                if (gch.IsAllocated) gch.Free();
            }
        }

        public Task<string> EvalAsync(
            string query,
            CancellationToken cancellationToken = default) =>
            EvalAsync(query, onLog: null, cancellationToken);

        public Task<string> EvalAsync(
            string query,
            Action<string>? onLog,
            CancellationToken cancellationToken = default)
        {
            EnsureNotDisposed();
            byte[] qBytes = Encoding.UTF8.GetBytes(query);

            bool cliAdded = false;
            bool fnAdded = false;
            DaggerCancelToken cancelTok;
            try
            {
                _handle.DangerousAddRef(ref cliAdded);
                ObjectDisposedException.ThrowIf(!_fn.TryAddRef(), this);
                fnAdded = true;
                nint tokRaw = 0;
                nint tokErr = 0;
                int tokSt = _fn.CancelTokenNew(&tokRaw, &tokErr);
                try
                {
                    _fn.CheckStatus(tokSt, tokErr);
                    if (tokRaw == 0)
                    {
                        throw new DaggerException(DaggerStatus.ErrInternal, "dagger_cancel_token_new returned null handle");
                    }
                    cancelTok = new DaggerCancelToken(_fn, new DaggerCancelTokenSafeHandle(_fn, tokRaw));
                    tokRaw = 0;
                }
                finally
                {
                    if (tokRaw != 0) _fn.CancelTokenFree(tokRaw);
                }
            }
            finally
            {
                if (fnAdded) _fn.ReleaseRef();
                if (cliAdded) _handle.DangerousRelease();
            }

            CancellationTokenRegistration reg = default;
            try
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    cancelTok.Cancel();
                }

                reg = cancellationToken.Register(() =>
                {
                    try
                    {
                        cancelTok.Cancel();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                });

                var state = new EvalAsyncCallbackState(_fn, onLog);
                return Task.Run(() =>
                {
                    try
                    {
                        InvokeEvalAsyncSync(qBytes, cancelTok, state);
                    }
                    finally
                    {
                        reg.Dispose();
                        cancelTok.Dispose();
                    }
                    return state.Tcs.Task;
                });
            }
            catch
            {
                reg.Dispose();
                cancelTok.Dispose();
                throw;
            }
        }

        public IReadOnlyList<DaggerEvent> DrainEvents(int maxEvents = 16)
        {
            EnsureNotDisposed();
            if (maxEvents <= 0)
            {
                return Array.Empty<DaggerEvent>();
            }
            var buffer = new NativeDaggerEvent[maxEvents];
            nuint count = 0;
            int drained = 0;
            int freedUpTo = 0;
            bool added = false;
            try
            {
                _handle.DangerousAddRef(ref added);
                nint errPtr = 0;
                int st;
                fixed (NativeDaggerEvent* bufPtr = buffer)
                {
                    st = _fn.ClientDrainEvents(
                        _handle.DangerousGetHandle(),
                        bufPtr,
                        (nuint)maxEvents,
                        &count,
                        &errPtr);
                }
                if (count > (nuint)maxEvents)
                {
                    _fn.FreeError(ref errPtr);
                    throw new DaggerException(
                        DaggerStatus.ErrInternal,
                        $"dagger_client_drain_events returned count {count} > maxEvents {maxEvents}");
                }
                drained = checked((int)count);
                _fn.CheckStatus(st, errPtr);
                var events = new List<DaggerEvent>(drained);
                for (int i = 0; i < drained; i++)
                {
                    freedUpTo = i + 1;
                    string payload = _fn.TakeAndFreeBytes(ref buffer[i].Payload);
                    events.Add(new DaggerEvent(buffer[i].RequestId, (DaggerStatus)buffer[i].Status, payload));
                }
                return events;
            }
            finally
            {
                for (int j = freedUpTo; j < drained; j++)
                {
                    _fn.FreeBytes(ref buffer[j].Payload);
                }
                if (added) _handle.DangerousRelease();
            }
        }

        public DaggerSecretHandle SetSecret(string providerUri, ReadOnlySpan<byte> plaintext, string? cacheKey = null)
        {
            EnsureNotDisposed();
            using var uriStr = Utf8NativeString.CreateRequired(providerUri);
            using var keyStr = Utf8NativeString.CreateOptional(cacheKey);
            nint secretBuf = 0;
            bool added = false;
            try
            {
                if (plaintext.Length > 0)
                {
                    secretBuf = (nint)NativeMemory.Alloc((nuint)plaintext.Length);
                    plaintext.CopyTo(new Span<byte>((void*)secretBuf, plaintext.Length));
                }
                _handle.DangerousAddRef(ref added);
                var opts = new NativeDaggerSecretOptions
                {
                    StructSize = (nuint)DaggerAbiStructSizes.SecretOptions,
                    Flags = 0,
                    ProviderUri = uriStr.Pointer,
                    CacheKey = keyStr.Pointer,
                    Plaintext = secretBuf,
                    PlaintextLen = (nuint)plaintext.Length,
                };
                nint secPtr = 0;
                nint errPtr = 0;
                int st = _fn.ClientSetSecret(_handle.DangerousGetHandle(), &opts, &secPtr, &errPtr);
                _fn.CheckStatus(st, errPtr);
                if (secPtr == 0)
                {
                    throw new DaggerException(DaggerStatus.ErrInternal, "dagger_client_set_secret returned null handle");
                }
                return new DaggerSecretHandle(new DaggerSecretSafeHandle(_fn, secPtr));
            }
            finally
            {
                if (added) _handle.DangerousRelease();
                if (secretBuf != 0)
                {
                    CryptographicOperations.ZeroMemory(new Span<byte>((void*)secretBuf, plaintext.Length));
                    NativeMemory.Free((void*)secretBuf);
                }
            }
        }

        public void VerifyArtifact(string digestRef, string bundlePath, string trustedRootPath, bool requireOffline = true)
        {
            EnsureNotDisposed();
            using var refStr = Utf8NativeString.CreateRequired(digestRef);
            using var bundleStr = Utf8NativeString.CreateRequired(bundlePath);
            using var rootStr = Utf8NativeString.CreateRequired(trustedRootPath);
            bool added = false;
            try
            {
                _handle.DangerousAddRef(ref added);
                var opts = new NativeDaggerVerifyOptions
                {
                    StructSize = (nuint)DaggerAbiStructSizes.VerifyOptions,
                    Flags = 0,
                    ArtifactDigestRef = refStr.Pointer,
                    BundlePath = bundleStr.Pointer,
                    TrustedRootPath = rootStr.Pointer,
                    RequireOffline = requireOffline ? (byte)1 : (byte)0,
                };
                nint errPtr = 0;
                int st = _fn.VerifyArtifact(_handle.DangerousGetHandle(), &opts, &errPtr);
                _fn.CheckStatus(st, errPtr);
            }
            finally
            {
                if (added) _handle.DangerousRelease();
            }
        }

        public string ExecuteGraphQlScoped(DaggerScope scope, string query)
        {
            EnsureNotDisposed();
            ArgumentNullException.ThrowIfNull(scope);
            scope.EnsureNotDisposed();
            EnsureSameLibrary(scope);
            byte[] qBytes = Encoding.UTF8.GetBytes(query);
            bool cliAdded = false;
            bool scopeAdded = false;
            try
            {
                _handle.DangerousAddRef(ref cliAdded);
                scope.Handle.DangerousAddRef(ref scopeAdded);
                NativeDaggerBytes resp = default;
                NativeDaggerBytes cancelRcpt = default;
                nint errPtr = 0;
                int st;
                fixed (byte* qPtr = qBytes)
                {
                    st = _fn.ExecuteGraphQlScoped(
                        _handle.DangerousGetHandle(),
                        scope.Handle.DangerousGetHandle(),
                        qPtr,
                        (nuint)qBytes.Length,
                        &resp,
                        &cancelRcpt,
                        &errPtr);
                }
                string body;
                string receipt;
                try
                {
                    body = _fn.TakeAndFreeBytes(ref resp);
                    receipt = _fn.TakeAndFreeBytes(ref cancelRcpt);
                }
                catch
                {
                    _fn.FreeBytes(ref resp);
                    _fn.FreeBytes(ref cancelRcpt);
                    _fn.FreeError(ref errPtr);
                    throw;
                }
                _fn.CheckStatus(st, errPtr, string.IsNullOrEmpty(receipt) ? null : receipt);
                return body;
            }
            finally
            {
                if (scopeAdded) scope.Handle.DangerousRelease();
                if (cliAdded) _handle.DangerousRelease();
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _handle.Dispose();
            }
        }
    }
}
