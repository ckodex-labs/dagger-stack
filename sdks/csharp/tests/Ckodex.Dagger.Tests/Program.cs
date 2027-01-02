#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Ckodex.Dagger;
using SysDir = System.IO.Directory;
using SysFile = System.IO.File;

namespace Ckodex.Dagger.Tests
{
    internal sealed class LoopbackGraphQlServer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptTask;
        private readonly Func<string, (int StatusCode, string Body)> _handler;

        public int Port { get; }
        public string EndpointUri => $"http://127.0.0.1:{Port}/query";

        public LoopbackGraphQlServer(Func<string, (int StatusCode, string Body)> handler)
        {
            _handler = handler;
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptTask = Task.Run(AcceptLoopAsync);
        }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient? client = null;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                    _ = Task.Run(() => HandleClientAsync(client));
                }
                catch (OperationCanceledException)
                {
                    client?.Dispose();
                    break;
                }
                catch (ObjectDisposedException)
                {
                    client?.Dispose();
                    break;
                }
                catch
                {
                    client?.Dispose();
                }
            }
        }

        private async Task HandleClientAsync(TcpClient client)
        {
            using (client)
            {
                client.ReceiveTimeout = 5000;
                client.SendTimeout = 5000;
                using NetworkStream stream = client.GetStream();
                var headerBuf = new List<byte>(512);
                var one = new byte[1];
                int headerEnd = -1;
                while (headerBuf.Count < 65536)
                {
                    int n = await stream.ReadAsync(one.AsMemory(0, 1)).ConfigureAwait(false);
                    if (n == 0) return;
                    headerBuf.Add(one[0]);
                    int c = headerBuf.Count;
                    if (c >= 4 && headerBuf[c - 4] == '\r' && headerBuf[c - 3] == '\n'
                        && headerBuf[c - 2] == '\r' && headerBuf[c - 1] == '\n')
                    {
                        headerEnd = c;
                        break;
                    }
                }
                if (headerEnd < 0) return;

                        string headerText = Encoding.ASCII.GetString(headerBuf.ToArray());
                int contentLength = 0;
                foreach (string line in headerText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
                {
                    if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                    {
                        string v = line.Substring("Content-Length:".Length).Trim();
                        if (!int.TryParse(v, out contentLength) || contentLength < 0)
                        {
                            contentLength = 0;
                        }
                    }
                }

                byte[] bodyBytes = contentLength > 0 ? new byte[contentLength] : Array.Empty<byte>();
                int read = 0;
                while (read < contentLength)
                {
                    int n = await stream.ReadAsync(bodyBytes.AsMemory(read, contentLength - read)).ConfigureAwait(false);
                    if (n == 0) break;
                    read += n;
                }

                string reqBody = Encoding.UTF8.GetString(bodyBytes, 0, read);
                (int statusCode, string respBody) = _handler(reqBody);
                byte[] respBytes = Encoding.UTF8.GetBytes(respBody);
                string reason = statusCode == 200 ? "OK" : "Internal Server Error";
                string respHeader =
                    $"HTTP/1.1 {statusCode} {reason}\r\n" +
                    "Content-Type: application/json\r\n" +
                    $"Content-Length: {respBytes.Length}\r\n" +
                    "Connection: close\r\n\r\n";
                byte[] respHeaderBytes = Encoding.ASCII.GetBytes(respHeader);
                await stream.WriteAsync(respHeaderBytes).ConfigureAwait(false);
                await stream.WriteAsync(respBytes).ConfigureAwait(false);
                await stream.FlushAsync().ConfigureAwait(false);
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
            try
            {
                _acceptTask.Wait(TimeSpan.FromSeconds(2));
            }
            catch
            {
            }
            _cts.Dispose();
        }
    }

    internal static unsafe class Program
    {
        private static readonly string[] EchoHiArgs = { "echo", "hi" };
        private static readonly string[] InvalidSecretUris = { "", "bare-secret", "http://evil.local/secret", "ftp://x/y" };
        private static readonly string[] InvalidSessionPorts = { "", " ", "0", "65536", "-1", "+80", "not-a-port", "8080/query" };
        private static readonly string[] InvalidCachePaths = { "", "relative/cache", "/cache/../secret", "/cache/\0evil", "/cache/\nline" };
        private static readonly string[] SecretSchemes =
        {
            "env://MY_TOKEN",
            "file:///run/secrets/key",
            "cmd://cat /dev/null",
            "vault://secret/data/ci",
            "op://vault/item/field",
            "doppler://proj/cfg/KEY",
            "aws+sm://arn/secret",
            "aws+ps:///param/key",
            "gcp://projects/p/secrets/s",
            "libsecret://service/key",
            "llmconfig://default",
        };
        private static int _passed;
        private static int _failed;

        private static string FindRepoRoot()
        {
            string? dir = AppContext.BaseDirectory;
            while (!string.IsNullOrEmpty(dir))
            {
                if (SysFile.Exists(Path.Combine(dir, "specs", "abi", "dagger.h")) &&
                    SysFile.Exists(Path.Combine(dir, "Makefile")))
                {
                    return dir;
                }
                dir = SysDir.GetParent(dir)?.FullName;
            }
            string cwd = SysDir.GetCurrentDirectory();
            if (SysFile.Exists(Path.Combine(cwd, "specs", "abi", "dagger.h")))
            {
                return cwd;
            }
            throw new InvalidOperationException("Unable to locate dagger-stack repository root.");
        }

        private static void Assert(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException($"ASSERTION FAILED: {message}");
            }
        }

        private static void AssertEqual<T>(T actual, T expected, string label)
        {
            if (!EqualityComparer<T>.Default.Equals(actual, expected))
            {
                throw new InvalidOperationException($"ASSERTION FAILED ({label}): expected '{expected}', got '{actual}'");
            }
        }

        private static DaggerException AssertThrowsDagger(Action action, string label, params DaggerStatus[] allowed)
        {
            try
            {
                action();
            }
            catch (DaggerException ex)
            {
                if (allowed.Length > 0 && !allowed.Contains(ex.Status))
                {
                    throw new InvalidOperationException(
                        $"ASSERTION FAILED ({label}): expected status [{string.Join(", ", allowed)}], got {ex.Status} ({ex.Message})");
                }
                return ex;
            }
            throw new InvalidOperationException($"ASSERTION FAILED ({label}): expected DaggerException, none thrown");
        }

        private static void RunTest(string backend, string name, Action body)
        {
            try
            {
                body();
                _passed++;
                Console.WriteLine($"  PASS [{backend}] {name}");
            }
            catch (Exception ex)
            {
                _failed++;
                Console.Error.WriteLine($"  FAIL [{backend}] {name}: {ex.Message}");
            }
        }

        private static void RunSuiteForBackend(
            string repoRoot,
            DaggerBackendKind backend,
            string? libPathOverride = null,
            bool requireLiveFips = false)
        {
            string bname = backend == DaggerBackendKind.RustFfi ? "rust-ffi" : "zig-cabi";
            string libPath = string.IsNullOrWhiteSpace(libPathOverride)
                ? NativeFunctionTable.DefaultLibraryPath(backend, repoRoot)
                : libPathOverride;
            if (!SysFile.Exists(libPath))
            {
                throw new FileNotFoundException($"Missing shared library for {bname}: {libPath}");
            }

            Console.WriteLine($"=== C# Universal C ABI Suite: {bname} ({Path.GetFileName(libPath)}) ===");
            using var lib = new DaggerLibrary(libPath);

            // 1. ABI version & exact struct sizes matching specs/abi/dagger.h
            RunTest(bname, "resolve_bundled_library_path_positive_and_negative", () =>
            {
                string? prevLib = Environment.GetEnvironmentVariable("DAGGER_LIB_PATH");
                string? prevHome = Environment.GetEnvironmentVariable("HOME");
                string tmpDir = Path.Combine(Path.GetTempPath(), $"ckx-cs-bundle-{Guid.NewGuid():N}");
                SysDir.CreateDirectory(tmpDir);
                try
                {
                    string fakeLib = Path.Combine(tmpDir, "liblibdagger_ffi.dylib");
                    SysFile.WriteAllBytes(fakeLib, Array.Empty<byte>());
                    Environment.SetEnvironmentVariable("DAGGER_LIB_PATH", fakeLib);
                    Environment.SetEnvironmentVariable("HOME", tmpDir);
                    AssertEqual(DaggerLibrary.ResolveBundledLibraryPath(DaggerBackendKind.RustFfi), fakeLib, "DAGGER_LIB_PATH override");

                    Environment.SetEnvironmentVariable("DAGGER_LIB_PATH", null);
                    bool threw = false;
                    try
                    {
                        _ = DaggerLibrary.ResolveBundledLibraryPath(DaggerBackendKind.RustFfi);
                    }
                    catch (FileNotFoundException ex)
                    {
                        threw = ex.Message.Contains("https://ckodex-labs.github.io/dagger-stack/", StringComparison.Ordinal);
                    }
                    Assert(threw, "ResolveBundledLibraryPath must fail closed with feed URL hint when missing");
                }
                finally
                {
                    Environment.SetEnvironmentVariable("DAGGER_LIB_PATH", prevLib);
                    Environment.SetEnvironmentVariable("HOME", prevHome);
                    SysDir.Delete(tmpDir, recursive: true);
                }
            });

            RunTest(bname, "abi_version_and_struct_sizes", () =>
            {
                AssertEqual(lib.AbiVersion(), DaggerConstants.ExpectedAbiVersion, "abi_version");
                AssertEqual(DaggerAbiStructSizes.Bytes, 16, "dagger_bytes_t");
                AssertEqual(DaggerAbiStructSizes.FipsInfo, 24, "dagger_fips_info_t");
                AssertEqual(DaggerAbiStructSizes.InitOptions, 32, "dagger_init_options_t");
                AssertEqual(DaggerAbiStructSizes.ClientOptions, 56, "dagger_client_options_t");
                AssertEqual(DaggerAbiStructSizes.SecretOptions, 48, "dagger_secret_options_t");
                AssertEqual(DaggerAbiStructSizes.VerifyOptions, 48, "dagger_verify_options_t");
                AssertEqual(DaggerAbiStructSizes.Event, 32, "dagger_event_t");
                AssertEqual(DaggerAbiStructSizes.ScopeOptions, 120, "dagger_scope_options_t");
                AssertEqual(DaggerAbiStructSizes.ScopeDeriveOptions, 88, "dagger_scope_derive_options_t");
                AssertEqual(DaggerAbiStructSizes.ScopeShutdownOptions, 64, "dagger_scope_shutdown_options_t");
                AssertEqual(DaggerAbiStructSizes.ScopeStatus, 56, "dagger_scope_status_t");
            });

            // 2. Adversarial: FIPS POST failure fails closed
            RunTest(bname, "adv_fips_post_failure_fails_closed", () =>
            {
                AssertThrowsDagger(
                    () => lib.Initialize(DaggerCryptoProfile.Cnsa2Strict, requireFipsPost: true, simulatePostFailure: true),
                    "simulate_post_failure",
                    DaggerStatus.ErrFipsPostFailed);
            });

            // 3. Adversarial: wrong struct_size / unknown flags / null pointers
            RunTest(bname, "adv_ffi_bad_struct_size_unknown_flags_null_ptrs", () =>
            {
                NativeFunctionTable fn = lib.Functions;
                nint errPtr = 0;

                var badSize = new NativeDaggerInitOptions
                {
                    StructSize = 0,
                    Flags = 0,
                    CryptoProfile = (int)DaggerCryptoProfile.Cnsa2Strict,
                    RequireFipsPost = 1,
                };
                int st = fn.Init(&badSize, &errPtr);
                nint e1 = errPtr;
                AssertThrowsDagger(() => fn.CheckStatus(st, e1), "init struct_size=0", DaggerStatus.ErrStructSize);

                var badSize2 = badSize;
                badSize2.StructSize = 9999;
                errPtr = 0;
                st = fn.Init(&badSize2, &errPtr);
                nint e2 = errPtr;
                AssertThrowsDagger(() => fn.CheckStatus(st, e2), "init struct_size=9999", DaggerStatus.ErrStructSize);

                var badFlags = badSize;
                badFlags.StructSize = (nuint)DaggerAbiStructSizes.InitOptions;
                badFlags.Flags = 0x1;
                errPtr = 0;
                st = fn.Init(&badFlags, &errPtr);
                nint e3 = errPtr;
                AssertThrowsDagger(() => fn.CheckStatus(st, e3), "init flags=1", DaggerStatus.ErrUnknownFlags);

                errPtr = 0;
                st = fn.Init(null, &errPtr);
                nint e4 = errPtr;
                AssertThrowsDagger(() => fn.CheckStatus(st, e4), "init null opts", DaggerStatus.ErrInvalidArg);

                errPtr = 0;
                nint scopeOut = 0;
                NativeDaggerBytes rcpt = default;
                st = fn.ScopeBoot(null, &scopeOut, &rcpt, &errPtr);
                fn.TakeAndFreeBytes(ref rcpt);
                nint e5 = errPtr;
                AssertThrowsDagger(() => fn.CheckStatus(st, e5), "scope_boot null opts", DaggerStatus.ErrInvalidArg, DaggerStatus.ErrFipsPostFailed);
            });

            // 4. Strict CNSA 2.0 initialization & truthful FIPS status
            RunTest(bname, "fips_strict_cnsa2_init_and_status", () =>
            {
                if (requireLiveFips)
                {
                    lib.Initialize(DaggerCryptoProfile.Cnsa2Strict, requireFipsPost: true, simulatePostFailure: false);
                    DaggerFipsInfo info = lib.GetFipsStatus();
                    Assert(info.PostVerified, "live FIPS post_verified must be true");
                    Assert(info.FipsVersion > 0, "live fips_version must be > 0");
                    AssertEqual(info.ActiveProfile, DaggerCryptoProfile.Cnsa2Strict, "active_profile");
                    Assert(info.ModuleName.StartsWith("AWS-LC FIPS", StringComparison.Ordinal),
                        $"expected live AWS-LC FIPS module name, got '{info.ModuleName}'");
                }
                else
                {
                    // Non-FIPS debug build MUST fail closed when requireFipsPost=true
                    AssertThrowsDagger(
                        () => lib.Initialize(DaggerCryptoProfile.Cnsa2Strict, requireFipsPost: true, simulatePostFailure: false),
                        "requireFipsPost=true on non-FIPS debug library",
                        DaggerStatus.ErrFipsPostFailed);

                    lib.Initialize(DaggerCryptoProfile.Cnsa2Strict, requireFipsPost: false, simulatePostFailure: false);
                    DaggerFipsInfo info = lib.GetFipsStatus();
                    Assert(!info.PostVerified, "non-FIPS debug post_verified must be false");
                    AssertEqual(info.FipsVersion, 0u, "non-FIPS debug fips_version must be 0");
                    AssertEqual(info.ActiveProfile, DaggerCryptoProfile.Cnsa2Strict, "active_profile");
                    Assert(info.ModuleName.Contains("non-FIPS debug build", StringComparison.Ordinal),
                        $"expected truthful non-FIPS debug module name, got '{info.ModuleName}'");
                }
            });

            // 5. Adversarial: plaintext tcp:// & non-loopback http:// rejected
            RunTest(bname, "adv_plaintext_tcp_and_non_loopback_http_rejected", () =>
            {
                AssertThrowsDagger(
                    () => lib.OpenClient("tcp://10.0.0.1:1234"),
                    "tcp://",
                    DaggerStatus.ErrCryptoPolicyViolation);
                AssertThrowsDagger(
                    () => lib.OpenClient("http://10.0.0.1:8080/query"),
                    "non-loopback http://",
                    DaggerStatus.ErrCryptoPolicyViolation);
            });

            // 6. Adversarial: embedded NUL bytes rejected BEFORE crossing FFI
            RunTest(bname, "adv_embedded_nul_rejected_before_ffi", () =>
            {
                bool threwUri = false;
                try
                {
                    lib.OpenClient("http://127.0.0.1:1/query\0evil");
                }
                catch (ArgumentException)
                {
                    threwUri = true;
                }
                Assert(threwUri, "embedded NUL in engineUri must throw ArgumentException");

                using var qb = lib.NewQueryBuilder();
                bool threwField = false;
                try
                {
                    qb.Select("version\0evil");
                }
                catch (ArgumentException)
                {
                    threwField = true;
                }
                Assert(threwField, "embedded NUL in field name must throw ArgumentException");
            });

            // 7. Adversarial: scope_boot bad struct_size / flags
            RunTest(bname, "adv_scope_boot_bad_struct_size_and_flags", () =>
            {
                NativeFunctionTable fn = lib.Functions;
                var bad = new NativeDaggerScopeOptions
                {
                    StructSize = 16,
                    Flags = 0,
                };
                nint sp = 0;
                nint errPtr = 0;
                NativeDaggerBytes rcpt = default;
                int st = fn.ScopeBoot(&bad, &sp, &rcpt, &errPtr);
                fn.TakeAndFreeBytes(ref rcpt);
                nint se1 = errPtr;
                AssertThrowsDagger(() => fn.CheckStatus(st, se1), "scope_boot bad struct_size", DaggerStatus.ErrStructSize);

                bad.StructSize = (nuint)DaggerAbiStructSizes.ScopeOptions;
                bad.Flags = 0x42;
                errPtr = 0;
                st = fn.ScopeBoot(&bad, &sp, &rcpt, &errPtr);
                fn.TakeAndFreeBytes(ref rcpt);
                nint se2 = errPtr;
                AssertThrowsDagger(() => fn.CheckStatus(st, se2), "scope_boot unknown flags", DaggerStatus.ErrUnknownFlags);
            });

            using var srv = new LoopbackGraphQlServer(reqBody =>
            {
                if (reqBody.Contains("\"version\"", StringComparison.Ordinal) || reqBody.Contains("{version}", StringComparison.Ordinal))
                {
                    return (200, "{\"data\":{\"version\":\"v1.0.0-csharp\"}}");
                }
                return (200, "{\"data\":{\"csharp_cabi\":\"ok\"}}");
            });

            using DaggerClient client = lib.OpenClient(srv.EndpointUri);

            // 8. QueryBuilder + generated Schema.cs + GraphQL injection escaping
            RunTest(bname, "query_builder_schema_cs_and_injection_escaping", () =>
            {
                using var qb = lib.NewQueryBuilder();
                string built = qb.Select("container").Arg("from", "alpine:3.21").Select("id").Build();
                Assert(built.Contains("container") && built.Contains("alpine:3.21"), $"unexpected query builder output: {built}");

                string version = client.Query().Version();
                AssertEqual(version, "v1.0.0-csharp", "typed Schema.cs Query().Version()");

                string fluentGql = client.Query()
                    .Container()
                    .From("alpine:3.21")
                    .WithExec(EchoHiArgs)
                    .BuildGraphQl();
                Assert(fluentGql.Contains("container{from(address:\"alpine:3.21\"){withExec(args:[\"echo\",\"hi\"])"), $"unexpected fluent GraphQL: {fluentGql}");

                // Enum & InputObject encoding
                string mountGql = client.Query()
                    .Container()
                    .From("alpine:3.21")
                    .WithMountedCache("/cache", "cache-vol-id", sharing: CacheSharingMode.LOCKED)
                    .BuildGraphQl();
                Assert(mountGql.Contains("sharing:LOCKED"), $"missing enum encoding: {mountGql}");

                // Non-finite GraphQL floats must fail closed
                foreach (double badFloat in new[] { double.NaN, double.PositiveInfinity, double.NegativeInfinity })
                {
                    bool threwFloat = false;
                    try
                    {
                        var sb = new StringBuilder();
                        GraphQlLiteral.Float(badFloat).Format(sb);
                    }
                    catch (ArgumentOutOfRangeException)
                    {
                        threwFloat = true;
                    }
                    Assert(threwFloat, $"GraphQlLiteral.Float({badFloat}) must throw ArgumentOutOfRangeException");
                }

                // Invalid GraphQL names rejected by SelectionChain.RequireValidName
                bool threwName = false;
                try
                {
                    var sb = new StringBuilder();
                    GraphQlLiteral.Enum("BAD;NAME").Format(sb);
                }
                catch (ArgumentException)
                {
                    threwName = true;
                }
                Assert(threwName, "invalid GraphQL enum name must throw ArgumentException");

                // UnwrapLeaf partial/error/malformed paths fail closed with ErrInvalidArg
                foreach ((string label, string body) in new[]
                {
                    ("invalid json", "{not-json"),
                    ("errors only", "{\"errors\":[{\"message\":\"boom\"}]}"),
                    ("partial data + errors", "{\"data\":{\"version\":\"partial\"},\"errors\":[{\"message\":\"warn\"}]}"),
                    ("missing data", "{\"extensions\":{}}"),
                })
                {
                    using var errSrv = new LoopbackGraphQlServer(_ => (200, body));
                    using DaggerClient errCli = lib.OpenClient(errSrv.EndpointUri);
                    AssertThrowsDagger(
                        () => _ = errCli.Query().Version(),
                        $"UnwrapLeaf {label}",
                        DaggerStatus.ErrInvalidArg);
                }

                var buildArg = new BuildArg("FOO", "bar\"baz");
                var argSb = new StringBuilder();
                buildArg.ToGraphQlLiteral().Format(argSb);
                AssertEqual(argSb.ToString(), "{name:\"FOO\",value:\"bar\\\"baz\"}", "InputObject encoding");

                // Adversarial GraphQL injection payload
                string evil = "alpine\"}) { host { envVariable(name:\"SECRET\") } } #\r\n\u0007";
                string escaped = client.Query().Container().From(evil).BuildGraphQl();
                Assert(!escaped.Contains('\r') && !escaped.Contains('\n') && !escaped.Contains('\u0007'), "raw control chars leaked into GraphQL");
                Assert(escaped.Contains("\\\"") && escaped.Contains("\\r\\n\\u0007"), $"payload not properly escaped: {escaped}");
            });

            // 9. EvalAsync + CancellationToken + PollFd + DrainEvents
            RunTest(bname, "eval_async_poll_fd_drain_events_and_precancel", () =>
            {
                var logs = new ConcurrentQueue<string>();
                string asyncResp = client.EvalAsync("{version}", s => logs.Enqueue(s), CancellationToken.None)
                    .GetAwaiter().GetResult();
                Assert(asyncResp.Contains("v1.0.0-csharp"), $"unexpected async response: {asyncResp}");
                Assert(!logs.IsEmpty, "expected at least one log callback");
                if (!OperatingSystem.IsWindows())
                {
                    Assert(client.PollFd >= 0, $"expected valid poll_fd, got {client.PollFd}");
                }
                AssertEqual(client.DrainEvents(0).Count, 0, "DrainEvents(0)");
                IReadOnlyList<DaggerEvent> events = client.DrainEvents(4);
                AssertEqual(events.Count, 1, "drained event count");
                Assert(events[0].Payload.Contains("v1.0.0-csharp"), "drained event payload mismatch");

                using var cancelledTok = lib.NewCancelToken();
                cancelledTok.Cancel();
                AssertThrowsDagger(
                    () => client.ExecuteGraphQl("{version}", cancelledTok),
                    "pre-cancelled DaggerCancelToken",
                    DaggerStatus.ErrCancelled);

                using var cts = new CancellationTokenSource();
                cts.Cancel();
                AssertThrowsDagger(
                    () => client.EvalAsync("{version}", cts.Token).GetAwaiter().GetResult(),
                    "pre-cancelled EvalAsync",
                    DaggerStatus.ErrCancelled);
            });

            // 9b. LIBDAGGER_1.2: WaitHandle & non-blocking EvalSubmit
            RunTest(bname, "eval_submit_and_wait_handle", () =>
            {
                if (!OperatingSystem.IsWindows())
                {
                    AssertEqual(client.WaitHandle, (nint)0, "POSIX WaitHandle must be IntPtr.Zero");
                }
                ulong reqId = client.EvalSubmit("{version}");
                Assert(reqId > 0, $"expected monotonic request id > 0, got {reqId}");
                IReadOnlyList<DaggerEvent> submitted = Array.Empty<DaggerEvent>();
                long deadline = Environment.TickCount64 + 5000;
                while (submitted.Count == 0 && Environment.TickCount64 < deadline)
                {
                    submitted = client.DrainEvents(4);
                    if (submitted.Count == 0) Thread.Sleep(10);
                }
                AssertEqual(submitted.Count, 1, "eval_submit event count");
                AssertEqual(submitted[0].RequestId, reqId, "eval_submit request id");
                AssertEqual(submitted[0].Status, DaggerStatus.Ok, "eval_submit status");
                Assert(submitted[0].Payload.Contains("v1.0.0-csharp"), $"unexpected eval_submit payload: {submitted[0].Payload}");

                using var cancelTok = lib.NewCancelToken();
                cancelTok.Cancel();
                ulong cancelReqId = client.EvalSubmit("{version}", cancelTok);
                Assert(cancelReqId > reqId, $"expected monotonic cancel request id > {reqId}, got {cancelReqId}");
                IReadOnlyList<DaggerEvent> cancelledEvs = Array.Empty<DaggerEvent>();
                deadline = Environment.TickCount64 + 5000;
                while (cancelledEvs.Count == 0 && Environment.TickCount64 < deadline)
                {
                    cancelledEvs = client.DrainEvents(4);
                    if (cancelledEvs.Count == 0) Thread.Sleep(10);
                }
                AssertEqual(cancelledEvs.Count, 1, "cancelled eval_submit event count");
                AssertEqual(cancelledEvs[0].RequestId, cancelReqId, "cancelled eval_submit request id");
                AssertEqual(cancelledEvs[0].Status, DaggerStatus.ErrCancelled, "cancelled eval_submit status");
            });

            // 10. Secret 11-scheme parity + oversized/invalid URI rejection
            RunTest(bname, "secrets_11_schemes_and_adversarial_limits", () =>
            {
                byte[] sample = Encoding.UTF8.GetBytes("ckx-secret-value-01");
                foreach (string uri in SecretSchemes)
                {
                    using DaggerSecretHandle h = client.SetSecret(uri, sample);
                    Assert(!h.IsDisposed, $"secret handle prematurely disposed for {uri}");
                }

                // Oversized secret (> 128000 bytes)
                byte[] oversized = new byte[DaggerConstants.SecretMaxBytes + 1];
                AssertThrowsDagger(
                    () => client.SetSecret("env://BIG", oversized),
                    "oversized secret",
                    DaggerStatus.ErrSecretTooLarge);

                // Invalid URIs
                foreach (string badUri in InvalidSecretUris)
                {
                    AssertThrowsDagger(
                        () => client.SetSecret(badUri, sample),
                        $"invalid secret uri '{badUri}'",
                        DaggerStatus.ErrSecretUriInvalid);
                }
            });

            // 11. Offline SLSA L3 ML-DSA-87 verification + tampering & Ed25519 downgrade attacks
            RunTest(bname, "slsa_mldsa87_valid_and_adversarial_tamper_downgrade", () =>
            {
                string fixturesDir = Path.Combine(repoRoot, "specs", "conformance", "airgap-fixtures");
                string bundlePath = Path.Combine(fixturesDir, "signed-bundle-mldsa87.json");
                string rootPath = Path.Combine(fixturesDir, "trusted-root.json");
                const string validRef = "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";

                // Valid offline fixture MUST pass
                client.VerifyArtifact(validRef, bundlePath, rootPath, requireOffline: true);

                // Missing bundle
                AssertThrowsDagger(
                    () => client.VerifyArtifact(validRef, Path.Combine(fixturesDir, "does-not-exist.json"), rootPath),
                    "missing SLSA bundle",
                    DaggerStatus.ErrSlsaUnverified);

                // Wrong digest ref
                AssertThrowsDagger(
                    () => client.VerifyArtifact("registry.internal.corp/dagger/engine@sha256:0000000000000000000000000000000000000000000000000000000000000000", bundlePath, rootPath),
                    "wrong artifact digest",
                    DaggerStatus.ErrSlsaUnverified);

                string tmpDir = Path.Combine(Path.GetTempPath(), $"ckx-cs-slsa-{Guid.NewGuid():N}");
                SysDir.CreateDirectory(tmpDir);
                try
                {
                    string rawBundle = SysFile.ReadAllText(bundlePath);

                    // Tamper signature hex
                    string tamperedSig = Path.Combine(tmpDir, "tampered-sig.json");
                    JsonNode? node = JsonNode.Parse(rawBundle);
                    Assert(node is not null, "failed to parse bundle fixture");
                    string? sigHex = node!["signatureHex"]?.GetValue<string>() ?? node["signature_hex"]?.GetValue<string>();
                    if (!string.IsNullOrEmpty(sigHex))
                    {
                        char flipped = sigHex[0] == '0' ? '1' : '0';
                        string mutated = flipped + sigHex.Substring(1);
                        if (node["signatureHex"] is not null) node["signatureHex"] = mutated;
                        else node["signature_hex"] = mutated;
                    }
                    else
                    {
                        // Mutate dsseEnvelope signature if present
                        node["messageSignature"] = new JsonObject { ["signature"] = "AAAA" };
                    }
                    SysFile.WriteAllText(tamperedSig, node.ToJsonString());
                    AssertThrowsDagger(
                        () => client.VerifyArtifact(validRef, tamperedSig, rootPath),
                        "tampered SLSA signature",
                        DaggerStatus.ErrSlsaUnverified,
                        DaggerStatus.ErrCryptoPolicyViolation);

                    // Algorithm downgrade to Ed25519
                    string downgraded = Path.Combine(tmpDir, "downgraded-ed25519.json");
                    string edBundle = rawBundle.Replace("ML-DSA-87", "Ed25519", StringComparison.Ordinal);
                    SysFile.WriteAllText(downgraded, edBundle);
                    AssertThrowsDagger(
                        () => client.VerifyArtifact(validRef, downgraded, rootPath),
                        "Ed25519 downgrade bundle",
                        DaggerStatus.ErrSlsaUnverified,
                        DaggerStatus.ErrCryptoPolicyViolation);

                    // Unpinned trusted root (empty trustedSigners) MUST fail closed
                    string unpinnedRoot = Path.Combine(tmpDir, "unpinned-root.json");
                    JsonNode? rootNode = JsonNode.Parse(SysFile.ReadAllText(rootPath));
                    Assert(rootNode is not null, "failed to parse trusted-root.json");
                    rootNode!["trustedSigners"] = new JsonArray();
                    SysFile.WriteAllText(unpinnedRoot, rootNode.ToJsonString());
                    AssertThrowsDagger(
                        () => client.VerifyArtifact(validRef, bundlePath, unpinnedRoot),
                        "unpinned trustedSigners root",
                        DaggerStatus.ErrSlsaUnverified,
                        DaggerStatus.ErrCryptoPolicyViolation);
                }
                finally
                {
                    SysDir.Delete(tmpDir, recursive: true);
                }
            });

            // 12. Leased Scope LIBDAGGER_1.1 lifecycle + I1-I12 adversarial invariants
            RunTest(bname, "leased_scope_i1_to_i12_lifecycle_and_adversarial", () =>
            {
                // I9: Quarantine boot without reset evidence MUST fail closed with init_failed receipt
                DaggerException qEx = AssertThrowsDagger(
                    () => lib.BootScope(new DaggerScopeBootOptions
                    {
                        LeaseId = "cs-q-none",
                        ScopeUrn = "urn:ckx:scope:cs:q",
                        LastShutdownCause = DaggerCancelCause.Quarantine,
                        ResetEvidenceJson = null,
                    }),
                    "I9 quarantine without reset",
                    DaggerStatus.ErrScopeQuarantined);
                Assert(!string.IsNullOrEmpty(qEx.ReceiptJson) && qEx.ReceiptJson.Contains("init_failed"),
                    $"expected init_failed receipt, got: {qEx.ReceiptJson}");

                // I9: Forged / Ed25519-downgraded reset evidence MUST fail closed
                string forgedReset = "{\"algorithm\":\"Ed25519\",\"scope_urn\":\"urn:ckx:scope:cs:q\",\"quarantined_receipt_sha384\":\"abc\",\"approved_by_actor\":\"human:op\",\"reason\":\"r\",\"issued_at_unix_ms\":1,\"reset_sha384\":\"abc\",\"verifying_key_hex\":\"00\",\"signature_hex\":\"00\"}";
                AssertThrowsDagger(
                    () => lib.BootScope(new DaggerScopeBootOptions
                    {
                        LeaseId = "cs-q-ed",
                        ScopeUrn = "urn:ckx:scope:cs:q",
                        LastShutdownCause = DaggerCancelCause.Quarantine,
                        ResetEvidenceJson = forgedReset,
                    }),
                    "I9 Ed25519 reset evidence",
                    DaggerStatus.ErrCryptoPolicyViolation,
                    DaggerStatus.ErrScopeQuarantined);

                // Boot clean parent scope (IsolatedPrRo, allowNetwork=false)
                (DaggerScope parent, string bootRcpt) = lib.BootScope(new DaggerScopeBootOptions
                {
                    LeaseId = "cs-root",
                    ScopeUrn = "urn:ckx:scope:cs:root",
                    DeadlineMs = 5000,
                    EvidenceDeadlineMs = 500,
                    BudgetSteps = 10,
                    BudgetWallMs = 5000,
                    BudgetOutputBytes = 4096,
                    AllowedPool = DaggerPoolTier.IsolatedPrRo,
                    AllowNetwork = false,
                });
                using (parent)
                {
                    Assert(bootRcpt.Contains("readiness") && bootRcpt.Contains("ML-DSA-87"), $"unexpected boot receipt: {bootRcpt}");

                    // I1: Authority escalation (pool + network)
                    AssertThrowsDagger(
                        () => parent.Derive(new DaggerScopeDeriveOptions
                        {
                            ChildLeaseId = "cs-esc-pool",
                            ChildScopeUrn = "urn:ckx:scope:cs:esc-pool",
                            AllowedPool = DaggerPoolTier.ProtectedRw,
                        }),
                        "I1 pool escalation",
                        DaggerStatus.ErrScopeAuthorityViolation);
                    AssertThrowsDagger(
                        () => parent.Derive(new DaggerScopeDeriveOptions
                        {
                            ChildLeaseId = "cs-esc-net",
                            ChildScopeUrn = "urn:ckx:scope:cs:esc-net",
                            AllowNetwork = true,
                        }),
                        "I1 network escalation",
                        DaggerStatus.ErrScopeAuthorityViolation);

                    // I2: Deadline extension
                    AssertThrowsDagger(
                        () => parent.Derive(new DaggerScopeDeriveOptions
                        {
                            ChildLeaseId = "cs-ext-dl",
                            ChildScopeUrn = "urn:ckx:scope:cs:ext-dl",
                            DeadlineMs = 999999,
                        }),
                        "I2 deadline extension",
                        DaggerStatus.ErrScopeAuthorityViolation);

                    // I3: Budget over-carve
                    AssertThrowsDagger(
                        () => parent.Derive(new DaggerScopeDeriveOptions
                        {
                            ChildLeaseId = "cs-over-budget",
                            ChildScopeUrn = "urn:ckx:scope:cs:over-budget",
                            BudgetSteps = 999,
                        }),
                        "I3 budget over-carve",
                        DaggerStatus.ErrScopeBudgetExhausted);

                    // Valid attenuated child
                    using (DaggerScope child = parent.Derive(new DaggerScopeDeriveOptions
                    {
                        ChildLeaseId = "cs-child-1",
                        ChildScopeUrn = "urn:ckx:scope:cs:child-1",
                        DeadlineMs = 2000,
                        BudgetSteps = 3,
                        BudgetWallMs = 2000,
                        BudgetOutputBytes = 1024,
                        AllowedPool = DaggerPoolTier.IsolatedPrRo,
                        AllowNetwork = false,
                    }))
                    {
                        DaggerScopeStatus ps = parent.GetStatus();
                        AssertEqual(ps.OpenChildren, 1u, "parent open_children");
                        AssertEqual(ps.BudgetStepsRemaining, 7u, "parent remaining budget steps");

                        string scopedResp = client.ExecuteGraphQlScoped(child, "{version}");
                        Assert(scopedResp.Contains("v1.0.0-csharp"), $"unexpected scoped response: {scopedResp}");

                        // I5: heartbeat_missed > 3 (4th missed heartbeat) auto-cancels child
                        child.Heartbeat(acked: false);
                        child.Heartbeat(acked: false);
                        child.Heartbeat(acked: false);
                        Assert(!child.GetStatus().Cancelled && child.GetStatus().HeartbeatMissed == 3, "I5: 3 missed heartbeats should record missed=3");
                        child.Heartbeat(acked: false);
                        Assert(child.GetStatus().Cancelled, "I5: 4th missed heartbeat (>3) must cancel child");
                    }

                    // I6: First cause preserved + Quarantine severity escalation (no downgrade!)
                    parent.Cancel(DaggerCancelCause.Deadline, DaggerCancelLevel.Soft, "timeout");
                    parent.Cancel(DaggerCancelCause.Quarantine, DaggerCancelLevel.Hard, "breach");
                    parent.Cancel(DaggerCancelCause.Drift, DaggerCancelLevel.Soft, "drift-after-q");
                    DaggerScopeStatus st = parent.GetStatus();
                    AssertEqual(st.FirstCause, DaggerCancelCause.Deadline, "I6 first_cause");
                    AssertEqual(st.EffectiveCause, DaggerCancelCause.Quarantine, "I6 effective_cause");
                    AssertEqual(st.CancelLevel, DaggerCancelLevel.Hard, "I6 cancel_level");

                    // I4: Derive after cancel MUST fail closed
                    AssertThrowsDagger(
                        () => parent.Derive(new DaggerScopeDeriveOptions
                        {
                            ChildLeaseId = "cs-after-cancel",
                            ChildScopeUrn = "urn:ckx:scope:cs:after-cancel",
                        }),
                        "I4 derive while cancelled/draining",
                        DaggerStatus.ErrScopeDraining);

                    // 4-channel observability JSON export
                    string obs = parent.ExportObservabilityJson();
                    Assert(obs.Contains("telemetry") && obs.Contains("execution") && obs.Contains("decision") && obs.Contains("evidence"),
                        $"missing 4 observability channels in: {obs}");

                    // I11: Shutdown emits signed receipt & closes scope
                    string sdRcpt = parent.Shutdown();
                    Assert(sdRcpt.Contains("shutdown") && sdRcpt.Contains("ML-DSA-87"), $"unexpected shutdown receipt: {sdRcpt}");
                    AssertEqual(parent.GetStatus().Phase, DaggerScopePhase.Closed, "phase after shutdown");

                    // I4: Derive after shutdown
                    AssertThrowsDagger(
                        () => parent.Derive(new DaggerScopeDeriveOptions
                        {
                            ChildLeaseId = "cs-after-close",
                            ChildScopeUrn = "urn:ckx:scope:cs:after-close",
                        }),
                        "I4 derive after closed",
                        DaggerStatus.ErrScopeDraining);
                }

                // I5: Push revocation via remoteRevoked=true
                (DaggerScope revScope, _) = lib.BootScope(new DaggerScopeBootOptions
                {
                    LeaseId = "cs-revoke",
                    ScopeUrn = "urn:ckx:scope:cs:revoke",
                });
                using (revScope)
                {
                    revScope.Heartbeat(acked: true, remoteRevoked: true);
                    DaggerScopeStatus rst = revScope.GetStatus();
                    Assert(rst.Cancelled, "remote_revoked must cancel scope");
                    AssertEqual(rst.EffectiveCause, DaggerCancelCause.Revoked, "effective_cause must be Revoked");
                }
            });

            // 13. Memory/lifetime adversarial: use-after-dispose & double-dispose idempotency
            RunTest(bname, "adv_use_after_dispose_and_double_dispose", () =>
            {
                DaggerQueryBuilder qb = lib.NewQueryBuilder();
                qb.Dispose();
                qb.Dispose();
                bool threw = false;
                try { qb.Select("version"); } catch (ObjectDisposedException) { threw = true; }
                Assert(threw, "QueryBuilder use-after-dispose must throw ObjectDisposedException");

                DaggerCancelToken tok = lib.NewCancelToken();
                tok.Dispose();
                tok.Dispose();
                threw = false;
                try { tok.Cancel(); } catch (ObjectDisposedException) { threw = true; }
                Assert(threw, "CancelToken use-after-dispose must throw ObjectDisposedException");

                DaggerClient c2 = lib.OpenClient(srv.EndpointUri);
                c2.Dispose();
                c2.Dispose();
                threw = false;
                try { c2.ExecuteGraphQl("{version}"); } catch (ObjectDisposedException) { threw = true; }
                Assert(threw, "DaggerClient use-after-dispose must throw ObjectDisposedException");

                (DaggerScope s2, _) = lib.BootScope(new DaggerScopeBootOptions
                {
                    LeaseId = "cs-dispose",
                    ScopeUrn = "urn:ckx:scope:cs:dispose",
                });
                s2.Dispose();
                s2.Dispose();
                threw = false;
                try { s2.GetStatus(); } catch (ObjectDisposedException) { threw = true; }
                Assert(threw, "DaggerScope use-after-dispose must throw ObjectDisposedException");
            });

            // 13b. Memory/lifetime adversarial: concurrent Dispose() across 8 threads is safe and idempotent
            RunTest(bname, "adv_concurrent_dispose_idempotent", () =>
            {
                DaggerClient c3 = lib.OpenClient(srv.EndpointUri);
                Task.WaitAll(Enumerable.Range(0, 8).Select(_ => Task.Run(c3.Dispose)).ToArray());
                bool threw = false;
                try { c3.ExecuteGraphQl("{version}"); } catch (ObjectDisposedException) { threw = true; }
                Assert(threw, "concurrently disposed DaggerClient must throw ObjectDisposedException");

                DaggerCancelToken t3 = lib.NewCancelToken();
                Task.WaitAll(Enumerable.Range(0, 8).Select(_ => Task.Run(t3.Dispose)).ToArray());
                threw = false;
                try { t3.Cancel(); } catch (ObjectDisposedException) { threw = true; }
                Assert(threw, "concurrently disposed DaggerCancelToken must throw ObjectDisposedException");

                DaggerQueryBuilder qb3 = lib.NewQueryBuilder();
                Task.WaitAll(Enumerable.Range(0, 8).Select(_ => Task.Run(qb3.Dispose)).ToArray());
                threw = false;
                try { qb3.Build(); } catch (ObjectDisposedException) { threw = true; }
                Assert(threw, "concurrently disposed DaggerQueryBuilder must throw ObjectDisposedException");

                (DaggerScope s3, _) = lib.BootScope(new DaggerScopeBootOptions
                {
                    LeaseId = "cs-conc-dispose",
                    ScopeUrn = "urn:ckx:scope:cs:conc-dispose",
                });
                Task.WaitAll(Enumerable.Range(0, 8).Select(_ => Task.Run(s3.Dispose)).ToArray());
                threw = false;
                try { s3.GetStatus(); } catch (ObjectDisposedException) { threw = true; }
                Assert(threw, "concurrently disposed DaggerScope must throw ObjectDisposedException");
            });

            // 13c. Resilience: RetryPolicy, CircuitBreaker, ExecuteGraphQlResilient, fail-closed security codes
            RunTest(bname, "resilience_retry_circuit_breaker_and_fail_closed", () =>
            {
                // ONLY DaggerStatus.ErrIo is retryable; every other status MUST fail closed.
                foreach (DaggerStatus status in Enum.GetValues<DaggerStatus>())
                {
                    bool expected = status == DaggerStatus.ErrIo;
                    AssertEqual(RetryPolicy.IsRetryableStatus(status), expected, $"IsRetryableStatus({status})");
                }

                // Invalid RetryPolicy and CircuitBreaker arguments fail closed
                foreach (Action ctor in new Action[]
                {
                    () => _ = new RetryPolicy(maxAttempts: 0),
                    () => _ = new RetryPolicy(maxAttempts: 1, baseDelayMs: -1),
                    () => _ = new RetryPolicy(maxAttempts: 1, baseDelayMs: 10, maxDelayMs: 5),
                    () => _ = new CircuitBreaker(failureThreshold: 0),
                    () => _ = new CircuitBreaker(failureThreshold: 1, openDurationMs: -1),
                })
                {
                    bool threwArg = false;
                    try
                    {
                        ctor();
                    }
                    catch (ArgumentOutOfRangeException)
                    {
                        threwArg = true;
                    }
                    Assert(threwArg, "invalid RetryPolicy/CircuitBreaker constructor arg must throw ArgumentOutOfRangeException");
                }

                // Backoff bounds
                var rp = new RetryPolicy(maxAttempts: 4, baseDelayMs: 10, maxDelayMs: 25);
                AssertEqual(rp.ComputeDelayMs(1), 10, "delay attempt 1");
                AssertEqual(rp.ComputeDelayMs(2), 20, "delay attempt 2");
                AssertEqual(rp.ComputeDelayMs(3), 25, "delay attempt 3 capped");
                AssertEqual(rp.ComputeDelayMs(10), 25, "delay attempt 10 capped");

                // CircuitBreaker Closed -> Open -> HalfOpen -> ReleaseProbe -> Closed
                long nowMs = 1000;
                var cb = new CircuitBreaker(failureThreshold: 2, openDurationMs: 500, clockMs: () => nowMs);
                AssertEqual(cb.State, CircuitState.Closed, "initial CB state");
                cb.ReleaseProbe();
                AssertEqual(cb.State, CircuitState.Closed, "ReleaseProbe no-op in Closed");
                Assert(cb.AllowRequest(), "allow in Closed");
                cb.RecordFailure();
                AssertEqual(cb.State, CircuitState.Closed, "still Closed after 1 failure");
                cb.RecordFailure();
                AssertEqual(cb.State, CircuitState.Open, "Open after threshold failures");
                cb.ReleaseProbe();
                AssertEqual(cb.State, CircuitState.Open, "ReleaseProbe no-op in Open");
                Assert(!cb.AllowRequest(), "reject fast while Open");
                nowMs += 600;
                Assert(cb.AllowRequest(), "allow single probe in HalfOpen");
                AssertEqual(cb.State, CircuitState.HalfOpen, "state is HalfOpen");
                Assert(!cb.AllowRequest(), "reject second concurrent probe in HalfOpen");
                cb.ReleaseProbe();
                AssertEqual(cb.State, CircuitState.HalfOpen, "ReleaseProbe keeps HalfOpen state");
                Assert(cb.AllowRequest(), "ReleaseProbe frees probe slot in HalfOpen");
                Assert(!cb.AllowRequest(), "probe slot occupied again in HalfOpen");
                cb.RecordSuccess();
                AssertEqual(cb.State, CircuitState.Closed, "Closed after HalfOpen probe success");

                // HalfOpen probe failure re-opens circuit
                cb.RecordFailure();
                cb.RecordFailure();
                AssertEqual(cb.State, CircuitState.Open, "re-opened");
                nowMs += 600;
                Assert(cb.AllowRequest(), "probe allowed again");
                cb.RecordFailure();
                AssertEqual(cb.State, CircuitState.Open, "HalfOpen failure returns to Open");

                // Mid-retry breaker trip preserves triggering DaggerException as InnerException
                var tripCb = new CircuitBreaker(failureThreshold: 1, openDurationMs: 60_000, clockMs: () => nowMs);
                DaggerException tripEx = AssertThrowsDagger(() =>
                {
                    _ = DaggerResilience.ExecuteWithResilience<string>(
                        () => throw new DaggerException(DaggerStatus.ErrIo, "root io boom"),
                        new RetryPolicy(maxAttempts: 3, baseDelayMs: 0, maxDelayMs: 0),
                        tripCb);
                }, "breaker trip mid-retry", DaggerStatus.ErrIo);
                Assert(tripEx.InnerException is DaggerException inner && inner.Message.Contains("root io boom", StringComparison.Ordinal),
                    $"expected InnerException preserving root cause, got: {tripEx.InnerException}");

                // ExecuteWithResilience retries transient ErrIo and succeeds
                int ioAttempts = 0;
                string recovered = DaggerResilience.ExecuteWithResilience(() =>
                {
                    ioAttempts++;
                    if (ioAttempts < 3)
                    {
                        throw new DaggerException(DaggerStatus.ErrIo, "transient io");
                    }
                    return "recovered";
                }, new RetryPolicy(maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 5));
                AssertEqual(recovered, "recovered", "resilient recovery");
                AssertEqual(ioAttempts, 3, "retry attempt count");

                // Fail-closed: non-retryable security statuses execute EXACTLY once
                foreach (DaggerStatus secStatus in new[]
                {
                    DaggerStatus.ErrFipsPostFailed,
                    DaggerStatus.ErrCryptoPolicyViolation,
                    DaggerStatus.ErrSlsaUnverified,
                    DaggerStatus.ErrScopeQuarantined,
                    DaggerStatus.ErrScopeAuthorityViolation,
                    DaggerStatus.ErrCancelled,
                })
                {
                    int secAttempts = 0;
                    AssertThrowsDagger(() =>
                    {
                        DaggerResilience.ExecuteWithResilience<string>(() =>
                        {
                            secAttempts++;
                            throw new DaggerException(secStatus, $"denied {secStatus}");
                        }, new RetryPolicy(maxAttempts: 5, baseDelayMs: 1, maxDelayMs: 5));
                    }, $"fail-closed {secStatus}", secStatus);
                    AssertEqual(secAttempts, 1, $"must not retry {secStatus}");
                }

                // CancellationToken stops execution immediately
                using var cts = new CancellationTokenSource();
                cts.Cancel();
                bool cancelled = false;
                try
                {
                    _ = client.ExecuteGraphQlResilient("{version}", new RetryPolicy(3, 1, 5), cancellationToken: cts.Token);
                }
                catch (OperationCanceledException)
                {
                    cancelled = true;
                }
                Assert(cancelled, "pre-cancelled ExecuteGraphQlResilient must throw OperationCanceledException");

                // Happy path via extension method against loopback server
                string okBody = client.ExecuteGraphQlResilient("{version}", new RetryPolicy(3, 1, 5), new CircuitBreaker(2, 100));
                Assert(okBody.Contains("v1.0.0-csharp"), $"unexpected resilient response: {okBody}");

                // Disposed client throws ObjectDisposedException cleanly (never retried)
                DaggerClient deadClient = lib.OpenClient(srv.EndpointUri);
                deadClient.Dispose();
                bool deadThrew = false;
                try
                {
                    _ = deadClient.ExecuteGraphQlResilient("{version}", new RetryPolicy(3, 1, 5));
                }
                catch (ObjectDisposedException)
                {
                    deadThrew = true;
                }
                Assert(deadThrew, "disposed client in ExecuteGraphQlResilient must throw ObjectDisposedException");
            });

            // 13d. GraphQL errors, SessionConfig.ParseSessionPortUri, and CacheHelpers
            RunTest(bname, "graphql_errors_session_config_and_cache_helpers", () =>
            {
                // GraphQlErrorParser positive: EXEC_ERROR with locations and path
                const string execErrJson =
                    "{\"errors\":[{\"message\":\"command failed\",\"locations\":[{\"line\":2,\"column\":5}],\"path\":[\"container\",\"withExec\",0],\"extensions\":{\"_type\":\"EXEC_ERROR\",\"cmd\":[\"sh\",\"-c\",\"exit 7\"],\"exitCode\":7,\"stdout\":\"out\",\"stderr\":\"boom\"}}]}";
                IReadOnlyList<GraphQlErrorMessage> parsed = GraphQlErrorParser.Parse(execErrJson);
                AssertEqual(parsed.Count, 1, "parsed GraphQL error count");
                AssertEqual(parsed[0].Message, "command failed", "parsed error message");
                AssertEqual(parsed[0].Locations.Count, 1, "parsed locations count");
                AssertEqual(parsed[0].Locations[0].Line, 2u, "parsed location line");
                AssertEqual(parsed[0].Locations[0].Column, 5u, "parsed location column");
                AssertEqual(parsed[0].Path.Count, 3, "parsed path count");
                Assert(parsed[0].Path[0].IsField && parsed[0].Path[0].FieldName == "container", "path[0]");
                Assert(!parsed[0].Path[2].IsField && parsed[0].Path[2].ElementIndex == 0u, "path[2]");
                var domainEx = new GraphQlDomainException("exec failed", parsed);
                Assert(domainEx.ExecError is not null, "domainEx.ExecError present");
                AssertEqual(domainEx.ExecError!.ExitCode, 7, "ExecError.ExitCode");
                AssertEqual(domainEx.ExecError.Stdout, "out", "ExecError.Stdout");
                AssertEqual(domainEx.ExecError.Stderr, "boom", "ExecError.Stderr");
                AssertEqual(domainEx.ExecError.Cmd.Count, 3, "ExecError.Cmd.Count");

                // GraphQlErrorParser positive: non-exec extension
                IReadOnlyList<GraphQlErrorMessage> otherErrs = GraphQlErrorParser.Parse(
                    "{\"errors\":[{\"message\":\"bad query\",\"extensions\":{\"_type\":\"GRAPHQL_VALIDATION_FAILED\"}}]}");
                AssertEqual(otherErrs.Count, 1, "otherErrs count");
                Assert(otherErrs[0].Extensions is GraphQlExtension.Other other && other.Kind == "GRAPHQL_VALIDATION_FAILED",
                    "expected GraphQlExtension.Other");

                // GraphQlErrorParser negative: no errors, empty, invalid JSON
                AssertEqual(GraphQlErrorParser.Parse("{\"data\":{\"version\":\"1\"}}").Count, 0, "no errors array");
                AssertEqual(GraphQlErrorParser.Parse("").Count, 0, "empty json");
                AssertEqual(GraphQlErrorParser.Parse("{not-json").Count, 0, "invalid json");

                // SessionConfig.ParseSessionPortUri positive
                AssertEqual(SessionConfig.ParseSessionPortUri("8080"), "http://127.0.0.1:8080/query", "port 8080");
                AssertEqual(SessionConfig.ParseSessionPortUri(" 65535 "), "http://127.0.0.1:65535/query", "port 65535 trimmed");
                AssertEqual(SessionConfig.ParseSessionPortUri("1"), "http://127.0.0.1:1/query", "port 1");
                var cfg = new SessionConfig { WorkdirPath = "/work", LoadWorkspaceModules = false };
                Assert(!cfg.LoadWorkspaceModules, "SessionConfig offline default");

                // SessionConfig.ParseSessionPortUri negative
                foreach (string badPort in InvalidSessionPorts)
                {
                    AssertThrowsDagger(
                        () => _ = SessionConfig.ParseSessionPortUri(badPort),
                        $"invalid session port '{badPort}'",
                        DaggerStatus.ErrInvalidArg);
                }

                // CacheKeyBuilder positive & negative
                string validKey = new CacheKeyBuilder().Segment("cargo").Segment("registry").Segment("ci-v1.0_a").Build();
                AssertEqual(validKey, "cargo:registry:ci-v1.0_a", "valid cache key");
                AssertEqual(CacheKeyBuilder.Validate(new string('a', CacheKeyBuilder.MaxLength)).Length, CacheKeyBuilder.MaxLength, "max length key");
                foreach (string badKey in new[] { "", "bad key", "bad/key", "bad;key", "bad\0key", new string('a', CacheKeyBuilder.MaxLength + 1) })
                {
                    bool threw = false;
                    try { _ = CacheKeyBuilder.Validate(badKey); } catch (ArgumentException) { threw = true; }
                    Assert(threw, $"CacheKeyBuilder.Validate must reject '{badKey}'");
                }

                // CacheMountSpec positive & negative
                var spec = new CacheMountSpec("/root/.cargo/registry", "cargo:registry:default", CacheSharingMode.LOCKED);
                AssertEqual(spec.Path, "/root/.cargo/registry", "mount path");
                AssertEqual(spec.Sharing, CacheSharingMode.LOCKED, "mount sharing");
                foreach (string badPath in InvalidCachePaths)
                {
                    bool threw = false;
                    try { _ = new CacheMountSpec(badPath, "valid-key"); } catch (ArgumentException) { threw = true; }
                    Assert(threw, $"CacheMountSpec must reject path '{badPath}'");
                }

                // CachePresets & Schema.cs integration
                AssertEqual(CachePresets.CargoRegistry().Sharing, CacheSharingMode.LOCKED, "CargoRegistry LOCKED");
                AssertEqual(CachePresets.CargoGit().Sharing, CacheSharingMode.LOCKED, "CargoGit LOCKED");
                AssertEqual(CachePresets.GoMod().Sharing, CacheSharingMode.LOCKED, "GoMod LOCKED");
                AssertEqual(CachePresets.GoBuild().Sharing, CacheSharingMode.SHARED, "GoBuild SHARED");
                AssertEqual(CachePresets.ZigGlobal().Sharing, CacheSharingMode.LOCKED, "ZigGlobal LOCKED");
                AssertEqual(CachePresets.DotnetNuget().Sharing, CacheSharingMode.LOCKED, "DotnetNuget LOCKED");
                AssertEqual(CachePresets.SwiftPm().Sharing, CacheSharingMode.LOCKED, "SwiftPm LOCKED");
                AssertEqual(CachePresets.Pip().Sharing, CacheSharingMode.LOCKED, "Pip LOCKED");

                string presetMountGql = client.Query()
                    .Container()
                    .From("alpine:3.21")
                    .WithMountedCache(CachePresets.CargoRegistry("proj"), "vol-id")
                    .BuildGraphQl();
                Assert(presetMountGql.Contains("/root/.cargo/registry") && presetMountGql.Contains("sharing:LOCKED"),
                    $"unexpected preset mount GraphQL: {presetMountGql}");
            });

            // 14. Concurrency stress: 16 parallel tasks across query, eval, scope derive/status/obs/dispose
            RunTest(bname, "adv_concurrency_stress_16_tasks", () =>
            {
                (DaggerScope rootScope, _) = lib.BootScope(new DaggerScopeBootOptions
                {
                    LeaseId = "cs-stress-root",
                    ScopeUrn = "urn:ckx:scope:cs:stress",
                    DeadlineMs = 30000,
                    BudgetSteps = 100,
                    BudgetWallMs = 30000,
                    BudgetOutputBytes = 65536,
                    BudgetCheckpoints = 32,
                    BudgetBranches = 32,
                });
                using (rootScope)
                {
                    Task[] tasks = Enumerable.Range(0, 16).Select(i => Task.Run(() =>
                    {
                        string v = client.Query().Version();
                        AssertEqual(v, "v1.0.0-csharp", $"stress query {i}");

                        using DaggerScope child = rootScope.Derive(new DaggerScopeDeriveOptions
                        {
                            ChildLeaseId = $"cs-stress-{i}",
                            ChildScopeUrn = $"urn:ckx:scope:cs:stress:{i}",
                            DeadlineMs = 5000,
                            BudgetSteps = 1,
                            BudgetWallMs = 500,
                            BudgetOutputBytes = 512,
                            BudgetCheckpoints = 1,
                            BudgetBranches = 1,
                        });
                        string obs = child.ExportObservabilityJson();
                        Assert(obs.Contains("evidence"), $"stress obs {i}");
                        _ = child.Shutdown();
                    })).ToArray();
                    Task.WaitAll(tasks);
                    _ = rootScope.Shutdown();
                }
            });
        }

        private static void RunLiveForBackend(string repoRoot, DaggerBackendKind backend, string? rustLibOverride, bool requireLiveFips)
        {
            string bname = backend == DaggerBackendKind.RustFfi ? "rust-ffi" : "zig-cabi";
            string? port = Environment.GetEnvironmentVariable("DAGGER_SESSION_PORT");
            if (string.IsNullOrWhiteSpace(port))
            {
                throw new InvalidOperationException("DAGGER_SESSION_PORT is not set for --live mode.");
            }
            string libPath = (backend == DaggerBackendKind.RustFfi && !string.IsNullOrWhiteSpace(rustLibOverride))
                ? rustLibOverride!
                : NativeFunctionTable.DefaultLibraryPath(backend, repoRoot);
            bool needFips = backend == DaggerBackendKind.RustFfi && requireLiveFips;
            using var lib = new DaggerLibrary(libPath);
            lib.Initialize(DaggerCryptoProfile.Cnsa2Strict, requireFipsPost: needFips);
            if (needFips)
            {
                DaggerFipsInfo info = lib.GetFipsStatus();
                Assert(info.PostVerified && info.FipsVersion > 0 && info.ModuleName.StartsWith("AWS-LC FIPS", StringComparison.Ordinal),
                    $"live FIPS check failed in --live mode: {info.ModuleName}");
            }
            using DaggerClient client = lib.OpenClient($"http://127.0.0.1:{port.Trim()}/query");
            string ver = client.Query().Version();
            string expectedVer = Environment.GetEnvironmentVariable("EXPECTED_DAGGER_VERSION") ?? "v1.0.";
            Assert(ver.Contains(expectedVer), $"unexpected live version: {ver} (expected {expectedVer})");
            string contents = client.Query()
                .Directory()
                .WithNewFile("cs.txt", "cs-cabi-live")
                .File("cs.txt")
                .Contents();
            AssertEqual(contents, "cs-cabi-live", "live directory roundtrip");
            Console.WriteLine($"LIVE PASS: C# -> {bname} -> Dagger engine ({ver})");
        }

        private static void VerifyReleaseBundleForBackend(string repoRoot, string bundleDir, DaggerBackendKind backend, string? rustLibOverride, bool requireLiveFips)
        {
            string bname = backend == DaggerBackendKind.RustFfi ? "rust-ffi" : "zig-cabi";
            string manifestPath = Path.Combine(bundleDir, "release-manifest.json");
            Assert(SysFile.Exists(manifestPath), $"missing release manifest: {manifestPath}");
            using JsonDocument manifestDoc = JsonDocument.Parse(SysFile.ReadAllText(manifestPath));
            JsonElement manifest = manifestDoc.RootElement;
            string digestRef = manifest.GetProperty("artifact_digest_ref").GetString() ?? string.Empty;
            Assert(digestRef.Contains("@sha256:", StringComparison.Ordinal), $"unpinned artifact_digest_ref: {digestRef}");

            string bundlePath = Path.Combine(bundleDir, "bundle.mldsa87.json");
            string rootPath = Path.Combine(bundleDir, "trusted-root.json");
            string provPath = Path.Combine(bundleDir, "provenance.slsa.json");
            string dssePath = Path.Combine(bundleDir, "provenance.intoto.jsonl");
            string cdxPath = Path.Combine(bundleDir, "sbom.cdx.json");

            using JsonDocument provDoc = JsonDocument.Parse(SysFile.ReadAllText(provPath));
            JsonElement prov = provDoc.RootElement;
            AssertEqual(prov.GetProperty("_type").GetString() ?? "", "https://in-toto.io/Statement/v1", "SLSA _type");
            AssertEqual(prov.GetProperty("predicateType").GetString() ?? "", "https://slsa.dev/provenance/v1", "SLSA predicateType");
            JsonElement ip = prov.GetProperty("predicate").GetProperty("buildDefinition").GetProperty("internalParameters");
            string releaseMode = ip.TryGetProperty("releaseMode", out JsonElement rmEl) ? (rmEl.GetString() ?? "") : "";
            if (releaseMode == "local-dogfood")
            {
                Assert(!ip.GetProperty("hermetic").GetBoolean(), "local-dogfood must not claim hermetic=true");
                Assert(ip.GetProperty("achievedSlsaBuildLevel").GetInt32() < 3, "local-dogfood must not claim SLSA L3");
            }
            else
            {
                Assert(ip.GetProperty("hermetic").GetBoolean(), "SLSA internalParameters.hermetic must be true");
            }

            string dsseRaw = SysFile.ReadAllText(dssePath).Trim();
            using JsonDocument dsseDoc = JsonDocument.Parse(dsseRaw);
            JsonElement dsse = dsseDoc.RootElement;
            AssertEqual(dsse.GetProperty("payloadType").GetString() ?? "", "application/vnd.in-toto+json", "DSSE payloadType");
            JsonElement sig0 = dsse.GetProperty("signatures")[0];
            AssertEqual(sig0.GetProperty("alg").GetString() ?? "", "ML-DSA-87", "DSSE sig alg");
            byte[] dsseSigBytes = Convert.FromBase64String(sig0.GetProperty("sig").GetString() ?? "");
            AssertEqual(dsseSigBytes.Length, 4627, "DSSE Base64 ML-DSA-87 sig length");

            using JsonDocument cdxDoc = JsonDocument.Parse(SysFile.ReadAllText(cdxPath));
            JsonElement cdx = cdxDoc.RootElement;
            AssertEqual(cdx.GetProperty("specVersion").GetString() ?? "", "1.7", "CycloneDX specVersion");
            bool hasCbom = false;
            foreach (JsonElement comp in cdx.GetProperty("components").EnumerateArray())
            {
                if (comp.TryGetProperty("type", out JsonElement t) && t.GetString() == "cryptographic-asset")
                {
                    hasCbom = true;
                    JsonElement cp = comp.GetProperty("cryptoProperties");
                    AssertEqual(cp.GetProperty("assetType").GetString() ?? "", "algorithm", "CBOM assetType");
                    string oid = cp.GetProperty("oid").GetString() ?? "";
                    Assert(oid.Length > 0 && char.IsDigit(oid[0]) && oid.Contains('.'), $"invalid CBOM numeric oid: '{oid}'");
                }
            }
            Assert(hasCbom, "CycloneDX 1.7 SBOM missing cryptographic-asset CBOM entries");

            string libPath = (backend == DaggerBackendKind.RustFfi && !string.IsNullOrWhiteSpace(rustLibOverride))
                ? rustLibOverride!
                : NativeFunctionTable.DefaultLibraryPath(backend, repoRoot);
            bool needFips = backend == DaggerBackendKind.RustFfi && requireLiveFips;
            using var lib = new DaggerLibrary(libPath);
            lib.Initialize(DaggerCryptoProfile.Cnsa2Strict, requireFipsPost: needFips);
            if (needFips)
            {
                DaggerFipsInfo info = lib.GetFipsStatus();
                Assert(info.PostVerified && info.FipsVersion > 0 && info.ModuleName.StartsWith("AWS-LC FIPS", StringComparison.Ordinal),
                    $"expected live AWS-LC FIPS in --verify-release, got '{info.ModuleName}'");
            }
            using DaggerClient client = lib.OpenClient("http://127.0.0.1:1/query");
            client.VerifyArtifact(digestRef, bundlePath, rootPath, requireOffline: true);

            // Negative check: unpinned trusted root must fail closed
            string tmpRoot = Path.Combine(Path.GetTempPath(), $"ckx-cs-unpinned-{Guid.NewGuid():N}.json");
            try
            {
                JsonNode? rNode = JsonNode.Parse(SysFile.ReadAllText(rootPath));
                Assert(rNode is not null, "parse release trusted-root.json");
                rNode!["trustedSigners"] = new JsonArray();
                SysFile.WriteAllText(tmpRoot, rNode.ToJsonString());
                AssertThrowsDagger(
                    () => client.VerifyArtifact(digestRef, bundlePath, tmpRoot, requireOffline: true),
                    "unpinned release trustedSigners",
                    DaggerStatus.ErrSlsaUnverified,
                    DaggerStatus.ErrCryptoPolicyViolation);
            }
            finally
            {
                if (SysFile.Exists(tmpRoot)) SysFile.Delete(tmpRoot);
            }
            Console.WriteLine($"RELEASE VERIFIED [{bname}]: ref={digestRef} dsse=ML-DSA-87(base64) cbom=1.7 live_fips={needFips}");
        }

        private static string MeasureOp(string backendName, string op, int warmup, int samples, Action fn)
        {
            for (int i = 0; i < warmup; i++)
            {
                fn();
            }
            var timesUs = new double[samples];
            double freq = System.Diagnostics.Stopwatch.Frequency;
            double sum = 0.0;
            for (int i = 0; i < samples; i++)
            {
                long t0 = System.Diagnostics.Stopwatch.GetTimestamp();
                fn();
                long dt = System.Diagnostics.Stopwatch.GetTimestamp() - t0;
                double us = (dt * 1_000_000.0) / freq;
                timesUs[i] = us;
                sum += us;
            }
            Array.Sort(timesUs);
            int n = timesUs.Length;
            double p50 = timesUs[((n - 1) * 50) / 100];
            double p95 = timesUs[((n - 1) * 95) / 100];
            double p99 = timesUs[((n - 1) * 99) / 100];
            double min = timesUs[0];
            double max = timesUs[n - 1];
            double mean = n > 0 ? sum / n : 0.0;
            double ops = mean > 0.0 ? 1_000_000.0 / mean : 0.0;
            return FormattableString.Invariant(
                $"{{\"backend\":\"{backendName}\",\"sdk\":\"csharp\",\"operation\":\"{op}\",\"samples\":{n},\"p50_us\":{p50:F3},\"p95_us\":{p95:F3},\"p99_us\":{p99:F3},\"min_us\":{min:F3},\"max_us\":{max:F3},\"mean_us\":{mean:F3},\"ops_per_sec\":{ops:F1}}}");
        }

        private static int RunBench(string repoRoot, string backendName, string? libOverride, int warmup, int samples, bool requireLiveFips)
        {
            DaggerBackendKind backend = backendName == "zig-cabi" ? DaggerBackendKind.ZigCabi : DaggerBackendKind.RustFfi;
            string libPath = string.IsNullOrWhiteSpace(libOverride)
                ? NativeFunctionTable.DefaultLibraryPath(backend, repoRoot)
                : libOverride!;
            using var lib = new DaggerLibrary(libPath);
            lib.Initialize(DaggerCryptoProfile.Cnsa2Strict, requireFipsPost: requireLiveFips);
            using var client = lib.OpenClient("tls://bench.internal:1234");
            byte[] secretPayload = Encoding.UTF8.GetBytes("benchmark-secret-payload-32bytes");
            var scopeOpts = new DaggerScopeBootOptions
            {
                LeaseId = "lease-cs-bench-1",
                ScopeUrn = "urn:ckodex:bench:cs",
                CapabilityLockSha384 = new string('a', 96),
                PolicyBundleSha384 = new string('b', 96),
                DeadlineMs = 60_000,
                EvidenceDeadlineMs = 65_000,
                HeartbeatIntervalMs = 5_000,
                BudgetWallMs = 60_000,
                BudgetOutputBytes = 1024 * 1024,
                BudgetSteps = 64,
                BudgetCheckpoints = 8,
                BudgetBranches = 4,
                AllowedPool = DaggerPoolTier.IsolatedPrRo,
                LastShutdownCause = DaggerCancelCause.None,
                AllowNetwork = false,
            };
            var rows = new List<string>
            {
                MeasureOp(backendName, "abi_version", warmup, samples, () =>
                {
                    if (lib.AbiVersion() == 0) throw new InvalidOperationException("AbiVersion returned 0");
                }),
                MeasureOp(backendName, "fips_status", warmup, samples, () =>
                {
                    var st = lib.GetFipsStatus();
                    if (string.IsNullOrEmpty(st.ModuleName)) throw new InvalidOperationException("GetFipsStatus returned empty ModuleName");
                }),
                MeasureOp(backendName, "query_builder_roundtrip", warmup, samples, () =>
                {
                    using var qb = lib.NewQueryBuilder();
                    qb.Select("container");
                    qb.Arg("platform", "linux/arm64");
                    if (string.IsNullOrEmpty(qb.Build())) throw new InvalidOperationException("Build returned empty query");
                }),
                MeasureOp(backendName, "cancel_token_lifecycle", warmup, samples, () =>
                {
                    using var tok = lib.NewCancelToken();
                    tok.Cancel();
                }),
                MeasureOp(backendName, "scope_boot_status_shutdown", warmup, samples, () =>
                {
                    var (scope, _) = lib.BootScope(scopeOpts);
                    using (scope)
                    {
                        _ = scope.GetStatus();
                        _ = scope.Shutdown(new DaggerScopeShutdownOptions { ShutdownDeadlineMs = 1000, SettleMs = 50, CancelMs = 50, AbortMs = 50, FinalizeMs = 50, ReleaseMs = 50 });
                    }
                }),
                MeasureOp(backendName, "secret_set_release", warmup, samples, () =>
                {
                    using var sec = client.SetSecret("vault://secret/bench", secretPayload, "bench-sec-1");
                })
            };
            Console.WriteLine("[" + string.Join(",", rows) + "]");
            return 0;
        }

        private static void RunCrossLibraryAffinityTest(string repoRoot, string? rustLibOverride, string? zigLibOverride)
        {
            string rustPath = string.IsNullOrWhiteSpace(rustLibOverride)
                ? NativeFunctionTable.DefaultLibraryPath(DaggerBackendKind.RustFfi, repoRoot)
                : rustLibOverride;
            string zigPath = string.IsNullOrWhiteSpace(zigLibOverride)
                ? NativeFunctionTable.DefaultLibraryPath(DaggerBackendKind.ZigCabi, repoRoot)
                : zigLibOverride;
            if (!SysFile.Exists(rustPath) || !SysFile.Exists(zigPath))
            {
                return;
            }
            using var rustLib = new DaggerLibrary(rustPath);
            using var zigLib = new DaggerLibrary(zigPath);
            rustLib.Initialize(DaggerCryptoProfile.Cnsa2Strict, requireFipsPost: false);
            zigLib.Initialize(DaggerCryptoProfile.Cnsa2Strict, requireFipsPost: false);
            using DaggerClient rustClient = rustLib.OpenClient("http://127.0.0.1:1/query");
            using DaggerCancelToken zigToken = zigLib.NewCancelToken();

            RunTest("cross-lib", "reject_foreign_cancel_token", () =>
            {
                bool execThrew = false;
                try
                {
                    _ = rustClient.ExecuteGraphQl("{version}", zigToken);
                }
                catch (ArgumentException)
                {
                    execThrew = true;
                }
                Assert(execThrew, "ExecuteGraphQl must throw ArgumentException for foreign cancelToken");

                bool submitThrew = false;
                try
                {
                    _ = rustClient.EvalSubmit("{version}", zigToken);
                }
                catch (ArgumentException)
                {
                    submitThrew = true;
                }
                Assert(submitThrew, "EvalSubmit must throw ArgumentException for foreign cancelToken");
            });
        }

        private static int Main(string[] args)
        {
            bool live = false;
            bool verifyRelease = false;
            bool requireLiveFips = false;
            bool rustOnly = false;
            bool bench = false;
            string benchBackend = "rust-ffi";
            int benchWarmup = 100;
            int benchSamples = 1000;
            string? rustLibOverride = null;
            string? zigLibOverride = null;
            for (int i = 0; i < args.Length; i++)
            {
                switch (args[i])
                {
                    case "--live":
                        live = true;
                        break;
                    case "--verify-release":
                        verifyRelease = true;
                        break;
                    case "--require-live-fips":
                        requireLiveFips = true;
                        break;
                    case "--rust-only":
                        rustOnly = true;
                        break;
                    case "--bench":
                        bench = true;
                        break;
                    case "--backend":
                        if (i + 1 >= args.Length) return 2;
                        benchBackend = args[++i];
                        break;
                    case "--warmup":
                        if (i + 1 >= args.Length || !int.TryParse(args[++i], out benchWarmup) || benchWarmup <= 0) return 2;
                        break;
                    case "--samples":
                        if (i + 1 >= args.Length || !int.TryParse(args[++i], out benchSamples) || benchSamples <= 0) return 2;
                        break;
                    case "--rust-lib":
                        if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                        {
                            Console.Error.WriteLine("error: --rust-lib requires a non-empty path");
                            return 2;
                        }
                        rustLibOverride = args[++i];
                        break;
                    case "--zig-lib":
                        if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                        {
                            Console.Error.WriteLine("error: --zig-lib requires a non-empty path");
                            return 2;
                        }
                        zigLibOverride = args[++i];
                        break;
                    default:
                        Console.Error.WriteLine($"error: unknown flag '{args[i]}'");
                        return 2;
                }
            }
            if (live && verifyRelease)
            {
                Console.Error.WriteLine("error: --live and --verify-release are mutually exclusive");
                return 2;
            }

            string repoRoot = FindRepoRoot();
            if (bench)
            {
                string? benchOverride = benchBackend == "zig-cabi" ? zigLibOverride : rustLibOverride;
                return RunBench(repoRoot, benchBackend, benchOverride, benchWarmup, benchSamples, requireLiveFips);
            }
            if (verifyRelease)
            {
                string? bundleDir = Environment.GetEnvironmentVariable("CKX_RELEASE_BUNDLE_DIR");
                if (string.IsNullOrWhiteSpace(bundleDir))
                {
                    throw new InvalidOperationException("CKX_RELEASE_BUNDLE_DIR is not set for --verify-release mode.");
                }
                VerifyReleaseBundleForBackend(repoRoot, bundleDir, DaggerBackendKind.RustFfi, rustLibOverride, requireLiveFips);
                VerifyReleaseBundleForBackend(repoRoot, bundleDir, DaggerBackendKind.ZigCabi, rustLibOverride, requireLiveFips);
                Console.WriteLine("C# RELEASE BUNDLE VERIFICATION: 2/2 IMPLEMENTATIONS PASSED");
                return 0;
            }
            if (live)
            {
                RunLiveForBackend(repoRoot, DaggerBackendKind.RustFfi, rustLibOverride, requireLiveFips);
                RunLiveForBackend(repoRoot, DaggerBackendKind.ZigCabi, rustLibOverride, requireLiveFips);
                return 0;
            }

            RunSuiteForBackend(repoRoot, DaggerBackendKind.RustFfi, rustLibOverride, requireLiveFips);
            if (!requireLiveFips && !rustOnly)
            {
                RunSuiteForBackend(repoRoot, DaggerBackendKind.ZigCabi, zigLibOverride);
                RunCrossLibraryAffinityTest(repoRoot, rustLibOverride, zigLibOverride);
            }

            Console.WriteLine($"UNIVERSAL C# C ABI SUITE: passed={_passed}, failed={_failed}");
            if (_failed > 0)
            {
                return 1;
            }
            Console.WriteLine(requireLiveFips
                ? "LIVE FIPS C# C ABI SUITE: PASSED"
                : rustOnly
                    ? "RUST-ONLY C# C ABI SUITE: PASSED"
                    : "UNIVERSAL C# C ABI SUITE: 2/2 IMPLEMENTATIONS PASSED");
            return 0;
        }
    }
}
