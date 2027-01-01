# Ckodex.Dagger (.NET / C# Pure-BCL Client SDK)

Zero-NuGet, air-gap-ready C# client SDK consuming the universal Zone `Z2` C11 ABI (`LIBDAGGER_1.2`, all 34 exports) across both Rust (`liblibdagger_ffi`) and Zig (`libdagger_zig`) shared libraries on macOS, Linux, and Windows.

## Install (`1.0.1-rc.6`)

The NuGet package bundles native runtimes for all 4 supported platforms (`linux-x86_64`, `linux-arm64`, `darwin-arm64`, `windows-x86_64`):

```sh
dotnet add package Ckodex.Dagger --version 1.0.1-rc.6 --source https://ckodex-labs.github.io/dagger-stack/nuget/v3/index.json
```

Use `DaggerLibrary.OpenBundled()` for zero-config loading from the package runtime assets.

## Key Modules (`src/Ckodex.Dagger/`)

- `DaggerLibrary.cs`, `DaggerClient.cs`, `NativeAbi.cs`, `SafeHandles.cs` - Pure-BCL `NativeLibrary` loader (`OpenBundled()`), `SafeHandle` RAII disposal, `eval_submit` / `poll_fd` / `wait_handle` / `drain_events`, and `CryptographicOperations.ZeroMemory` scrubbing.
- `SessionConfig.cs` - Offline `SessionConfig` and strict `SessionConfig.ParseSessionPortUri`.
- `CacheHelpers.cs` - `CacheKeyBuilder`, `CacheMountSpec`, validation rules, and 9 presets.
- `GraphQlErrors.cs` - Structured `GraphQlExecError` (`cmd`, `exit_code`, `stdout`, `stderr`) parser.
- `DaggerScope.cs` - Full Leased Scope (`I1`-`I12`) parity.
- `Resilience.cs` - `RetryPolicy` (`DaggerStatus.ErrIo=12` only), lock-guarded `CircuitBreaker`, and `ExecuteGraphQlResilient`.
- `Generated/Schema.cs` - AOT-generated Dagger `v1.0.1` GraphQL schema.

## Quick Usage

```csharp
using Ckodex.Dagger;

using var lib = DaggerLibrary.OpenBundled();
lib.Initialize(DaggerCryptoProfile.Cnsa2Strict);

string uri = SessionConfig.ParseSessionPortUri("8080");
var spec = new CacheMountSpec("/workspace/target", new CacheKeyBuilder().Segment("acme").Segment("dotnet").Build());
```

## Build & Test

`Directory.Build.props` selects `net11.0` / `net10.0` / `net9.0` / `net8.0` automatically (`TreatWarningsAsErrors=true`, `Nullable=enable`, zero NuGet dependencies).

```sh
dotnet build sdks/csharp/src/Ckodex.Dagger/Ckodex.Dagger.csproj -c Release
dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release
DAGGER_SESSION_PORT=<port> DAGGER_SESSION_TOKEN=<token> dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release -- --live
```

See [USING-THE-SDKS.md](../../docs/sdks/USING-THE-SDKS.md), [docs/sdks/README.md](../../docs/sdks/README.md), and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md).
