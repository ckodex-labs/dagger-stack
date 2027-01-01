# Polyglot SDKs (`sdks/`)

For installation from `https://ckodex-labs.github.io/dagger-stack/`, cryptographic verification (`ML-DSA-87` and `SHA384SUMS.sig`), air-gap mirroring, and copy-paste usage examples, start with [USING-THE-SDKS.md](USING-THE-SDKS.md).

Zone `Z3` ships eight thin, zero-cryptography Dagger 1.0 SDKs bound to the single Zone `Z2` C11 ABI (`LIBDAGGER_1.2`, `0x00010200`, 34 exports defined in [dagger.h](../../specs/abi/dagger.h) and [libdagger.map](../../specs/abi/libdagger.map), adding `dagger_eval_submit` and `dagger_client_wait_handle`) or, for the browser, the zero-network `wasm32-unknown-unknown` verification kernel.

## Zero-Crypto Zone Z3 Discipline

- **No TLS, KEM, signature, or digest logic in SDKs.** All `TLSv1.3` (`TLS_AES_256_GCM_SHA384`), `ML-KEM-1024` / `SecP384r1MLKEM1024` key exchange, FIPS 140-3 power-on self-tests (POST), SPIFFE X.509-SVID rotation, RFC 8615 OIDC/JWKS checks, offline SLSA v1.0 / `ML-DSA-87` verification, secret scrubbing, and `RFC 9162` SHA-384 Merkle receipt anchoring execute strictly inside Zone `Z2` (`client-core/rust/libdagger-ffi` or `client-core/zig/libdagger-zig`) or inside the sandboxed `#![forbid(unsafe_code)]` WASM kernel (`sdks/wasm-browser/kernel`).
- **One ABI, two native backends.** Native SDKs run unmodified against both Rust (`liblibdagger_ffi`) and Zig (`libdagger_zig`) shared libraries.
- **No C-to-host callback requirement for async event loops.** Go `purego` and Python CFFI integrate via `dagger_client_poll_fd()` + `dagger_client_drain_events()`.
- **Offline locked dependencies.** Every SDK builds and tests offline without fetching external packages.

## 8-SDK Capability Matrix

| SDK | Path | Backend Pairing | Bundled / Default Loader | Leased Scope (I1-I12) | Resilience Primitives | Memory-Safety Model |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Rust** | [sdks/rust/dagger-client](../../sdks/rust/dagger-client) | Links `libdagger-ffi` (`rust-ffi`) | Direct link | `scope.rs` (`LiveScope`, `ScopedDaggerClient`, full I1-I12) | `RetryPolicy`, `CircuitBreaker`, `ResilientExecutor` / `execute_graphql_resilient` (`src/resilience.rs`) | `safe_slice` + `is_aligned` + `catch_unwind` in `libdagger-ffi`; `OwnedBytes` RAII drop guard, `#[must_use]` handles |
| **Zig** | [sdks/zig](../../sdks/zig) | `CabiSession` over `libdagger_zig` / `libdagger.so.1` | `vendor/libdagger-zig` | `CabiScope` (full I1-I12) | `RetryPolicy`, `CircuitBreaker`, `isRetryableStatus` (`src/resilience.zig`) | `errdefer` on every allocation, idempotent `deinit` nulling pointers, `std.crypto.secureZero` on secret buffers |
| **Go (`purego`)** | [sdks/go-purego](../../sdks/go-purego) | Dynamic `dlopen` (`CGO_ENABLED=0`) over `rust-ffi` & `zig-cabi` | `OpenDefault()` / `DAGGER_LIB_PATH` | `CabiScope` + `Scope` (`context.WithCancelCause`, `WithoutCancel` confined to `newEvidenceContext`) | `RetryPolicy`, `CircuitBreaker`, `IsRetryableStatus`, `ExecuteGraphQLResilient` (`resilience.go`) | `runtime.KeepAlive` after every FFI call, atomic/mutex-guarded idempotent `Close()`, `defer` frees, `clear(buf)` for secrets |
| **Swift 6** | [sdks/swift](../../sdks/swift) | `CDaggerABI` / dynamic `LibDagger` over `rust-ffi` & `zig-cabi` | `LibDagger.openDefault()` / `DAGGER_LIB_PATH` | `DaggerScope` (full I1-I12) | `Sendable` `RetryPolicy`, lock-guarded `CircuitBreaker`, `isRetryableStatus`, `executeGraphQLResilient` (`Resilience.swift`) | Strong `LibDagger` retention before `dlclose`, `NSLock`-guarded `OpaquePointer?`, idempotent `close()` + `deinit`, `defer` frees |
| **C# (.NET)** | [sdks/csharp](../../sdks/csharp) | Pure-BCL `NativeLibrary` (`zero NuGet`) over `rust-ffi` & `zig-cabi` | `DaggerLibrary.OpenBundled()` | `DaggerScope` (full I1-I12) | `RetryPolicy`, `CircuitBreaker`, `IsRetryableStatus`, `ExecuteGraphQlResilient` (`Resilience.cs`) | `SafeHandle` + `DangerousAddRef`/`DangerousRelease` in `try/finally`, `ObjectDisposedException.ThrowIf`, `CryptographicOperations.ZeroMemory` |
| **Python (CFFI/ctypes)** | [sdks/python-cffi](../../sdks/python-cffi) | Dynamic `ctypes` loader over `rust-ffi` & `zig-cabi` (optional user SDK) | `open_bundled()` | `DaggerScope` (full I1-I12) | `RetryPolicy`, `CircuitBreaker`, `is_retryable_status`, `execute_graphql_resilient` (`libdagger_client.py`) | `weakref.finalize` + `threading.Lock` + idempotent `close()`, strong library ref, `bytearray` scrubbing in `finally` |
| **WASM (Browser/Node)** | [sdks/wasm-browser](../../sdks/wasm-browser) | Standalone `wasm32-unknown-unknown` kernel (`regorus 0.15.0` + `ml-dsa 0.1.3`) | `DaggerWasmKernel.loadBundled()` | `leased_scope.rego` embedded + `inspect_leased_scope_trace` | `RetryPolicy`, `CircuitBreaker`, `MAX_RESPONSE_BYTES`, `AbortSignal`, `executeWithResilience` (`dagger-wasm.mjs`) | `#![forbid(unsafe_code)]` kernel, `MAX_WASM_INPUT_BYTES` (2 MiB), `MAX_JSON_DEPTH` (64), explicit `wasm_alloc`/`wasm_dealloc` in `finally` |
| **Blood (`0.0.27`)** | [sdks/blood](../../sdks/blood) | C11 shim (`csrc/cabi_shim.c`, 35 `blood_dagger_*` exports) over `rust-ffi` & `zig-cabi` | `Library.open_env()` / `DAGGER_LIB_PATH` | `linear struct Scope` (full I1-I12) | `RetryPolicy`, `CircuitBreaker`, `is_retryable`, `execute_graphql_resilient` (`src/resilience.blood`, `src/client.blood`) | Zero `std.Unsafe`, `linear struct` handles, deferred `dlclose`/`FreeLibrary`, `D-02` cross-library affinity, `std.mem.volatile_zero` + `dagger_secure_zero` |

## Cross-SDK `v1.0.1` Features

- **Cache helpers:** All 8 SDKs ship validated cache-key builders (`CacheKeyBuilder`, `[a-zA-Z0-9._:-]`, max `128` bytes), `CacheMountSpec` (absolute traversal-free POSIX paths), and 9 standard presets (`cargo_registry_cache`, `cargo_git_cache`, `cargo_target_cache`, `go_mod_cache`, `go_build_cache`, `zig_global_cache`, `dotnet_nuget_cache`, `swift_pm_cache`, `pip_cache`). Rust also exposes `mount_cache_spec` and `mount_rust_workspace_caches`.
- **Structured `GraphQlExecError`:** Parses Dagger's `EXEC_ERROR` GraphQL extension into typed `cmd`, `exit_code`, `stdout`, and `stderr` fields across all 8 SDKs.
- **Offline `SessionConfig`:** Strict `parseSessionPortUri` (`1..=65535` -> `http://127.0.0.1:<port>/query`) and mandatory non-empty `DAGGER_SESSION_TOKEN` validation across all 8 SDKs. Rust `DaggerSession::connect` injects session tokens in memory without mutating process environment variables.
- **Non-blocking `eval_submit`:** `LIBDAGGER_1.2` submits GraphQL queries via `dagger_eval_submit`, waits on `dagger_client_poll_fd()` (POSIX) or `dagger_client_wait_handle()` (Windows), and drains results via `dagger_client_drain_events()`.
- **Bundled & default loaders:** Python (`open_bundled()`), C# (`DaggerLibrary.OpenBundled()`), and WASM/Node (`DaggerWasmKernel.loadBundled()`) work zero-config from published packages; Go (`OpenDefault()`), Swift (`LibDagger.openDefault()`), and Blood (`Library.open_env()`) resolve `DAGGER_LIB_PATH` or standard install paths; Zig vendors `libdagger-zig`.

## Shared C11 Status Codes (`dagger_status_t`)

Defined in [dagger.h](../../specs/abi/dagger.h#L17-L38). Only `DAGGER_ERR_IO` (12) is eligible for retry; every other non-zero status fails closed immediately.

| Code | Name | Retryable | Meaning |
| :--- | :--- | :--- | :--- |
| `0` | `DAGGER_OK` | n/a | Success |
| `1` | `DAGGER_ERR_INVALID_ARG` | No | Null pointer, interior NUL, misaligned pointer, or invalid parameter |
| `2` | `DAGGER_ERR_STRUCT_SIZE` | No | Caller did not set `opts->struct_size = sizeof(*opts)` |
| `3` | `DAGGER_ERR_UNKNOWN_FLAGS` | No | Unsupported non-zero bit in `opts->flags` |
| `4` | `DAGGER_ERR_FIPS_POST_FAILED` | No | FIPS 140-3 power-on self-test failed |
| `5` | `DAGGER_ERR_CRYPTO_POLICY_VIOLATION` | No | Banned primitive, protocol, or cipher attempted |
| `6` | `DAGGER_ERR_SECRET_TOO_LARGE` | No | Secret exceeds `DAGGER_SECRET_MAX_BYTES` (`128000` bytes) |
| `7` | `DAGGER_ERR_SECRET_URI_INVALID` | No | Invalid `<provider>://` secret URI scheme |
| `8` | `DAGGER_ERR_SPIFFE_UNAVAILABLE` | No | SPIFFE Workload API / X.509-SVID unavailable |
| `9` | `DAGGER_ERR_OIDC_FORBIDDEN` | No | Disallowed OIDC issuer or unverified JWKS |
| `10` | `DAGGER_ERR_SLSA_UNVERIFIED` | No | Offline OCI 1.1 / SLSA v1.0 / `ML-DSA-87` verification failed |
| `11` | `DAGGER_ERR_CANCELLED` | No | Operation cancelled by token or parent scope |
| `12` | `DAGGER_ERR_IO` | **Yes** (bounded) | Transient transport or I/O failure |
| `13` | `DAGGER_ERR_INTERNAL` | No | Internal failure or caught panic at ABI boundary |
| `14` | `DAGGER_ERR_SCOPE_DRAINING` | No | Invariant I4: scope is `Draining` or `Closed`; derivation/execution denied |
| `15` | `DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED` | No | Invariant I3: wall, output, step, checkpoint, or branch budget depleted |
| `16` | `DAGGER_ERR_SCOPE_QUARANTINED` | No | Invariant I9: scope quarantined; requires signed `ResetEvidence` |
| `17` | `DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION` | No | Invariant I1/I2: child authority or deadline exceeds parent |

## Copy-Paste Quickstarts

### Build Native Backends First

```sh
cd client-core/rust && cargo build --offline --locked -p libdagger-ffi --target-dir target-cabi
cd client-core/zig/libdagger-zig && zig build
```

### 1. Rust (`sdks/rust/dagger-client`)

```rust
use dagger_client::{CryptoProfile, DaggerRuntime};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(DaggerRuntime::abi_version(), 0x0001_0200);
    DaggerRuntime::init(CryptoProfile::Cnsa2Strict)?;
    let fips = DaggerRuntime::fips_status()?;
    println!("module={} post_verified={}", fips.module_name, fips.post_verified);
    Ok(())
}
```

Run tests:

```sh
cd sdks/rust/dagger-client && cargo test --offline --locked
```

### 2. Zig (`sdks/zig`)

```sh
cd sdks/zig && zig build test
```

`sdks/zig/src/dagger.zig` re-exports `dagger_sdk` as `pub const sdk = @import("dagger_sdk");` alongside `CryptoProfile`, `DAGGER_ERR_SCOPE_*` constants, and `CabiScope` (`extern struct` layouts matching [dagger.h](../../specs/abi/dagger.h) verbatim).

### 3. Go `purego` (`sdks/go-purego`)

```sh
cd sdks/go-purego && GOPROXY=off CGO_ENABLED=0 GOWORK=off go test -v ./...
```

Go uses `CGO_ENABLED=0` and `github.com/ebitengine/purego` to bind `liblibdagger_ffi` or `libdagger_zig` at runtime with `LP64`-aligned structs (`DaggerBytes`, `DaggerInitOptions`, `DaggerClientOptions`, `DaggerFipsInfo`).

### 4. Swift 6 (`sdks/swift`)

```sh
cd sdks/swift && swift test --filter testUniversalCabiParityOnRustAndZig
```

### 5. C# .NET (`sdks/csharp`)

```sh
dotnet build sdks/csharp/src/Ckodex.Dagger/Ckodex.Dagger.csproj -c Release
dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release
```

`Directory.Build.props` selects `net11.0` / `net10.0` / `net9.0` / `net8.0` automatically with `TreatWarningsAsErrors=true`, `Nullable=enable`, and zero NuGet dependencies.

### 6. Python (`sdks/python-cffi`, Optional User SDK)

```sh
python3 sdks/python-cffi/test_universal_cabi.py
```

The core platform and governance CLI (`ci/ckx-verify`) remain strictly zero-Python.

### 7. Browser / Node WASM (`sdks/wasm-browser`)

```js
import { DaggerWasmKernel } from "./sdks/wasm-browser/web/dagger-wasm.mjs";

const kernel = await DaggerWasmKernel.loadFromBytes(wasmBytes);
const info = kernel.info();
const decision = kernel.evalRego("crypto", { protocol: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384" });
```

Run tests:

```sh
cd sdks/wasm-browser/kernel && cargo test --offline --locked && cargo build --offline --locked --target wasm32-unknown-unknown --release --target-dir target-wasm
node sdks/wasm-browser/web/test_wasm_browser.mjs
```

### 8. Blood `0.0.27` (`sdks/blood`)

```sh
make test-blood-sdk
```

Or run directly inside `sdks/blood/`:

```sh
cd sdks/blood && blood check && blood lint && DAGGER_REPO_ROOT="$(git rev-parse --show-toplevel)" DAGGER_SESSION_TOKEN=loopback-fixture blood test
```

`sdks/blood/csrc/cabi_shim.c` compiles with `-std=c11 -Wall -Wextra -Werror -O2` and dynamically loads `liblibdagger_ffi` or `libdagger_zig`. Blood source code uses `linear struct` handles, zero `std.Unsafe`, and zero cryptographic logic.

## Further Reading

- [Using the Dagger Stack SDKs](USING-THE-SDKS.md)
- [Resilience & Memory Safety Contract](RESILIENCE-AND-MEMORY-SAFETY.md)
- [Offline Deterministic Release Packaging](RELEASE-PACKAGING.md)
- [`v1.0.1` GA Authorization Checklist](../security/GA-AUTHORIZATION-CHECKLIST.md)
- [Cross-SDK Benchmarks](BENCHMARKS.md)
- [CKODEX Production Use Cases](../usecases/CKODEX-USECASES.md)
- [Rust 1.101.0 Qualification Guide (`CKX-TSC-001`)](../toolchains/CKX-TSC-001-RUST-1.101-QUALIFICATION.md)
- [ADR-0003: Universal C11 ABI](../adr/ADR-0003-libdagger-c-abi-rust-zig.md)
- [ADR-0010: Leased Scope Client](../adr/ADR-0010-leased-scope-client.md)
