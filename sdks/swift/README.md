# Swift 6 Dagger 1.0 SDK (`sdks/swift`)

Zone `Z3` zero-cryptography Swift 6 binding consuming the universal Zone `Z2` C11 ABI (`LIBDAGGER_1.2`, `0x00010200`, 34 exports) over both Rust (`liblibdagger_ffi`) and Zig (`libdagger_zig`) shared libraries.

## Install (`1.0.1-rc.6`)

Add the repository as a SwiftPM dependency (root `Package.swift`):

```swift
.package(url: "https://github.com/ckodex-labs/dagger-stack.git", exact: "1.0.1-rc.6")
```

Install the signed native library into `~/.local/lib/ckodex-dagger/<platform>/` (or set `DAGGER_LIB_PATH`) so `LibDagger.openDefault()` loads it automatically.

## Key Modules

- `Sources/CDaggerABI/` - C11 modulemap and frozen `dagger.h` shim.
- `Sources/DaggerClient/DaggerClient.swift` - `DaggerLibrary`, `DaggerClient`, `QueryBuilder`, `CancelToken`, `SecretHandle`, `eval_submit` / `poll_fd` / `drain_events`, and `DaggerScope` (`I1`-`I12`).
- `Sources/DaggerClient/CacheHelpers.swift` - `CacheKeyBuilder`, `CacheMountSpec`, path/key validation, and 9 presets.
- `Sources/DaggerClient/GraphQlErrors.swift` - Structured `GraphQlExecError` (`cmd`, `exit_code`, `stdout`, `stderr`) parser.
- `Sources/DaggerClient/Schema.swift` - AOT-generated Dagger `v1.0.1` GraphQL schema (`103/103` objects, `30/30` enums, `5/5` inputs, `1006/1006` fields).
- `Sources/DaggerClient/Resilience.swift` - `Sendable` `RetryPolicy`, lock-guarded `CircuitBreaker`, `isRetryableStatus(_:)` (`DAGGER_ERR_IO = 12` only), and `executeGraphQLResilient(...)`.

## Quick Usage

```swift
import DaggerClient

let lib = try LibDagger.openDefault()
let key = try CacheKeyBuilder().segment("acme").segment("swift-6.2").segment("arm64").build()
let spec = try CacheMountSpec(path: "/src/app/.build", cacheKey: key, sharing: .LOCKED)
```

## Memory Safety & Guarantees

- **Zero crypto in Swift:** All TLS 1.3 (`MLKEM1024` / `SecP384r1MLKEM1024`), FIPS 140-3 POST, `ML-DSA-87` verification, and secret scrubbing run inside Zone `Z2`.
- **Safe dynamic lifetime:** Every handle retains a strong reference to `DaggerLibrary` so `dlclose` cannot fire while handles remain alive.
- **Double-free & use-after-close protection:** `NSLock` guards optional `OpaquePointer?`, idempotent `close()` runs safely from `deinit`, and use-after-close throws `DaggerError.abiError(code: 1, message: "handle closed")`.
- **Exception-safe disposal:** `defer` frees `dagger_bytes_t` and `dagger_error_t` on both success and throw paths.

## Build & Test

```sh
cd client-core/rust && cargo build --offline --locked -p libdagger-ffi --target-dir target-cabi
cd client-core/zig/libdagger-zig && zig build
cd sdks/swift && swift test
```

See [USING-THE-SDKS.md](../../docs/sdks/USING-THE-SDKS.md), [docs/sdks/README.md](../../docs/sdks/README.md), and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md).
