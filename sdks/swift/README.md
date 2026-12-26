# Swift 6 Dagger 1.0 SDK (`sdks/swift`)

Zone `Z3` zero-cryptography Swift 6 binding consuming the universal Zone `Z2` C11 ABI (`LIBDAGGER_1.1`, `0x00010100`, 32 exports) over both Rust (`liblibdagger_ffi`) and Zig (`libdagger_zig`) shared libraries.

## Key Modules

- `Sources/CDaggerABI/` — C11 modulemap and frozen `dagger.h` shim.
- `Sources/DaggerClient/DaggerClient.swift` — `DaggerLibrary`, `DaggerClient`, `QueryBuilder`, `CancelToken`, `SecretHandle`, and `DaggerScope` (`I1`–`I12`).
- `Sources/DaggerClient/Schema.swift` — AOT-generated Dagger `v1.0.0-beta.32` GraphQL schema (`94/94` objects, `28/28` enums, `5/5` inputs, `931/931` fields).
- `Sources/DaggerClient/Resilience.swift` — `Sendable` `RetryPolicy`, lock-guarded `CircuitBreaker`, `isRetryableStatus(_:)` (retries only `DAGGER_ERR_IO = 12`), and `executeGraphQLResilient(...)`.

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

See [docs/sdks/README.md](../../docs/sdks/README.md) and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md) for the full contract.
