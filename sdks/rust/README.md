# Rust Dagger 1.0 SDK (`sdks/rust`)

- **Zone:** `Z3-sdks-services` (depends strictly on `Z0-specs` and `Z2-client-core`)
- **Crypto Rule:** Zero cryptographic logic in `sdks/rust`; delegates TLS 1.3 (`MLKEM1024` / `SecP384r1MLKEM1024`), FIPS 140-3 POST, SPIFFE/OIDC, SLSA v1.0, and secret scrubbing to `client-core/rust/libdagger-*`.
- **Key Modules (`sdks/rust/dagger-client`):**
  - `src/lib.rs` — Thin FFI wrapper with `OwnedBytes` RAII drop guard, `catch_unwind` async callbacks, and `#[must_use]` handles.
  - `src/schema.rs` - AOT-generated Dagger `v1.0.1` GraphQL schema (`103/103` objects, `30/30` enums, `5/5` inputs, `1006/1006` fields).
  - `src/scope.rs` — `ScopedDaggerClient` implementing Leased Scope invariants `I1`–`I12`.
  - `src/resilience.rs` — `#![forbid(unsafe_code)]` `RetryPolicy` (`DAGGER_ERR_IO=12` only), `CircuitBreaker`, and `execute_graphql_resilient`.
  - `examples/bench.rs` — Reproducible micro-benchmark driver invoked by `make sdk-bench`.
- **Portability:** Guards Unix-only file permissions (`PermissionsExt`) behind `#[cfg(unix)]` (fixing upstream `#10214`).

## Build & Test

HTTP loopback tests enforce fail-closed CNSA 2.0 session-token authentication, so pass a non-empty `DAGGER_SESSION_TOKEN` when running unit tests:

```sh
cd sdks/rust/dagger-client && DAGGER_SESSION_TOKEN=loopback-fixture cargo test --offline --locked
```

See [docs/sdks/README.md](../../docs/sdks/README.md) and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md).
