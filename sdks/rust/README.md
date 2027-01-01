# Rust Dagger 1.0 SDK (`sdks/rust`)

- **Zone:** `Z3-sdks-services` (depends strictly on `Z0-specs` and `Z2-client-core`)
- **Crypto Rule:** Zero cryptographic logic in `sdks/rust`; delegates TLS 1.3 (`MLKEM1024` / `SecP384r1MLKEM1024`), FIPS 140-3 POST, SPIFFE/OIDC, SLSA v1.0, and secret scrubbing to `client-core/rust/libdagger-*`.
- **Portability:** Guards Unix-only file permissions (`PermissionsExt`) behind `#[cfg(unix)]` (fixing upstream `#10214`).

## Install (`1.0.1-rc.6`)

Direct from GitHub:

```toml
[dependencies]
dagger-client = { git = "https://github.com/ckodex-labs/dagger-stack.git", tag = "v1.0.1-rc.6" }
```

From the sparse registry feed (`https://ckodex-labs.github.io/dagger-stack/cargo/`):

```toml
# .cargo/config.toml
[registries.ckodex]
index = "sparse+https://ckodex-labs.github.io/dagger-stack/cargo/"

# Cargo.toml
[dependencies]
dagger-client = { version = "1.0.1-rc.6", registry = "ckodex" }
```

## Key Modules (`sdks/rust/dagger-client`)

- `src/lib.rs` - Thin FFI wrapper with `OwnedBytes` RAII drop guard, `DaggerSession::connect` / `SessionConfig` (in-memory token injection without mutating env vars), `GraphQlExecError`, `parse_session_port_uri`, `eval_submit` / `poll_fd` / `drain_events`, and `#[must_use]` handles.
- `src/cache.rs` - `CacheKeyBuilder`, `CacheMountSpec`, 9 presets, `mount_cache_spec`, `mount_cache_specs`, and `mount_rust_workspace_caches`.
- `src/schema.rs` - AOT-generated Dagger `v1.0.1` GraphQL schema (`103/103` objects, `30/30` enums, `5/5` inputs, `1006/1006` fields).
- `src/v1.rs` - Simplified `v1` client wrappers and `mount_v1_cache_spec`.
- `src/scope.rs` - `ScopedDaggerClient` implementing Leased Scope invariants `I1`-`I12`.
- `src/resilience.rs` - `#![forbid(unsafe_code)]` `RetryPolicy` (`DAGGER_ERR_IO=12` only), `CircuitBreaker`, and `execute_graphql_resilient`.
- `examples/bench.rs` - Reproducible micro-benchmark driver invoked by `make sdk-bench`.

## Quick Usage

```rust
use dagger_client::cache::{CacheKeyBuilder, CacheMountSpec};
use dagger_client::{CryptoProfile, DaggerRuntime, schema};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    DaggerRuntime::init(CryptoProfile::Cnsa2Strict)?;
    let key = CacheKeyBuilder::new("acme.ci", "rust-1.100", "x86_64-unknown-linux-gnu")
        .variant("cargo-target")
        .build()?;
    let spec = CacheMountSpec::new(key, "/workspace/target", schema::CacheSharingMode::LOCKED);
    spec.validate()?;
    Ok(())
}
```

## Build & Test

HTTP loopback tests enforce fail-closed CNSA 2.0 session-token authentication, so pass a non-empty `DAGGER_SESSION_TOKEN` when running unit tests:

```sh
cd sdks/rust/dagger-client && DAGGER_SESSION_TOKEN=loopback-fixture cargo test --offline --locked
```

See [USING-THE-SDKS.md](../../docs/sdks/USING-THE-SDKS.md), [docs/sdks/README.md](../../docs/sdks/README.md), and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md).
