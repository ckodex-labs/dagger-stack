# Zig Dagger v1.0.1 SDK (`sdks/zig`)

- **Trust Zone:** Z3 (Thin SDK & Generated Typed Builders)
- **Standalone Core (`src/sdk_core.zig`):** Re-exports the in-repo standalone `src/sdk_core.zig` module (zero sibling repository dependency) as `sdk` (`sdk.api`, `sdk.querybuilder`, `sdk.core.secrets`, `sdk.core.version` targeting Dagger `v1.0.1`).
- **Crypto Rule:** Zero cryptographic logic in `sdks/zig`; all TLS 1.3 (`TLS_AES_256_GCM_SHA384`, `MLKEM1024`/`SecP384r1MLKEM1024`), SPIFFE X.509-SVID rotation, RFC 8615 OIDC, and offline SLSA L3 verification run inside `client-core/zig/libdagger-zig` / `libdagger.so.1` via `CabiSession`.
- **Resilience & Memory Safety:** `src/resilience.zig` provides `RetryPolicy` (`DAGGER_ERR_IO=12` only, deterministic splitmix64 jitter), `CircuitBreaker` (with single-probe gating via `half_open_probe_in_flight` and `releaseProbe`), and `isRetryableStatus`; `src/dagger.zig` enforces `errdefer`, idempotent `deinit` (nulling pointers), and `std.crypto.secureZero` on secret buffers.
- **Offline Build & Test:** Standalone `zig build test` (local path dependency `../../client-core/zig/libdagger-zig` in `build.zig.zon`; zero network fetches). Standalone resilience tests: `zig test src/resilience.zig`.

See [docs/sdks/README.md](../../docs/sdks/README.md) and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md).
