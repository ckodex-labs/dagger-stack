# Zig Dagger 1.0 SDK (`sdks/zig`)

- **Trust Zone:** Z3 (Thin SDK & Generated Typed Builders)
- **Canonical SDK Reuse:** Re-exports `dagger_sdk` from sibling `../ckodex-dagger-sdk-zig/dagger.zig/sdk/lib` ([ckodex-dagger-sdk-zig](https://github.com/ckodex-labs/ckodex-dagger-sdk-zig)) as `sdk` (`sdk.api`, `sdk.querybuilder`, `sdk.module`, `sdk.core.secrets`, `sdk.core.version`), eliminating duplicated client/builder code inside `dagger-stack`.
- **Crypto Rule:** Zero cryptographic logic in `sdks/zig`; all TLS 1.3 (`TLS_AES_256_GCM_SHA384`, `MLKEM1024`/`SecP384r1MLKEM1024`), SPIFFE X.509-SVID rotation, RFC 8615 OIDC, and offline SLSA L3 verification run inside `client-core/zig/libdagger-zig` / `libdagger.so.1` via `CabiSession`.
- **Resilience & Memory Safety:** `src/resilience.zig` provides `RetryPolicy` (`DAGGER_ERR_IO=12` only), `CircuitBreaker`, and `isRetryableStatus`; `src/dagger.zig` enforces `errdefer`, idempotent `deinit` (nulling pointers), and `std.crypto.secureZero` on secret buffers.
- **Offline Build & Test:** `zig build test` (`.dependencies` path-pinned locally; zero network fetches). Standalone resilience tests: `zig test src/resilience.zig`.

See [docs/sdks/README.md](../../docs/sdks/README.md) and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md).
