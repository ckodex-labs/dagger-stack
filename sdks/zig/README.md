# Zig Dagger v1.0.1 SDK (`sdks/zig`)

- **Trust Zone:** `Z3` (Thin SDK & Generated Typed Builders)
- **Crypto Rule:** Zero cryptographic logic in `sdks/zig`; all TLS 1.3 (`TLS_AES_256_GCM_SHA384`, `MLKEM1024`/`SecP384r1MLKEM1024`), SPIFFE X.509-SVID rotation, RFC 8615 OIDC, and offline SLSA L3 verification run inside `client-core/zig/libdagger-zig` / `libdagger.so.1` via `CabiSession`.

## Install (`1.0.1-rc.6`)

Fetch the self-contained release tarball (includes `vendor/libdagger-zig`, `fixtures/`, and `abi/`):

```sh
zig fetch --save=dagger_zig_sdk https://ckodex-labs.github.io/dagger-stack/sdks/ckodex-dagger-sdk-zig-1.0.1-rc.6.tar.gz
```

## Key Modules

- `src/sdk_core.zig` - Standalone in-repo Dagger `v1.0.1` core (`sdk.api`, `sdk.querybuilder`, `sdk.core.secrets`, `sdk.core.version`).
- `src/dagger.zig` - `CabiSession`, `CabiScope` (`I1`-`I12`), `parseSessionPortUri`, `dagger_eval_submit`, `errdefer` cleanup, idempotent `deinit`, and `std.crypto.secureZero` scrubbing.
- `src/cache.zig` - `CacheMountSpec`, `validateCacheMount`, 9 presets, `buildCacheVolume`, and cache mounting helpers.
- `src/graphql_errors.zig` - Structured `GraphQlExecError` (`cmd`, `exit_code`, `stdout`, `stderr`) parser via `findExecError`.
- `src/resilience.zig` - `RetryPolicy` (`DAGGER_ERR_IO=12` only, splitmix64 jitter), `CircuitBreaker`, and `isRetryableStatus`.
- `src/gen.zig` - AOT-generated Dagger `v1.0.1` typed schema bindings.

## Quick Usage

```zig
const std = @import("std");
const cache = @import("cache.zig");
const dagger = @import("dagger.zig");

pub fn example(allocator: std.mem.Allocator) !void {
    const uri = try dagger.parseSessionPortUri(allocator, "8080");
    defer allocator.free(uri);
    const spec = try cache.cargoRegistryCache("acme:rust-1.100:x86_64");
    try cache.validateCacheMount(spec);
}
```

## Build & Test

Standalone offline tests (local path dependency `../../client-core/zig/libdagger-zig` in `build.zig.zon`, zero network fetches):

```sh
cd sdks/zig && zig build test
zig test src/resilience.zig
```

See [USING-THE-SDKS.md](../../docs/sdks/USING-THE-SDKS.md), [docs/sdks/README.md](../../docs/sdks/README.md), and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md).
