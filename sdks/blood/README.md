# Blood Dagger v1.0.1 SDK (`sdks/blood`)

Zone `Z3` zero-cryptography Blood (`0.0.27`) binding consuming the universal Zone `Z2` C11 ABI (`LIBDAGGER_1.2`, `0x00010200`, 34 exports) over both Rust (`liblibdagger_ffi`) and Zig (`libdagger_zig`) shared libraries.

## Install (`1.0.1-rc.6`)

Add the package directly from the Git tag:

```sh
blood pkg add https://github.com/ckodex-labs/dagger-stack.git \
  --name dagger --path=sdks/blood --tag=v1.0.1-rc.6 \
  --allow-ffi --caps=Clock,Env
```

Install the signed native library into `~/.local/lib/ckodex-dagger/<platform>/` (or set `DAGGER_LIB_PATH`). `Library.open_env()` checks `DAGGER_LIB_PATH` first, then falls back to `~/.local/lib/ckodex-dagger/<platform>/`.

## Key Modules

- `csrc/cabi_shim.c` and `csrc/include/dagger.h` - narrow C11 shim exporting the 35 `blood_dagger_*` entry points, generation-tagged handle tables, deferred `dlclose`/`FreeLibrary`, `D-02` cross-library handle affinity, and `dagger_secure_zero` secret scrubbing.
- `src/sys.blood` - `shareable extern service Sys` with private FFI bindings (zero `std.Unsafe`).
- `src/types.blood` - status codes, option/output structs, enums, and `DaggerError` (preserving receipt JSON and structured `GraphQlExecError` details on failure).
- `src/cache.blood` - `CacheMountSpec`, `validate_cache_mount`, `CacheMountSpec.key`, and 9 standard presets.
- `src/resilience.blood` - `is_retryable` (`STATUS_IO = 12` only), bounded `RetryPolicy` with splitmix64 jitter, and deterministic `CircuitBreaker` with single-probe half-open gating.
- `src/client.blood` - `linear struct` handles (`Library`, `Client`, `QueryBuilder`, `CancelToken`, `SecretHandle`, `Scope`), `Library.open_env()`, `eval_submit` / `eval_submit_with_cancel`, `GraphQlTransport` effect service, and `execute_graphql_resilient`.
- `src/schema.blood` - AOT-generated Dagger `v1.0.1` GraphQL schema (`103/103` objects, `30/30` enums, `5/5` inputs, `1006/1006` fields) using `std.json.Cursor`.

## Quick Usage

```blood
let lib = Library.open_env()?
let spec = cargo_registry_cache(.Some("acme"), .Some("rust-1.100"))
validate_cache_mount(spec)?
```

## Safety Guarantees

- **Zero crypto and zero `std.Unsafe` in Blood.** All TLS 1.3 (`MLKEM1024` / `SecP384r1MLKEM1024`), FIPS 140-3 POST, `ML-DSA-87` verification, and secret handling run inside Zone `Z2`.
- **Linear handles.** Every native resource is a `linear struct` consumed once by its close/free/release method.
- **Deferred unload.** Closing a `Library` waits until all child handles and active calls finish.
- **Cross-library affinity (`D-02`).** Mixing a `Client` from one backend with a `CancelToken` or `Scope` from another fails closed with `STATUS_INVALID_ARG`.
- **Volatile zeroization.** Secret staging buffers are scrubbed with `std.mem.volatile_zero` in Blood and `dagger_secure_zero` in `cabi_shim.c`.

## Regenerate Schema

```sh
cargo run --locked --manifest-path client-core/codegen/dagger-cabi-gen/Cargo.toml -- \
  --emit-blood specs/upstream/dagger-v1.0.1-introspection.json --out-dir sdks/blood/src
```

## Build & Test

```sh
cd client-core/rust && cargo build --locked -p libdagger-ffi --target-dir target-cabi
cd client-core/zig/libdagger-zig && zig build
cd sdks/blood && blood check && blood lint && DAGGER_REPO_ROOT="$(git rev-parse --show-toplevel)" blood test
```

See [USING-THE-SDKS.md](../../docs/sdks/USING-THE-SDKS.md) and [docs/sdks/README.md](../../docs/sdks/README.md) for the cross-SDK contract.
