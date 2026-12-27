# Cross-SDK Benchmark Methodology & Results

Reproducible micro-benchmark harness comparing the universal Zone `Z2` C11 ABI (`rust-ffi` vs `zig-cabi`) across all seven SDKs plus the standalone `wasm32-unknown-unknown` verification kernel.

---

## 1. Harness Architecture (`ci/bench/`)

The orchestration script is pure POSIX `sh` (invoking `python3` only to execute the `sdks/python-cffi` benchmark itself):

| File | Role |
| :--- | :--- |
| `ci/bench/run-sdk-benchmarks.sh` | Deterministic orchestrator (`WARMUP=100`, `SAMPLES=1000`); writes `ci/bench/results/sdk-benchmarks.json` (also runs the inline `python3 -c` user-SDK benchmark against `sdks/python-cffi/libdagger_client.py`) |
| `ci/bench/cabi_bench.c` | Direct C11 baseline harness measuring `liblibdagger_ffi` (`rust-ffi`) and `libdagger_zig` (`zig-cabi`) |
| `sdks/rust/dagger-client/examples/bench.rs` | Thin Rust SDK micro-benchmark (`#![forbid(unsafe_code)]`) |
| `ci/bench/bench_go.go` | Zero-CGo Go `purego` benchmark runner for both Rust and Zig backends |
| `sdks/csharp/tests/Ckodex.Dagger.Tests/Program.cs` | C# (.NET 11) `--bench` runner for both Rust and Zig backends |
| `ci/bench/bench_wasm.mjs` | Node/WASM benchmark runner for `eval_rego_fips`, `verify_merkle`, and `verify_mldsa87` |

Invoke the full suite via:

```sh
make sdk-bench
```

---

## 2. Fixed Methodology

| Parameter | Value | Purpose |
| :--- | :--- | :--- |
| `WARMUP` | `100` iterations | Prime instruction caches, dynamic dispatch tables, and allocator arenas before sampling |
| `SAMPLES` | `1000` iterations | Collect sufficient sample count for stable tail percentiles |
| Execution Order | Deterministic sequential | Eliminates scheduler noise and cross-SDK contention |
| Reported Metrics | `p50`, `p95`, `p99` (µs), throughput (`ops/sec`), artifact size (bytes) | Captures both median FFI overhead and tail latency spikes |
| Recorded Metadata | Git SHA, OS/CPU/arch, compiler versions, build profile (`release`/`debug`) | Ensures cross-run comparability and hardware envelope attribution |

### Benchmarked Operations

- **C11 ABI Backends (`rust-ffi`, `zig-cabi`) across C11, Rust, Go `purego`, C# (.NET 11), and Python (CFFI):**
  1. `abi_version` — baseline symbol-call overhead (`dagger_abi_version()`).
  2. `fips_status` — struct-out read and `module_name` marshaling (`dagger_fips_status()`).
  3. `query_builder_roundtrip` — handle alloc, `select`, `build`, `dagger_bytes_free`, and handle free.
  4. `cancel_token_lifecycle` — `new`, `cancel`, and `free`.
  5. `scope_boot_status_shutdown` — Leased Scope `I1`–`I12` boot, status query, and phased shutdown receipt (C11, Go `purego`, and C# runners).
- **Browser / Node WASM (`sdks/wasm-browser`):**
  1. `eval_rego_fips` — embedded Microsoft `regorus 0.15.0` policy evaluation.
  2. `verify_merkle` — `RFC 9162` SHA-384 inclusion proof verification.
  3. `verify_mldsa87` — pure-Rust FIPS 204 `ML-DSA-87` signature verification (`200` samples).

---

## 3. Hardware Envelope & Output Schema

Every run writes machine-readable JSON (`schema: "ckodex.dagger.sdk-benchmarks.v1"`) to [ci/bench/results/sdk-benchmarks.json](../../ci/bench/results/sdk-benchmarks.json):

- `schema`, `git_sha`, `build_profile`
- `methodology`: `{ warmup, samples, order[] }`
- `host`: `{ os, arch, cpu }`
- `compilers`: `{ cc, rustc, zig, go, swift, dotnet, node, python3_sdk_only }`
- `artifact_sizes_bytes`: `{ rust_libdagger_ffi, zig_libdagger_zig, wasm_browser_kernel }`
- `benchmarks`: `{ cabi_rust, cabi_zig, rust_sdk, go_purego_rust, go_purego_zig, csharp_rust, csharp_zig, python_rust, python_zig, wasm_browser }` (each row: `{ backend, sdk, operation, samples, p50_us, p95_us, p99_us, min_us, max_us, mean_us, ops_per_sec }`)

---

## 4. Measured Results (ARM64 Darwin Workstation, `ce69cfed`, `WARMUP=100`, `SAMPLES=1000`)

Exact measured latency and throughput recorded in [ci/bench/results/sdk-benchmarks.json](../../ci/bench/results/sdk-benchmarks.json) (`build_profile: "debug"` for C ABI native libraries; `release` for `wasm32-unknown-unknown` kernel):

- **Host:** Darwin `arm64` — ARM64 Darwin Workstation
- **Compilers:** Apple clang `21.0.0`, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `zig 0.17.1`, `go1.27.5`, Swift `6.4.4`, .NET `11.0.101`, Node `v26.12.1`, Python `3.9.6` (user SDK only)
- **Artifact sizes:** `liblibdagger_ffi.dylib` = `10,047,544` B (`10.05 MB`, debug), `libdagger_zig.dylib` = `2,641,168` B (`2.64 MB`, debug), `dagger_browser_kernel.wasm` = `2,031,588` B (`2.03 MB`, release)

| SDK | Backend | `abi_version` (p50/p95/p99 µs, mean) | `fips_status` (p50/p95/p99 µs, ops/s) | `query_builder_roundtrip` (p50/p95/p99 µs, ops/s) | `cancel_token_lifecycle` (p50/p95/p99 µs, ops/s) | `scope_boot_status_shutdown` (p50/p95/p99 µs, ops/s) | `secret_set_release` (p50/p95/p99 µs, ops/s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| C11 Baseline | `rust-ffi` | `0 / 0 / 1` (`0.018`) | `0 / 1 / 1` (`14.71M/s`) | `4 / 6 / 45` (`129k/s`) | `0 / 1 / 1` (`1.86M/s`) | `116,955 / 389,335 / 654,050` (`6.5/s`) | `2 / 3 / 24` (`324k/s`) |
| C11 Baseline | `zig-cabi` | `0 / 0 / 1` (`0.020`) | `0 / 0 / 1` (`35.71M/s`) | `1 / 2 / 2` (`829k/s`) | `0 / 1 / 1` (`12.35M/s`) | `1,579 / 17,412 / 133,975` (`181.7/s`) | `1 / 1 / 1` (`1.68M/s`) |
| Rust (`dagger-client`) | `rust-ffi` | `0.041 / 0.042 / 0.042` (`0.021`) | `0.167 / 0.209 / 0.209` (`5.36M/s`) | `0.875 / 0.917 / 0.959` (`1.13M/s`) | `0.167 / 0.209 / 0.250` (`5.46M/s`) | covered via `cabi_rust` | covered via `cabi_rust` |
| Go `purego` | `rust-ffi` | `0.375 / 0.417 / 0.750` (`0.387`) | `0.625 / 0.709 / 3.292` (`1.47M/s`) | `2.917 / 3.500 / 4.833` (`332k/s`) | `0.667 / 0.750 / 2.125` (`1.40M/s`) | `37,599 / 89,499 / 160,706` (`22.1/s`) | `1.500 / 1.708 / 2.583` (`630k/s`) |
| Go `purego` | `zig-cabi` | `0.166 / 0.209 / 0.250` (`0.160`) | `0.208 / 0.250 / 1.375` (`4.15M/s`) | `2.250 / 2.917 / 4.125` (`425k/s`) | `0.542 / 0.708 / 1.875` (`1.75M/s`) | `1,279 / 2,439 / 2,977` (`720.0/s`) | `0.917 / 1.167 / 1.291` (`1.04M/s`) |
| C# (.NET 11) | `rust-ffi` | `0 / 0.042 / 0.042` (`0.017`) | `0.125 / 0.167 / 0.292` (`8.19M/s`) | `0.875 / 1.000 / 2.459` (`1.11M/s`) | `0.208 / 0.250 / 0.458` (`4.44M/s`) | `36,842 / 79,845 / 132,958` (`23.6/s`) | covered via `cabi_rust` |
| C# (.NET 11) | `zig-cabi` | `0 / 0.042 / 0.042` (`0.016`) | `0.083 / 0.084 / 0.292` (`12.09M/s`) | `0.791 / 0.834 / 1.750` (`1.25M/s`) | `0.125 / 0.167 / 0.334` (`6.47M/s`) | `1,283 / 2,411 / 3,157` (`715.4/s`) | covered via `cabi_zig` |
| Python (CFFI) | `rust-ffi` | `0.209 / 0.291 / 0.333` (`0.230`) | `0.750 / 0.833 / 0.958` (`1.35M/s`) | `6.666 / 7.000 / 8.292` (`150k/s`) | `3.541 / 4.334 / 4.625` (`273k/s`) | covered via `cabi_rust` | covered via `cabi_rust` |
| Python (CFFI) | `zig-cabi` | `0.209 / 0.291 / 0.333` (`0.229`) | `0.667 / 0.791 / 0.875` (`1.47M/s`) | `6.542 / 8.125 / 8.750` (`146k/s`) | `3.166 / 3.291 / 3.375` (`316k/s`) | covered via `cabi_zig` | covered via `cabi_zig` |

### Browser / Node WASM Kernel (`wasm32-unknown-unknown`, release)

| Operation | Samples | p50 (µs) | p95 (µs) | p99 (µs) | Mean (µs) | Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `eval_rego_fips` (`regorus 0.15.0`) | `1000` | `72.000` | `132.666` | `159.833` | `78.453` | `12,747 ops/s` |
| `verify_merkle` (RFC 9162 SHA-384) | `1000` | `6.750` | `9.917` | `17.791` | `7.428` | `134,630 ops/s` |
| `verify_mldsa87` (pure-Rust FIPS 204) | `200` | `341.667` | `433.250` | `3,332.125` | `422.705` | `2,366 ops/s` |

> **Notes:**
> - **`scope_boot_status_shutdown`:** C11, Go `purego`, and C# execute the full 6-phase Leased Scope boot, status query, and signed shutdown receipt lifecycle (incl. `ML-DSA-87` signing inside `rust-ffi`, explaining the higher latency vs `zig-cabi` on unoptimized debug builds).
> - **Swift 6 & Zig SDKs:** Verified functionally against both `rust-ffi` and `zig-cabi` backends via `swift test` and `zig build test`; dedicated standalone micro-benchmark drivers for Swift 6 and `sdks/zig` are not yet included in `ci/bench/run-sdk-benchmarks.sh`.
