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

## 4. Measured Results (ARM64 Darwin Workstation, `edabbafb`, `WARMUP=100`, `SAMPLES=1000`)

Exact measured latency and throughput recorded in [ci/bench/results/sdk-benchmarks.json](../../ci/bench/results/sdk-benchmarks.json) (`build_profile: "debug"` for C ABI native libraries; `release` for `wasm32-unknown-unknown` kernel):

- **Host:** Darwin `arm64` — ARM64 Darwin Workstation
- **Compilers:** Apple clang `21.0.0`, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `zig 0.17.1`, `go1.27.5`, Swift `6.4.4`, .NET `11.0.101`, Node `v26.12.1`, Python `3.9.6` (user SDK only)
- **Artifact sizes:** `liblibdagger_ffi.dylib` = `10,013,576` B (debug), `libdagger_zig.dylib` = `2,641,136` B (debug), `dagger_browser_kernel.wasm` = `2,031,534` B (release)

| SDK | Backend | `abi_version` (p50/p95/p99 µs, mean) | `fips_status` (p50/p95/p99 µs, ops/s) | `query_builder_roundtrip` (p50/p95/p99 µs, ops/s) | `cancel_token_lifecycle` (p50/p95/p99 µs, ops/s) | `scope_boot_status_shutdown` (p50/p95/p99 µs, ops/s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| C11 Baseline | `rust-ffi` | `0 / 0 / 1` (`0.022`) | `0 / 1 / 1` (`2.10M/s`) | `1 / 2 / 2` (`678k/s`) | `0 / 1 / 1` (`6.99M/s`) | `1 / 1 / 1` (`1.74M/s`) |
| C11 Baseline | `zig-cabi` | `0 / 0 / 1` (`0.017`) | `0 / 1 / 1` (`9.71M/s`) | `1 / 1 / 1` (`999k/s`) | `0 / 1 / 1` (`14.71M/s`) | `0 / 1 / 1` (`9.17M/s`) |
| Rust (`dagger-client`) | `rust-ffi` | `0.041 / 0.042 / 0.042` (`0.022`) | `0.208 / 0.209 / 0.333` (`5.13M/s`) | `0.916 / 0.958 / 0.959` (`1.11M/s`) | `0.208 / 0.209 / 0.209` (`5.17M/s`) | covered via `cabi_rust` |
| Go `purego` | `rust-ffi` | `0.208 / 0.250 / 0.333` (`0.218`) | `1.542 / 1.958 / 3.792` (`622k/s`) | `3.542 / 4.334 / 5.959` (`279k/s`) | `0.792 / 1.000 / 2.541` (`1.19M/s`) | `1.875 / 2.417 / 4.000` (`514k/s`) |
| Go `purego` | `zig-cabi` | `0.167 / 0.209 / 0.209` (`0.179`) | `0.875 / 1.083 / 2.959` (`1.08M/s`) | `2.583 / 3.166 / 4.958` (`369k/s`) | `0.583 / 0.625 / 2.084` (`1.57M/s`) | `1.042 / 1.459 / 2.917` (`869k/s`) |
| C# (.NET 11) | `rust-ffi` | `0 / 0.042 / 0.042` (`0.017`) | `0.125 / 0.166 / 0.375` (`8.26M/s`) | `0.834 / 0.959 / 2.166` (`1.13M/s`) | `0.208 / 0.209 / 0.375` (`4.69M/s`) | `34,631 / 67,115 / 89,573` (`26.3/s`) |
| C# (.NET 11) | `zig-cabi` | `0 / 0.042 / 0.042` (`0.016`) | `0.083 / 0.084 / 0.333` (`12.10M/s`) | `0.750 / 0.917 / 1.750` (`1.27M/s`) | `0.125 / 0.167 / 0.375` (`6.59M/s`) | `1,238 / 2,267 / 2,893` (`745.5/s`) |
| Python (CFFI) | `rust-ffi` | `0.209 / 0.250 / 0.291` (`0.219`) | `0.709 / 0.750 / 0.834` (`1.39M/s`) | `6.416 / 6.750 / 8.292` (`155k/s`) | `3.333 / 4.250 / 4.459` (`294k/s`) | covered via `cabi_rust` |
| Python (CFFI) | `zig-cabi` | `0.209 / 0.291 / 0.334` (`0.231`) | `0.667 / 0.709 / 0.750` (`1.49M/s`) | `6.125 / 6.500 / 7.959` (`161k/s`) | `3.125 / 3.292 / 4.166` (`315k/s`) | covered via `cabi_zig` |

### Browser / Node WASM Kernel (`wasm32-unknown-unknown`, release)

| Operation | Samples | p50 (µs) | p95 (µs) | p99 (µs) | Mean (µs) | Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `eval_rego_fips` (`regorus 0.15.0`) | `1000` | `67.250` | `105.542` | `139.167` | `72.439` | `13,805 ops/s` |
| `verify_merkle` (RFC 9162 SHA-384) | `1000` | `6.334` | `8.500` | `11.041` | `6.723` | `148,733 ops/s` |
| `verify_mldsa87` (pure-Rust FIPS 204) | `200` | `320.291` | `347.584` | `370.875` | `324.871` | `3,078 ops/s` |

> **Notes:**
> - **C# `scope_boot_status_shutdown`:** C# passes a non-zero `ShutdownDeadlineMs = 1000` and `SettleMs = 50` / `CancelMs = 50` / `AbortMs = 50` / `FinalizeMs = 50` / `ReleaseMs = 50` plan through `DaggerScopeBootOptions` (full 6-phase receipt & JSON marshaling), explaining the higher latency vs the minimal C11/Go struct probe.
> - **Swift 6 & Zig SDKs:** Verified functionally against both `rust-ffi` and `zig-cabi` backends via `swift test` and `zig build test`; dedicated standalone micro-benchmark drivers for Swift 6 and `sdks/zig` are not yet included in `ci/bench/run-sdk-benchmarks.sh`.
