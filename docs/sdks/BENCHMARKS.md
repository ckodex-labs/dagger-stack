# Cross-SDK Benchmark Methodology & Results

Reproducible micro-benchmark harness comparing the universal Zone `Z2` C11 ABI (`rust-ffi` vs `zig-cabi`) across C11, Rust, Zig, Go `purego`, C# (.NET 11), and Python (CFFI), plus the standalone `wasm32-unknown-unknown` verification kernel.

Every benchmark driver fails closed on any non-`DAGGER_OK` status, null handle, empty output, or failed policy/signature verification.

---

## 1. Harness Architecture (`ci/bench/`)

The orchestration script is pure POSIX `sh` (invoking `python3` only to execute the `sdks/python-cffi` benchmark itself):

| File | Role |
| :--- | :--- |
| `ci/bench/run-sdk-benchmarks.sh` | Deterministic orchestrator (`WARMUP=100`, `SAMPLES=1000`); builds matching native & WASM libraries and writes JSON output |
| `ci/bench/cabi_bench.c` | Direct C11 baseline harness measuring `liblibdagger_ffi` (`rust-ffi`) and `libdagger_zig` (`zig-cabi`), including `eval_submit_loopback_roundtrip` |
| `sdks/rust/dagger-client/examples/bench.rs` | Thin Rust SDK micro-benchmark (`#![forbid(unsafe_code)]`, `--require-fips` aware) |
| `sdks/zig/src/bench.zig` | Standalone Zig SDK micro-benchmark (`zig build bench -Dbench-warmup=... -Dbench-samples=...`) |
| `ci/bench/bench_go.go` | Zero-CGo Go `purego` benchmark runner for both Rust and Zig backends |
| `sdks/csharp/tests/Ckodex.Dagger.Tests/Program.cs` | C# (.NET 11) `--bench` runner for both Rust and Zig backends |
| `ci/bench/bench_wasm.mjs` | Node/WASM benchmark runner for `eval_rego_fips`, `verify_merkle`, and `verify_mldsa87` |

### Commands

```sh
# Debug cross-backend parity (Rust vs Zig, non-FIPS dev) -> ci/bench/results/sdk-benchmarks.json
make sdk-bench

# Optimized release + live AWS-LC FIPS 4.3.0 (Rust + WASM) -> ci/bench/results/sdk-benchmarks-fips-release.json
make sdk-bench-fips-release
```

Both Zone `Z2` native cores enforce live FIPS 140-3 POST in non-debug builds:
- **Rust (`libdagger-ffi`):** passes on macOS with `--features fips` (AWS-LC FIPS 4.3.0).
- **Zig (`libdagger-zig`):** requires an active OpenSSL FIPS provider, which Homebrew OpenSSL `3.5.10` on macOS does not ship (tracked under `POAM-2026-03`).

---

## 2. Fixed Methodology

| Parameter | Value | Purpose |
| :--- | :--- | :--- |
| `WARMUP` | `100` iterations (`20` for loopback & `ML-DSA-87`) | Prime instruction caches, dynamic dispatch tables, and allocator arenas before sampling |
| `SAMPLES` | `1000` iterations (`200` for loopback & `ML-DSA-87`) | Collect stable tail percentiles |
| Execution Order | Deterministic sequential | Eliminates cross-SDK contention |
| Error Handling | Fail closed | Any error status, empty query, or failed proof aborts immediately with non-zero exit |
| Recorded Metadata | Git SHA, OS/CPU/arch, compiler versions, `build_profile`, `fips_mode`, `rust_only` | Ensures cross-run comparability |

### Benchmarked Operations

- **C11 ABI (`rust-ffi`, `zig-cabi`):**
  1. `abi_version`: `dagger_abi_version()` symbol-call overhead.
  2. `fips_status`: struct-out read and `module_name` marshaling.
  3. `query_builder_roundtrip`: `new` -> `select("container")` -> `arg_str("platform", "linux/arm64")` -> `build` -> free.
  4. `cancel_token_lifecycle`: `new` -> `cancel` -> `free`.
  5. `scope_boot_status_shutdown`: Leased Scope `I1`–`I12` boot, status query, and signed shutdown receipt (`ML-DSA-87` signing inside `rust-ffi`).
  6. `secret_set_release`: registers a 32-byte secret on a dummy `tls://bench.internal:1234` client handle (no socket opened) and releases it.
  7. `eval_submit_loopback_roundtrip` (`cabi_bench.c` only, `200` samples): `dagger_eval_submit("{version}")` -> POSIX `poll_fd` -> loopback TCP HTTP/1.1 responder -> `dagger_client_drain_events` -> free.
- **Browser / Node WASM (`sdks/wasm-browser`, `release`):**
  1. `eval_rego_fips`: embedded `regorus` policy evaluation on a CNSA 2.0 JSON input.
  2. `verify_merkle`: RFC 9162 SHA-384 inclusion proof verification (uses `artifacts/release/release-manifest.json` when present, otherwise a deterministic 4-leaf in-memory proof).
  3. `verify_mldsa87`: pure-Rust FIPS 204 `ML-DSA-87` signature verification (`200` samples).

---

## 3. Measured Results (`d0263b3b`, Apple M3 Max, `WARMUP=100`, `SAMPLES=1000`)

- **Host:** Darwin `arm64`, Apple M3 Max
- **Compilers:** Apple clang `21.0.0`, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `zig 0.17.1`, `go1.27.5`, Swift `6.4.4`, .NET `11.0.101`, Node `v26.12.1`, Python `3.9.6` (user SDK only)
- **Artifact sizes:**
  - `liblibdagger_ffi.dylib` (`release` + AWS-LC FIPS 4.3.0): `2,493,624` B (`2.49 MB`)
  - `liblibdagger_ffi.dylib` (`debug`, non-FIPS): `10,593,848` B (`10.59 MB`)
  - `libdagger_zig.dylib` (`debug`, non-FIPS): `2,816,880` B (`2.82 MB`)
  - `dagger_browser_kernel.wasm` (`release`): `2,074,790` B (`2.07 MB`)

### 3.1 Optimized Release + Live AWS-LC FIPS 4.3.0 (`ci/bench/results/sdk-benchmarks-fips-release.json`)

| SDK | Backend | `abi_version` (p50/p95/p99 µs, mean) | `fips_status` (p50/p95/p99 µs, ops/s) | `query_builder_roundtrip` (p50/p95/p99 µs, ops/s) | `cancel_token_lifecycle` (p50/p95/p99 µs, ops/s) | `scope_boot_status_shutdown` (p50/p95/p99 µs, ops/s) | `secret_set_release` (p50/p95/p99 µs, ops/s) | `eval_submit_loopback_roundtrip` (p50/p95/p99 µs, ops/s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| C11 Baseline | `rust-ffi` | `0 / 0 / 1` (`0.018`) | `0 / 0 / 1` (`40.0M/s`) | `0 / 1 / 1` (`2.46M/s`) | `0 / 1 / 1` (`8.93M/s`) | `991 / 2,008 / 2,460` (`899.0/s`) | `0 / 1 / 1` (`3.82M/s`) | `147 / 186 / 208` (`6,684.5/s`) |
| Rust (`dagger-client`) | `rust-ffi` | `0 / 0.042 / 0.042` (`0.017`) | `0.042 / 0.083 / 0.084` (`21.0M/s`) | `0.459 / 0.584 / 0.666` (`2.06M/s`) | `0.084 / 0.125 / 0.125` (`10.1M/s`) | covered via `cabi_rust` | `0.292 / 0.292 / 0.375` (`3.45M/s`) | covered via `cabi_rust` |
| Go `purego` | `rust-ffi` | `0.166 / 0.208 / 0.250` (`0.162`) | `0.209 / 0.292 / 0.667` (`3.93M/s`) | `1.625 / 2.292 / 3.709` (`544k/s`) | `0.625 / 0.833 / 2.334` (`1.44M/s`) | `1,007 / 1,832 / 2,546` (`907.7/s`) | `0.750 / 1.000 / 1.208` (`1.24M/s`) | covered via `cabi_rust` |
| C# (.NET 11) | `rust-ffi` | `0.041 / 0.042 / 0.042` (`0.027`) | `0.083 / 0.125 / 0.250` (`11.6M/s`) | `0.750 / 0.958 / 2.042` (`1.22M/s`) | `0.167 / 0.209 / 0.375` (`5.16M/s`) | `982 / 1,849 / 2,251` (`921.6/s`) | `0.458 / 0.583 / 0.625` (`2.16M/s`) | covered via `cabi_rust` |
| Python (CFFI) | `rust-ffi` | `0.292 / 0.375 / 0.417` (`0.308`) | `0.791 / 0.958 / 1.042` (`1.26M/s`) | `15.791 / 19.291 / 20.458` (`60.3k/s`) | `8.541 / 10.500 / 10.917` (`111k/s`) | `1,073 / 1,891 / 2,314` (`879.4/s`) | `10.750 / 12.750 / 47.417` (`83.1k/s`) | covered via `cabi_rust` |

### 3.2 Debug Cross-Backend Parity (`ci/bench/results/sdk-benchmarks.json`, `--non-fips-dev`)

| SDK | Backend | `abi_version` (p50/p95/p99 µs, mean) | `fips_status` (p50/p95/p99 µs, ops/s) | `query_builder_roundtrip` (p50/p95/p99 µs, ops/s) | `cancel_token_lifecycle` (p50/p95/p99 µs, ops/s) | `scope_boot_status_shutdown` (p50/p95/p99 µs, ops/s) | `secret_set_release` (p50/p95/p99 µs, ops/s) | `eval_submit_loopback_roundtrip` (p50/p95/p99 µs, ops/s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| C11 Baseline | `rust-ffi` | `0 / 0 / 1` (`0.018`) | `0 / 0 / 1` (`20.0M/s`) | `1 / 2 / 2` (`717k/s`) | `1 / 1 / 1` (`1.42M/s`) | `37,810 / 73,010 / 88,598` (`24.4/s`) | `2 / 2 / 2` (`600k/s`) | `168 / 217 / 244` (`5,978.7/s`) |
| C11 Baseline | `zig-cabi` | `0 / 0 / 1` (`0.020`) | `0 / 0 / 1` (`38.5M/s`) | `1 / 2 / 2` (`791k/s`) | `0 / 1 / 1` (`7.52M/s`) | `1,381 / 2,515 / 3,198` (`663.4/s`) | `1 / 1 / 1` (`1.77M/s`) | `161 / 201 / 211` (`6,303.0/s`) |
| Rust (`dagger-client`) | `rust-ffi` | `0 / 0.042 / 0.042` (`0.019`) | `0.167 / 0.208 / 0.250` (`6.00M/s`) | `1.625 / 1.750 / 1.791` (`607k/s`) | `0.750 / 0.833 / 0.875` (`1.32M/s`) | covered via `cabi_rust` | `1.709 / 2.084 / 2.208` (`568k/s`) | covered via `cabi_rust` |
| Zig SDK (`zig-sdk`) | `zig-cabi` | `0 / 0 / 1` (`0.041`) | `0 / 0 / 1` (`26.3M/s`) | n/a (pure Zig builder) | `0 / 1 / 1` (`6.41M/s`) | `1,462 / 2,600 / 3,337` (`636.8/s`) | `1 / 1 / 1` (`1.65M/s`) | covered via `cabi_zig` |
| Go `purego` | `rust-ffi` | `0.167 / 0.209 / 0.291` (`0.177`) | `0.291 / 0.375 / 0.833` (`3.28M/s`) | `2.833 / 3.792 / 5.084` (`332k/s`) | `1.292 / 1.667 / 3.291` (`725k/s`) | `37,651 / 71,764 / 96,692` (`24.2/s`) | `2.292 / 2.917 / 3.167` (`409k/s`) | covered via `cabi_rust` |
| Go `purego` | `zig-cabi` | `0.167 / 0.167 / 0.250` (`0.168`) | `0.250 / 0.292 / 1.375` (`3.85M/s`) | `2.667 / 3.250 / 4.833` (`359k/s`) | `0.625 / 0.708 / 1.875` (`1.53M/s`) | `1,335 / 2,460 / 3,258` (`675.9/s`) | `1.042 / 1.375 / 1.625` (`886k/s`) | covered via `cabi_zig` |
| C# (.NET 11) | `rust-ffi` | `0.041 / 0.042 / 0.042` (`0.031`) | `0.125 / 0.167 / 0.417` (`5.39M/s`) | `1.875 / 2.083 / 3.583` (`515k/s`) | `0.792 / 0.875 / 1.416` (`1.18M/s`) | `37,178 / 75,094 / 102,071` (`24.1/s`) | `1.875 / 1.959 / 2.125` (`533k/s`) | covered via `cabi_rust` |
| C# (.NET 11) | `zig-cabi` | `0.041 / 0.042 / 0.042` (`0.030`) | `0.083 / 0.125 / 0.292` (`7.31M/s`) | `1.667 / 1.834 / 3.250` (`578k/s`) | `0.208 / 0.250 / 0.458` (`4.49M/s`) | `1,322 / 2,497 / 3,159` (`695.5/s`) | `0.750 / 0.875 / 1.000` (`1.30M/s`) | covered via `cabi_zig` |
| Python (CFFI) | `rust-ffi` | `0.292 / 0.333 / 0.375` (`0.287`) | `0.792 / 0.875 / 1.000` (`1.22M/s`) | `17.042 / 17.500 / 18.500` (`58.4k/s`) | `9.333 / 11.083 / 11.875` (`104k/s`) | `37,972 / 75,294 / 92,570` (`23.8/s`) | `12.375 / 15.500 / 17.083` (`73.5k/s`) | covered via `cabi_rust` |
| Python (CFFI) | `zig-cabi` | `0.333 / 0.417 / 0.459` (`0.328`) | `0.792 / 1.000 / 1.084` (`1.22M/s`) | `16.833 / 20.542 / 21.750` (`56.9k/s`) | `7.875 / 10.000 / 10.209` (`122k/s`) | `1,359 / 2,609 / 3,183` (`667.1/s`) | `10.875 / 13.959 / 23.917` (`80.2k/s`) | covered via `cabi_zig` |

### 3.3 Browser / Node WASM Kernel (`wasm32-unknown-unknown`, `release`)

| Operation | Samples | p50 (µs) | p95 (µs) | p99 (µs) | Mean (µs) | Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `eval_rego_fips` (`regorus`) | `1000` | `1,130.8` | `1,277.3` | `1,320.8` | `1,151.0` | `868.8 ops/s` |
| `verify_merkle` (RFC 9162 SHA-384) | `1000` | `5.750` | `9.167` | `14.584` | `6.499` | `153,863.7 ops/s` |
| `verify_mldsa87` (pure-Rust FIPS 204) | `200` | `350.250` | `425.375` | `472.375` | `359.154` | `2,784.3 ops/s` |

*(Numbers above are from the `sdk-benchmarks-fips-release.json` run; `sdk-benchmarks.json` recorded `1,141.1 µs`, `5.750 µs`, and `336.9 µs` p50 respectively.)*

---

## 4. Scope and Exclusions

What these benchmarks **do not** measure:

- Live Dagger `v1.0.1` engine / Docker container execution latency.
- Remote TLS 1.3 + `ML-KEM-1024` / `SecP384r1MLKEM1024` network handshake throughput.
- `dagger-lb-rs` / `dagger-lb-zig` L7 proxy throughput.
- Standalone benchmark drivers for Swift 6 and Blood (both are covered functionally by `make test-all` / `make test-blood-sdk`).
- Zig `ReleaseSafe` + `-Dfips=true` on macOS (requires a host OpenSSL FIPS provider; see `POAM-2026-03`).
- `docs/architecture/visuals/02_sdk_benchmark_multiples.html` remains labeled as the historical `ce69cfed` debug capture.
