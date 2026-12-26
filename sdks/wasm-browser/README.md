# Browser / Node WASM SDK (`sdks/wasm-browser`)

Zero-network `wasm32-unknown-unknown` verification kernel and JavaScript host adapter for air-gapped policy evaluation, `ML-DSA-87` attestation verification, `RFC 9162` Merkle proof checking, and the local Trace & Cache-Diff Studio cockpit.

## Layout

- `kernel/` — `#![forbid(unsafe_code)]` Rust crate (`dagger-browser-kernel`) embedding `fips_crypto.rego`, `zone_boundaries.rego`, `supply_chain.rego`, and `leased_scope.rego` via Microsoft `regorus 0.15.0`, plus pure-Rust FIPS 204 `ml-dsa 0.1.3` verification and SHA-384 Merkle checks.
- `web/dagger-wasm.mjs` — JS/Node host loader with `MAX_WASM_INPUT_BYTES` (2 MiB), `MAX_RESPONSE_BYTES`, `AbortSignal`/timeout enforcement, `RetryPolicy`, `CircuitBreaker`, and `executeWithResilience(...)`.
- `web/cockpit.mjs` & `web/index.html` — Local air-gapped verification cockpit (`DAGGER_SESSION_TOKEN` stays server-side in `ckx-dagger studio`).
- `web/test_wasm_browser.mjs` — Offline verification suite covering Rego, query building, URI validation, trace diff, leased scope, DoS bounds, and resilience.

## Safety & Hardening

- **Input bounds:** `MAX_WASM_INPUT_BYTES = 2 * 1024 * 1024` (2 MiB) and iterative string-aware `MAX_JSON_DEPTH = 64` guard every exported JSON entrypoint against OOM and stack-exhaustion DoS.
- **Fail-closed resilience:** `isRetryableHttpStatus` rejects retries on HTTP `400`, `401`, `403`, `404`, and security policy denials.
- **Linear-memory safety:** `wasm_dealloc` is paired in `try/finally` blocks, and memory views are refreshed after each allocation.

## Build & Test

```sh
cd sdks/wasm-browser/kernel && cargo test --offline --locked
cd sdks/wasm-browser/kernel && cargo build --offline --locked --target wasm32-unknown-unknown --release --target-dir target-wasm
node sdks/wasm-browser/web/test_wasm_browser.mjs
```

See [docs/sdks/README.md](../../docs/sdks/README.md), [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md), and [BENCHMARKS.md](../../docs/sdks/BENCHMARKS.md).
