# Browser / Node WASM SDK (`sdks/wasm-browser`)

Zero-network `wasm32-unknown-unknown` verification kernel and JavaScript host adapter for air-gapped policy evaluation, `ML-DSA-87` attestation verification, `RFC 9162` Merkle proof checking, and the local Trace & Cache-Diff Studio cockpit.

## Install (`1.0.1-rc.6`)

The npm tarball bundles the prebuilt `.wasm` kernel so `DaggerWasmKernel.loadBundled()` works zero-config:

```sh
npm install --@ckodex:registry=https://ckodex-labs.github.io/dagger-stack/npm/ @ckodex/dagger-wasm@1.0.1-rc.6
```

Or install the tarball directly for offline mirrors:

```sh
npm install https://ckodex-labs.github.io/dagger-stack/npm/ckodex-dagger-wasm-1.0.1-rc.6.tgz
```

## Layout & Key APIs

- `kernel/` - `#![forbid(unsafe_code)]` Rust crate (`dagger-browser-kernel`) embedding `fips_crypto.rego`, `zone_boundaries.rego`, `supply_chain.rego`, and `leased_scope.rego` via Microsoft `regorus 0.15.0`, plus pure-Rust FIPS 204 `ml-dsa 0.1.3` verification and SHA-384 Merkle checks.
- `web/dagger-wasm.mjs` - JS/Node host loader exporting `DaggerWasmKernel.loadBundled()`, `DaggerWasmKernel.loadFromBytes()`, `parseSessionPortUri`, `validateCacheMountSpec`, 9 cache presets, `MAX_WASM_INPUT_BYTES` (2 MiB), `MAX_RESPONSE_BYTES`, `AbortSignal`/timeout enforcement, `RetryPolicy`, `CircuitBreaker`, and `executeWithResilience(...)`.
- `web/cockpit.mjs` & `web/index.html` - Local air-gapped verification cockpit (`DAGGER_SESSION_TOKEN` stays server-side in `ckx-dagger studio`).
- `web/test_wasm_browser.mjs` - Offline verification suite covering Rego, query building, URI validation, cache helpers, trace diff, leased scope, DoS bounds, and resilience.

## Quick Usage

```js
import { DaggerWasmKernel, parseSessionPortUri, validateCacheMountSpec } from "@ckodex/dagger-wasm";

const kernel = await DaggerWasmKernel.loadBundled();
console.log(kernel.info());
console.log(parseSessionPortUri("8080"));
console.log(validateCacheMountSpec({ key: "acme:node:linux", mountPath: "/root/.cache/pip", sharing: "SHARED" }));
```

## Build & Test

```sh
cd sdks/wasm-browser/kernel && cargo test --offline --locked
cd sdks/wasm-browser/kernel && cargo build --offline --locked --target wasm32-unknown-unknown --release --target-dir target-wasm
node sdks/wasm-browser/web/test_wasm_browser.mjs
```

See [USING-THE-SDKS.md](../../docs/sdks/USING-THE-SDKS.md), [docs/sdks/README.md](../../docs/sdks/README.md), [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md), and [BENCHMARKS.md](../../docs/sdks/BENCHMARKS.md).
