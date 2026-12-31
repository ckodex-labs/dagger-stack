# ADR-0008: 100% Polyglot Schema Parity, Embedded Regorus, Browser WASM Kernel, and Dogfooded SSDLC Release

- **Status:** Accepted
- **Date:** 2026-12-16

## Context (Historical 2026-12-16 Baseline; see Update Note below)

Proving 100% parity with historical upstream Dagger `v1.0.0-beta.32` across every language surface (`rust`, `zig`, `python`, `go`, `swift`, and browser `wasm32`) while maintaining strict CNSA 2.0 cryptography (zero active 256-bit ECC, zero `chacha20`, zero `TLS 1.2`) required eliminating manual schema subsets, removing external `opa` subprocess assumptions inside runtime services and browser environments, and proving our own SDKs can drive an end-to-end SSDLC / SLSA Level 3 release pipeline.

## Decision (Historical 2026-12-16 Baseline)

1. **100% AOT Schema Parity (historical deleted `specs/upstream/verify_sdk_schema_coverage.py`; superseded by `ci/ckx-verify sdk-coverage`):** Extend `client-core/codegen/dagger-cabi-gen` (`--emit-rust`, `--emit-swift`, plus upstream Zig generation) to emit all `94` public GraphQL objects, `28` enums, `5` input objects, and `931` object fields from historical `dagger-v1.0.0-beta.32-introspection.json`, while verifying exact byte-for-byte lockstep between `specs/abi/dagger.h` and `sdks/swift/Sources/CDaggerABI/include/dagger.h`.
2. **Embedded Microsoft `regorus 0.15.0` Without `chacha20`:** Embed `regorus = { version = "0.15.0", default-features = false, features = ["no_std", "arc"] }` inside `services/ckodex-gate` (`POST /v1/evaluate-policy`) and `sdks/wasm-browser/kernel` so frozen Zone `Z0` policies (`fips_crypto.rego`, `zone_boundaries.rego`, `supply_chain.rego`) execute deterministically in-process with zero `rand`/`chacha20` crates in `Cargo.lock`.
3. **Zero-Dependency Browser WASM Kernel & Cockpit (`sdks/wasm-browser/`):** Compile a `#![forbid(unsafe_code)]` kernel (`wasm32-unknown-unknown`) exposing a minimal linear-memory C ABI (zero `wasm-bindgen`, zero npm dependencies) with in-browser `regorus` evaluation, pure-Rust FIPS 204 `ML-DSA-87` verification (`ml-dsa 0.1.3`), RFC 9162 SHA-384 Merkle proof checks, and live GraphQL job execution through a server-side token-isolated local session bridge (historical deleted `bridge.py`; superseded by `ckx-dagger studio`).
4. **Self-Hosting 7-Stage SSDLC / SLSA Level 3 Release Pipeline (`ci/ssdlc-pipeline`, `make release-dogfood`):** Dogfood `sdks/rust/dagger-client` against the live Dagger engine (historical `v1.0.0-beta.32`; now `v1.0.0` GA) (`Directory.withNewFile`, locked `CacheVolume`, hardened `Container`, scrubbed `set_secret`), emit **CycloneDX 1.7** + **SPDX 2.3** + **SLSA Provenance v1.0** + `ML-DSA-87` signed bundles + 7-stage RFC 9162 Merkle proofs, and cross-verify the resulting bundle in Swift 6 (`rust-ffi` & `zig-cabi`) and Browser V8 WebAssembly.

## Update Note (`v1.0.0-rc.2`)

- **Zero-Python Replacement:** `specs/upstream/verify_sdk_schema_coverage.py` and `sdks/wasm-browser/web/bridge.py` were replaced by `ci/ckx-verify sdk-coverage` and `services/ckx-dagger` (`ckx-dagger studio`), respectively.
- **Dagger `v1.0.0` GA Schema Parity:** Pinned `specs/upstream/dagger-v1.0.0-introspection.json` (`specs/upstream/UPSTREAM_PROVENANCE.json`) now totals `158` types and `1034` fields, with `ckx-verify sdk-coverage` enforcing 100% parity across **`101` public objects**, **`29` enums**, `5` input objects, and **`982` public object fields**.

## Update Note (`v1.0.1-rc.1`)

- **Dagger `v1.0.1` Schema Parity (8 SDKs):** Promoted `specs/upstream/dagger-v1.0.1-introspection.json` (`161` total / `153` non-builtin types, `1058` total fields). `ckx-verify sdk-coverage` now enforces 100% parity across **`103` public objects**, **`30` enums**, `5` input objects, and **`1006` public object fields** across Rust, Swift, C#, and Blood (plus Zig objects and enums).
