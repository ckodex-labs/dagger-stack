# ADR-0008: 100% Polyglot Schema Parity, Embedded Regorus, Browser WASM Kernel, and Dogfooded SSDLC Release

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Proving 100% parity with upstream Dagger `v1.0.0-beta.32` across every language surface (`rust`, `zig`, `python`, `go`, `swift`, and browser `wasm32`) while maintaining strict CNSA 2.0 cryptography (zero active 256-bit ECC, zero `chacha20`, zero `TLS 1.2`) required eliminating manual schema subsets, removing external `opa` subprocess assumptions inside runtime services and browser environments, and proving our own SDKs can drive an end-to-end SSDLC / SLSA Level 3 release pipeline.

## Decision

1. **100% AOT Schema Parity (`specs/upstream/verify_sdk_schema_coverage.py`):** Extend `client-core/codegen/dagger-cabi-gen` (`--emit-rust`, `--emit-swift`, plus upstream Zig generation) to emit all `94` public GraphQL objects, `28` enums, `5` input objects, and `931` object fields from `dagger-v1.0.0-beta.32-introspection.json`, while verifying exact byte-for-byte lockstep between `specs/abi/dagger.h` and `sdks/swift/Sources/CDaggerABI/include/dagger.h`.
2. **Embedded Microsoft `regorus 0.15.0` Without `chacha20`:** Embed `regorus = { version = "0.15.0", default-features = false, features = ["no_std", "arc"] }` inside `services/ckodex-gate` (`POST /v1/evaluate-policy`) and `sdks/wasm-browser/kernel` so frozen Zone `Z0` policies (`fips_crypto.rego`, `zone_boundaries.rego`, `supply_chain.rego`) execute deterministically in-process with zero `rand`/`chacha20` crates in `Cargo.lock`.
3. **Zero-Dependency Browser WASM Kernel & Cockpit (`sdks/wasm-browser/`):** Compile a `#![forbid(unsafe_code)]` kernel (`wasm32-unknown-unknown`) exposing a minimal linear-memory C ABI (zero `wasm-bindgen`, zero npm dependencies) with in-browser `regorus` evaluation, pure-Rust FIPS 204 `ML-DSA-87` verification (`ml-dsa 0.1.3`), RFC 9162 SHA-384 Merkle proof checks, and live GraphQL job execution through a server-side token-isolated local session bridge (`bridge.py`).
4. **Self-Hosting 7-Stage SSDLC / SLSA Level 3 Release Pipeline (`ci/ssdlc-pipeline`, `make release-dogfood`):** Dogfood `sdks/rust/dagger-client` against the live Dagger `v1.0.0-beta.32` engine (`Directory.withNewFile`, locked `CacheVolume`, hardened `Container`, scrubbed `set_secret`), emit **CycloneDX 1.7** + **SPDX 2.3** + **SLSA Provenance v1.0** + `ML-DSA-87` signed bundles + 7-stage RFC 9162 Merkle proofs, and cross-verify the resulting bundle in Swift 6 (`rust-ffi` & `zig-cabi`) and Browser V8 WebAssembly.
