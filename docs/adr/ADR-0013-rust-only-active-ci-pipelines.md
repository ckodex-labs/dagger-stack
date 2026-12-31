# ADR-0013: Retire Go CI Modules in Favor of Rust SDK-Only Active CI Pipelines

- **Status:** Accepted
- **Date:** 2026-12-31
- **Zone:** Z4 (`ci/`, `deploy/`, `.github/workflows/`)
- **Related:** ADR-0001, ADR-0007, ADR-0008, ADR-0011

## Context

Prior to `v1.0.1-rc.2`, the repository maintained two parallel CI implementations:

1. Six generated Go CI modules under `ci/modules/` (`rust-ci`, `zig-ci`, `build-fips`,
   `verify-parity`, `release-bundle`, `parity-watch`) tied to `[sdks.go]` in `ci/dagger.toml`.
2. Native Rust pipelines (`ci/ssdlc-pipeline` and `ci/ckx-verify`) that dogfood
   `sdks/rust/dagger-client`, `ckodex-gate` (embedded Regorus), `aws-lc-rs`, and
   `ML-DSA-87` receipts directly.

Maintaining both stacks created duplicate maintenance, stale codegen drift, and Go module
release artifacts that contradicted the platform decision to run active CI exclusively on
the Rust SDK.

## Decision

1. Remove all six Go CI modules under `ci/modules/` and remove `[sdks.go]` from
   `ci/dagger.toml` and `ci/dagger.lock`.
2. Consolidate hermetic Cargo/Git environment pins, FIPS build flags, Dagger 1.0
   workspace/cache invariants (`WorkspaceDirectoryOpts`, `CacheSharingModeLocked`),
   and supply-chain verification markers into `ci/ssdlc-pipeline::policy`.
3. Keep `ci/ssdlc-pipeline` and `ci/ckx-verify` as the sole active CI pipelines in
   `ci/dagger.toml` and in the `module-package` release catalog.
4. Keep `sdks/go-purego` and all other polyglot SDKs completely intact and tested in CI
   for external SDK consumers.
5. Enforce this boundary via `ckx-verify sanity-gates` (`SC-02`), which fails closed if
   `ci/modules/` returns, if `ci/dagger.toml` re-adds `[sdks.go]`, or if
   `sdks/go-purego/go.mod` is removed.

## Consequences

- Release catalogs ship Rust CI pipeline crates (`ssdlc-pipeline`, `ckx-verify`) plus
  static SDK/WASM modules, with zero Go CI module tarballs.
- All Go CI module vet/test/fmt loops are removed from `Makefile` and GitHub Actions;
  `sdks/go-purego` vet/fmt/test/Windows cross-compile checks remain active.
- `ci/qualify/rust-1.101/custodian-verify.go` validates hermetic pins against
  `ci/ssdlc-pipeline/src/lib.rs` and `ci/dagger.toml`.
