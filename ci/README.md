# Zone Z4: Hermetic Dagger 1.0 Rust CI Workspace (`ci/`)

Active CI in this repository is Rust SDK-only. The six legacy Go CI modules under
`ci/modules/` were retired in favor of `ci/ssdlc-pipeline` and `ci/ckx-verify`
(see [ADR-0013](../docs/adr/ADR-0013-rust-only-active-ci-pipelines.md)).
Polyglot SDK compatibility, including `sdks/go-purego`, remains intact and tested.

## Registered Rust Pipelines

| Pipeline | Path | Role |
|---|---|---|
| `ssdlc-pipeline` (main) | `ci/ssdlc-pipeline` | Self-hosting SSDLC, SLSA Build Level 3, FIPS builds, hermetic env pins, and dogfood lifecycle CI |
| `ckx-verify` | `ci/ckx-verify` | Governance, CNSA 2.0, FIPS audit, OSCAL 1.2.3, SBOM, manifest, sanity gates, and deterministic packager |

## Pinned Toolchain Images

`ci/dagger.toml` pins all enclave toolchain container images by immutable SHA-256 digest
in 1:1 lockstep with `ci/dagger.lock` and `deploy/image-digests.lock.json`:

| Toolchain | Image |
|---|---|
| `rust-ci` | `registry.internal.corp/toolchains/rust-hardened:1.100-bookworm` |
| `zig-ci` | `registry.internal.corp/toolchains/zig-hardened:0.17.1` |
| `build-fips` | `registry.internal.corp/toolchains/fips-builder:1.0.0` |
| `verify-parity` | `registry.internal.corp/toolchains/verify-formal:1.0.0` |
| `release-bundle` | `registry.internal.corp/toolchains/supply-chain:1.0.0` |
| `parity-watch` | `registry.internal.corp/toolchains/dmz-watchdog:1.0.0` |

## Anti-Trap Enforcement

`ckx-verify sanity-gates` (`SC-02`) fails closed if `ci/modules/` is reintroduced, if
`ci/dagger.toml` declares `[sdks.go]` or omits `[pipelines.ssdlc-pipeline]`, or if
`sdks/go-purego/go.mod` is removed.
