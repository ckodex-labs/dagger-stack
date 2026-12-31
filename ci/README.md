# Zone Z4: Hermetic Dagger 1.0 CI Workspace (`ci/`)

This directory defines the Dagger 1.0 workspace (`dagger.toml`, `dagger.lock`) and six air-gapped Go CI modules.

## Registered Modules

| Module | Path | Toolchain Image | Methods |
|---|---|---|---|
| `rust-ci` (main) | `ci/modules/rust-ci` | `rust-hardened:1.100-bookworm` | `Build`, `SecurityGate`, `GenerateSbom`, `QualifyToolchain` |
| `zig-ci` | `ci/modules/zig-ci` | `zig-hardened:0.17.1` | `Build`, `Test`, `ReleaseMatrix` |
| `build-fips` | `ci/modules/build-fips` | `fips-builder:1.0.0` | `BuildFipsEngine`, `BuildCabiLibs`, `BuildServices` |
| `verify-parity` | `ci/modules/verify-parity` | `verify-formal:1.0.0` | `VerifyAll` |
| `release-bundle` | `ci/modules/release-bundle` | `supply-chain:1.0.0` | `GenerateDualSboms`, `PackageAndAttest` |
| `parity-watch` | `ci/modules/parity-watch` | `dmz-watchdog:1.0.0` | `CheckDrift` |

## Ahead-of-Time SDK Generation (`check-generated = true`)

In Dagger 1.0, `dagger-module.toml` modules do **not** run SDK codegen at runtime. Before crossing into the air-gapped enclave:

1. In DMZ staging, run `dagger generate` inside `ci/` (or `dagger-cabi-gen --emit-go-module specs/upstream/dagger-v1.0.1-introspection.json --module <name> --provenance specs/upstream/UPSTREAM_PROVENANCE.json --out-dir ci/modules/<name>`) to emit `go.mod`, `dagger.gen.go`, and `internal/dagger/dagger.gen.go` for all six Go-hosted modules (`rust-ci`, `zig-ci`, `build-fips`, `verify-parity`, `release-bundle`, `parity-watch`).
2. Commit the generated bindings and updated `ci/dagger.lock` to Git.
3. Inside the enclave, `dagger check` enforces `check-generated = true` and fails closed on drift or missing bindings.
