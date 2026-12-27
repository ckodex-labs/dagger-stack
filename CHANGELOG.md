# Changelog

All notable changes to `ckodex-dagger-platform` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0-rc.2] - 2026-12-26

### Added

- **Toolchain Pinning:** Root `rust-toolchain.toml` pinning **`1.100.1`** (`rustfmt`, `clippy`, `wasm32-unknown-unknown`) and Go **`1.27`** (`go 1.27.0` across `sdks/go-purego` and all 6 Go CI modules; `GOFIPS140=v1.26.0`).
- **Standalone Runtime & Zig SDK:** Added in-repo pure-OCI contract crate `runtime/rust/ckx-oci-contract` (eliminating `../ckodex-libcontainer` coupling) and standalone `sdks/zig/src/sdk_core.zig` (eliminating `../ckodex-dagger-sdk-zig` coupling).
- **Published Release Signing Key:** Added `keys/ckodex-release.pub` and `keys/ckodex-release-allowed-signers` (`ecdsa-sha2-nistp384`, fingerprint `SHA256:9UJjg6JAPTjkbvrGIGvOsXkgLbtxG0FgDa2a2SJX4dE`).
- **Promoted Anti-Trap Sanity Gates (`SC-01..SC-12`):** New `ckx-verify sanity-gates` subcommand wired into `make verify` and GitHub Actions.
- **Go CI Module Wire-Capture Tests:** Added `ci/modules/rust-ci/internal/dagger/dagger_gen_test.go` verifying balanced GraphQL braces, resolved `DirectoryID`/`CacheVolumeID`, empty-token rejection, and HTTP 200 GraphQL error propagation.
- **Typed Swift C VTable Loader:** Added `sdks/swift/Sources/CDaggerABI/{include/dagger_loader.h,dagger_loader.c}`, eliminating `unsafeBitCast` from `DaggerClient.swift`.

### Changed

- **Upstream Dagger `v1.0.0` GA Upgrade:** Promoted schema and provenance from `v1.0.0-beta.32` (`141` non-builtin types) to official **`v1.0.0`** GA (`150` non-builtin / `158` total types, `1034` fields). Breaking beta-to-GA diffs audited (zero hand-written callers affected): removed `ArtifactPath` and `Service.endpoint`, updated `Host.tunnel` return type to `HostTunnel!`, and added additive optional args (`mergeable`, `httpAuthProvider`, `registryAuthProvider`, `allInterfaces`, `name`).
- **Dagger Go CI Module Codegen:** Replaced string-concatenation GraphQL generator in `dagger-cabi-gen` with structured `gqlStep` chain resolving `Directory`/`File`/`CacheVolume` IDs (zero `_ = src`), enforcing balanced braces, requiring `DAGGER_SESSION_TOKEN`, and rejecting HTTP 200 GraphQL `errors`.
- **Zero `#![allow(...)]` Generated Rust SDK:** Removed `#![allow(...)]` from `dagger-cabi-gen` Rust template; `sdks/rust/dagger-client` now passes `cargo clippy --all-targets -- -D warnings` with zero lint suppressions.
- **Version Parity:** Synchronized `RELEASE_VERSION` (`1.0.0-rc.2`) across all 15 package `Cargo.toml` (17 total incl. 2 workspace roots), 3 `build.zig.zon`, and 4 service image tags in `deploy/image-digests.lock.json` and `deploy/*/deployment.yaml`.
- **Dual Online/Air-Gap `Makefile`:** Default `make` targets use online-capable `--locked`; strict disconnected builds use `AIRGAP_OFFLINE=1` or `make airgap-bundle`.
- **Public GitHub Actions (`SC-10`):** Updated `.github/workflows/ssdlc-slsa-release-gate.yml` to run real Go, Rust, C11 ABI, C# (`dotnet run`), WASM runtime (`node test_wasm_browser.mjs`), and `ckx-verify` checks unconditionally on every PR, `main`, and `v*` tag.
- **Honest SLSA / VSA Labeling:** Updated `compliance/slsa-source-policy.json`, `ci/ssdlc-pipeline`, and `ckx-verify publish-audit` to report `SLSA_SOURCE_LEVEL_2_BOOTSTRAP` (target `SLSA_SOURCE_LEVEL_3`), fail closed on missing/invalid policy, and report `LOCAL_DEV_ATTESTATION` (`ephemeral_local_key: true`) with dynamic `open_poam_items` loaded from `ckodex-poam-oscal.json`.
- **Concurrency, Pure-OCI & Build Determinism:** Replaced Zig `RuntimeLock` busy-spin with POSIX `pthread_mutex_t` and unlocked `g_scope_mu` before observability allocation; escaped all RFC 8259 control characters in `cabi.zig::appendJsonEscaped`; replaced Go `Scope.waitQuiescent` goroutine-per-call with mutex-guarded `activeTasks`/`quiescentCh`; unified `ckx-oci-contract` and `ckx-zygote` default-deny seccomp + memory limit wiring + ancestor socket mount checks; unified `resolve_source_date_epoch` across `sdk_assurance`, `module_package`, and `sbom_audit`; made `cargo-deny` required by default in `make lint`.

### Security

- Closed 8 CNSA 2.0 / FIPS 140-3 gaps: RSA JWK modulus `>= 3072` bits, RFC-3339 derogation expiry enforcement (`receipt.rs` + `slsa.rs`), Zig post-handshake peer SPKI verification + `std.json.parseFromSlice` offline bundle check + `RuntimeLock` mutex + JSON escaping + `clock_gettime` check, 4/4 OPA Rego `{}` default-deny, fail-closed `ckodex-gate` pinned trusted root, HTTP/1.1 `dagger-lb-zig` SPIFFE allowlist parity, `cnsa2_audit.rs` `--edges all` active `ring` ban, and `ci/bench/cabi_bench.c` strict FIPS default.
- Eliminated 5 empty `DAGGER_SESSION_TOKEN` HTTP fallbacks, hardened `ckx-zygote` UDS bind permissions (`0o700` staging dir + `0o600` rename), bounded `wasm_alloc` + rejected invalid UTF-8 in WASM kernel, added single-probe half-open guard in `sdks/zig/src/resilience.zig`, added `ckodex-gate --health-check` exec probes + `ckx-agent-sandbox --dagger-endpoint` in K8s manifests, and bundled `LICENSE`/`NOTICE`/local deps into every SDK tarball.

## [1.0.0-rc.1] - 2026-12-25

### Added

- **Universal C11 ABI & FIPS/CNSA 2.0 Client Core (`LIBDAGGER_1.1`):** Rust (`libdagger-ffi`) and Zig (`libdagger-zig`) implementations backed by `aws-lc-rs` (FIPS 140-3 CMVP #5314), TLS 1.3 `TLS_AES_256_GCM_SHA384`, `ML-KEM-1024`, `ML-DSA-87`, and `SHA-384`.
- **7 Polyglot SDKs:** Rust (`dagger-client`), Zig, Go (`purego`), Swift 6, C# (`.NET` pure-BCL), WASM browser kernel, and optional Python (`cffi`) user SDK, all verified for schema and C ABI parity.
- **Formal Verification & Policy Engine:** Lean 4 proofs (`37/37`), Z3 SMT checks (`10/10` unsat), OPA/Rego policy gates (`19/19` tests), and embedded `regorus` enforcement.
- **Supply-Chain & Compliance Suite:** Deterministic CycloneDX `1.7` + CBOM generation validated offline via `sbom-tools`, 7-document OSCAL `1.2.3` compliance suite, SLSA Build Level 3 DSSE v1 (`in-toto` Statement v1 + Provenance v1.0), SLSA Source Track policy (`compliance/slsa-source-policy.json`), and DSSE + `ML-DSA-87` SLSA VSA v1.0 (`vsa.intoto.jsonl`).
- **Native CNSA 2.0 ORAS / OCI 1.1 Client:** Zero-new-dependency `OciLayoutStore` and `Cnsa2OrasClient` for air-gapped OCI Image Layout `1.0.0` packaging and referrer discovery.
- **Beyond DevSecOps Rust SDK CI:** Pure lifecycle domain kernel (`libdagger-domain::lifecycle`), `GovernedDagRunner` (`dagger-client::workflow`), and offline dogfood CI (`make dogfood-ci`).
- **Air-Gap Module & Static Module Catalog:** Deterministic packaging of 6 Dagger 1.0 Go CI modules and 4 static modules (`static-cabi-rust`, `static-cabi-zig`, `static-wasm-kernel`, `static-rust-sdk-crates`) with CycloneDX `1.7`, OSCAL `1.2.3`, `ML-DSA-87` signing, OCI 1.1 layout, and downstream templates (`make module-package`).
- **Pre-Publish Readiness Gate:** `ckx-verify publish-audit` (`make publish-audit`) enforcing root governance docs, SHA-pinned CI workflows, zero workstation path leaks, SLSA Source L3 policy integrity, SSDLC/SLSA matrix coverage, and signed VSA v1.0 emission.

### Changed

- Migrated vendored `ckx-oci-container` from unmaintained `chrono` (`RUSTSEC-2026-0543`) to `jiff` `1.1`, achieving zero `cargo-deny` advisory exceptions across all 12 Rust workspaces.

### Known Open POA&M Items

- `POAM-2026-01` (`DER-2026-01`): Transitional X.509 (`ECDSA-P384-SHA384` / `RSA >= 3072`) derogation pending native `ML-DSA-87` X.509 OIDs (`2027-12-31`).
- `POAM-2026-02`: CMVP-validated `ML-DSA-87` signer backend migration once GA (`2027-09-30`).
- `POAM-2026-03`: OpenSSL FIPS provider rollout in Zig enclave container images (`2027-03-31`).
- `POAM-2026-04`: Enclave registry-side `ML-DSA-87` image signature enforcement (`CM-14`, `2027-06-30`).
- `POAM-2026-05`: Bare-metal Linux runtime re-qualification against official Dagger `v1.0.0` GA (historical RC1 baseline ran on `v1.0.0-beta.32`).
