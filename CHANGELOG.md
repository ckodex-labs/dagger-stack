# Changelog

All notable changes to `ckodex-dagger-platform` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1-rc.6] - 2027-01-01

Release candidate enabling 1-command installs across all 8 SDKs at one tag (`Rust`, `Python`, `C#`, `WASM`, `Go`, `Swift 6`, `Blood`, `Zig`) with live feed, loader, and packaging fixes.

### Added

- **Root `Package.swift` for SwiftPM 1-line GitHub installs.** Exposes `DaggerClient` directly from `https://github.com/ckodex-labs/dagger-stack.git` (`exact: "1.0.1-rc.6"`), reusing `sdks/swift/Sources/{CDaggerABI,DaggerClient}` without code duplication. Added `/Package.swift` to `CODEOWNERS`.
- **Blood default per-user native library lookup.** Updated `Library.open_env()` in `sdks/blood/src/client.blood` to check `DAGGER_LIB_PATH` first, then fall back to `~/.local/lib/ckodex-dagger/<platform>/` with zero additional capabilities (`caps: [.Clock, .Env]`).
- **Landing page & shared native runtime docs.** Updated `feed_builder.rs::render_landing_html()` and `docs/sdks/USING-THE-SDKS.md` so all 8 SDKs show real 1-command install commands alongside a verified SHA-384 shared runtime install snippet for Go, Swift, and Blood.

### Fixed

- **Zig standalone tarball `.paths`.** Updated `ci/ckx-verify/src/sdk_assurance.rs` to include `"vendor"`, `"fixtures"`, and `"abi"` in staged `zig/build.zig.zon` `.paths` so `zig fetch --save` retains `vendor/libdagger-zig` and builds cleanly outside the repo.
- **SDK feed & docs alignment.** Included PR #15 and PR #16 fixes (`ckodex-release@ckodex.io` signer principal, Cargo sparse-registry dependency polarity, npm `@ckodex/dagger-wasm` packument path, NuGet `runtimes` path and TFM selection, Linux `libdagger.so.1` loader resolution) and fixed Python `profile=` and Swift `CacheKeyBuilder` README snippets.

## [1.0.1-rc.5] - 2027-01-01

Release candidate delivering a zero-auth multi-ecosystem SDK feed on GitHub Pages, bundled native loaders for 1-command installs, 8-SDK Dagger `v1.0.1` parity and cache helpers, `linux-arm64` C11 ABI bundles, and external consumer documentation (PR #13 and PR #14).

### Added

- **Pure-Rust multi-ecosystem SDK feed builder (`ckx-verify feed-build`).** Added `ci/ckx-verify/src/feed_builder.rs` (`#![forbid(unsafe_code)]`, zero new crates) generating a deterministic static feed served at `https://ckodex-labs.github.io/dagger-stack/`: PyPI PEP 503 wheels (`ckodex-dagger==1.0.1rc5`) with bundled native `libdagger` for 4 platforms, NuGet v3 flat-container feed (`Ckodex.Dagger` `1.0.1-rc.5`) with 4-OS `runtimes/`, Cargo sparse registry index (`cargo/config.json` + `.crate` archives), npm/WASM tarball (`@ckodex/dagger-wasm`), tarball mirrors, zero-CDN landing page, and `ML-DSA-87`-signed `feed.json`. Added `.github/workflows/publish-sdk-feed.yml`.
- **1-command bundled/default loaders & packaging manifests.** Added `sdks/python-cffi/pyproject.toml` + `open_bundled()`, `sdks/wasm-browser/web/package.json` + `DaggerWasmKernel.loadBundled()`, NuGet pack metadata + `DaggerLibrary.OpenBundled()` in C#, `OpenDefault()` in Go, `LibDagger.openDefault()` in Swift, and `Library.open_env()` in Blood.
- **External adoption docs.** Added `docs/sdks/USING-THE-SDKS.md` and updated `docs/sdks/README.md` plus all 8 `sdks/*/README.md` files covering feed installs, live `v1.0.1` sessions, cache helpers, `GraphQlExecError`, and `eval_submit`.
- **4-OS C11 ABI release matrix & `linux-arm64` validation.** Added `linux-arm64` ELF64 `e_machine` validation in `ckx-verify cabi-bundle` and `cabi-linux-arm64` (`ubuntu-24.04-arm`) in `.github/workflows/cabi-release-matrix.yml` (merged in PR #13). Promoted all 4 matrix jobs into `compliance/slsa-source-policy.json` `required_status_checks`.
- **Go submodule tag.** Publishes `sdks/go-purego/v1.0.1-rc.5` alongside `v1.0.1-rc.5` for direct semver `go get`.

## [1.0.1-rc.4] - 2026-12-31

Release candidate adding durably signed multi-platform C11 ABI bundles (`linux-x86_64`, `darwin-arm64`, `windows-x86_64`) and native 3-OS CI verification (PR #11).

### Added

- **Multi-platform C11 ABI packager (`ckx-verify cabi-bundle`).** Added `ci/ckx-verify/src/cabi_bundle.rs` (`#![forbid(unsafe_code)]`) for `linux-x86_64`, `darwin-arm64`, and `windows-x86_64`. Enforces ELF, Mach-O 64/fat, and PE/MZ binary magic checks, bundles `LICENSE`, `NOTICE`, `abi/dagger.h`, and `abi/libdagger.map`, signs `CABI_BUNDLE_MANIFEST-<platform>.json` with `ML-DSA-87`, and writes `SHA384SUMS`. Added `make cabi-bundle` and updated `docs/sdks/RELEASE-PACKAGING.md`.
- **3-OS GitHub Actions matrix (`.github/workflows/cabi-release-matrix.yml`).** Builds, packages, verifies, uploads, and runs fresh-consumer tests outside the repository on `ubuntu-24.04` (versioned `libdagger.so.1` for Rust and Zig), `macos-15` (Rust and Zig `.dylib` plus Swift), and `windows-2022` (MSVC `libdagger_ffi.dll`, exact `34/34` `dagger_*` PE32+ exports, and `abi_windows_regressions.exe`).
- **Test-only library path overrides.** Added `CKX_RUST_LIB`, `CKX_ZIG_LIB`, `--zig-lib`, and `--rust-only` strictly in Go, C#, Python, and Swift test harnesses without changing production SDK library code.

### Fixed

- **Windows MSVC `.def` export argument.** Updated `client-core/rust/libdagger-ffi/build.rs` to pass `/DEF:<path>` when `CARGO_CFG_TARGET_ENV == "msvc"` while preserving plain `.def` path handling for GNU/MinGW, exporting all 34 `dagger_*` symbols from `libdagger_ffi.dll` on both toolchains.

## [1.0.1-rc.3] - 2026-12-31

Release candidate packaging full Dagger `v1.0.1` Rust SDK parity, full `v1.0.1` introspection capture, `spdx-2.3` retirement, and ruleset alignment (PR #9).

### Added

- **Full Dagger `v1.0.1` Rust SDK parity (`sdks/rust/dagger-client`).** Re-captured `specs/upstream/dagger-v1.0.1-introspection.json` with full `v1.0.1` metadata (`161` types, `103` public objects, `30` enums, `5` inputs, `1006` fields, `4` interfaces, `145` field directives, `123` arg directives). Regenerated `sdks/rust/dagger-client/src/schema.rs` (`20,470` lines, `107` `Loadable`, `107` `IntoId`, `5` `Exportable`, `104` `Node`, `1` `SocketServer`, `10` `Syncer`, zero `#[allow]`, zero `.unwrap()`, zero `.expect()`). Added Rust-only in-memory `set_client_session_token` and `set_client_timeout` setters in `libdagger-ffi` (exact `34` C ABI exports preserved), structured `GraphQlExecError` parsing, and air-gap-safe `SessionConfig` / `DaggerSession`.
- **Anti-spdx sanity gate (`SC-13`).** Expanded `SC-13` across `ci`, `services`, `client-core`, and `sdks`, and added an explicit `PROHIBITED_SBOM_FORMAT` deny rule in `specs/policy/supply_chain.rego` (`28/28` OPA tests).

### Changed

- **Retired `spdx-2.3` emission.** Removed `SPDX_ARTIFACT_TYPE` and `sbom.spdx.json` emission across `libdagger-adapters`, `ci/ssdlc-pipeline` (now `3` verified OCI manifests), `services/`, `sdks/wasm-browser`, and active OSCAL/docs.
- **GitHub ruleset `30537562` alignment.** Updated the required status check name to `Public Standalone Gate (Rust 1.100.1, Go 1.27, C11 ABI, C#, WASM, FIPS, Sanity)` to match `compliance/slsa-source-policy.json` and `.github/workflows/ssdlc-slsa-release-gate.yml`.
- **Documentation and visual count sync.** Updated `README.md`, `SECURITY.md`, `docs/`, and architecture HTML visuals to `1.0.1-rc.3`, `OPA/Rego 28/28`, and `SC-01..SC-13`.

## [1.0.1-rc.2] - 2026-12-31

Pre-adoption closure release candidate addressing runtime qualification, Rust SDK-only active CI, durable `ML-DSA-87` manifest custody, standalone SDK tarball verification, and AWS-LC FIPS `4.3.0` / NIST CMVP `#5596` applicability.

### Added

- **Bare-Metal Linux Dagger `v1.0.1` Qualification:** Executed Tier 1 containment (`runtime/rust` `19/19`, default Dagger-in-Dagger mount and `--insecure-root-capabilities` denied fail-closed, `NoNewPrivs=1`, `Seccomp=2`, `CapEff=0`, `CapBnd=0`, `PR_GET_MDWE=1`, `RWX_MMAP=BLOCKED`, `2/2` `ML-DSA-87` receipts, `p50=1299.0ms` vs `1384.3ms` for `crun`), Tier 2 Linux `--features fips` tests (`215/215` across 6 non-git workspaces, `libdagger-zig` `38/38` + `-Dfips=true`, live `AWS-LC FIPS 4.3.0` `5596-UNVERIFIED-OE` self-checks across `ckodex-gate`, `dagger-lb-rs`, `ckx-agent-sandbox`, `ckx-cas-proxy`), and Tier 4 live `v1.0.1+ac669653` parity (`Rust 18/18`, `Zig 18/18`, `Go 2/2`, `Python 2/2`, `C# 2/2`, `Blood 9/9`). Recorded at `compliance/assessment/bare-metal-v1.0.1-qualification.json` while preserving `compliance/assessment/bare-metal-v1.0.0-qualification.json` verbatim.
- **Durable `ML-DSA-87` Release Signing & Verification (`keys/ckodex-release-mldsa87.pub`):** Added `ci/ckx-verify/src/signing.rs` delegating durable signing to `transparency` CLI custody (`--sign-transparency-{vault,keychain,seed-file}`, `--sign-pub-key`, `--trusted-pub-key`, `--require-clean-tree`). Verified cross-interoperability between `transparency pki sign-file` and `libdagger_adapters::verify_offline_bundle_and_root`.
- **Expanded Public Tag/PR CI:** Added `public-fips-and-release-assurance` job (Linux `--features fips` + Zig `-Dfips=true`, clean-tree `sdk-package` + fresh-consumer extraction & builds outside repo, `dogfood-ci`, source `module-package`) and moved `scrutiny-bundle` + `publish-audit` into `public-governance-and-ckx-verify` so every PR, `main`, and `v*` tag executes them.
- **Open `POAM-2026-06` (CMVP `#5596` Applicability Audit):** Tracked exact `awslcfips4` `4.3.0` Security Policy OE, static build-flag, and algorithm-boundary applicability in `compliance/assessment/ckodex-poam-oscal.json`, `ckodex-assessment-results-oscal.json`, `oscal.rs`, and `publish_audit.rs`.

### Changed

- **Rust SDK-Only Active CI (`ADR-0013`):** Removed all 6 Go CI modules under `ci/modules/` and `[sdks.go]` from `ci/dagger.toml` and `ci/dagger.lock`; consolidated hermetic Cargo/Git env pins, FIPS flags, Dagger 1.0 workspace invariants, and supply-chain markers into `ci/ssdlc-pipeline::policy`. Kept `sdks/go-purego` intact and tested for polyglot SDK compatibility. Replaced Go CI module tarballs in `module-package` with the 2 active Rust CI pipeline crates (`ssdlc-pipeline`, `ckx-verify`).
- **AWS-LC FIPS `4.3.0` / CMVP `#5596` Correction:** Replaced erroneous legacy CMVP `#5314` (AWS-LC 3) claims in runtime attestations, `third_party/aws-lc-fips/MANIFEST.json`, `fips_audit.rs`, `sbom_audit.rs`, `evidence_bundle.rs`, `ssdlc-pipeline`, OSCAL 1.2.3 suite, and docs with honest `AWS-LC FIPS 4.3.0` / `5596-UNVERIFIED-OE` labeling (`POAM-2026-06`). Preserved `bare-metal-v1.0.0-qualification.json` verbatim with explanatory notes.

### Fixed

- **Standalone Zig SDK Tarball:** Rewrote `../../specs/conformance/airgap-fixtures/` to `fixtures/` in staged `zig/build.zig` inside `sdk_assurance.rs::package_sdks` so unpacked `ckodex-dagger-sdk-zig` passes `zig build test` outside the repository.
- **Standalone C# SDK Tarball on Symlinked Temp Paths:** Updated `sdks/csharp/.editorconfig` to `[**/Generated/Schema.cs]` and added `#pragma warning disable CA1707, CA1716, CA1720` in `dagger-cabi-gen` and `sdks/csharp/src/Ckodex.Dagger/Generated/Schema.cs` so `dotnet build -c Release` succeeds with 0 warnings/0 errors under symlinked `/tmp` (`/private/tmp`).

## [1.0.1-rc.1] - 2026-12-31

Community feedback pre-release aligned with upstream Dagger `v1.0.1` (`ac669653c462624f8d14a656e209b40791fba451`).

### Fixed

- **Upstream `v1.0.*` Parity Watchdog:** Updated `ci/ckx-verify/src/schema.rs` and `.github/workflows/upstream-parity-watch.yml` from `v1.0.0*` to `v1.0.*` so patch releases are discovered automatically. Fixed `parity-sync` to read `/response/data/__schema` from `ckx-dagger query --json`, preserve `schema`, `non_builtin_types`, and `public_api_counts` in `UPSTREAM_PROVENANCE.json`, update `ci/modules/*/dagger-module.toml` with rollback on failure, and select Homebrew OpenSSL `curl` on macOS when present.

### Changed

- **Upstream Dagger `v1.0.1` Schema Parity:** Promoted `specs/upstream/dagger-v1.0.1-introspection.json` and `specs/upstream/UPSTREAM_PROVENANCE.json` (`161` total / `153` non-builtin types, `1058` total fields; `103` public objects, `30` enums, `5` inputs, `1006` public fields). Verified the diff vs `v1.0.0` is strictly additive: new types `ArtifactChange`, `ArtifactChangeKind`, `ArtifactChanges`, new fields on `Agent`, `Artifacts`, `LLM`, and `LLMMessage`, new enum values `AgentMessageDelivery.EXPIRED` and `LLMMessageRole.SUMMARY`, and nullable `Boolean` optional arguments on `Agent.{messages,send,transcript}`, `Container.withExec(reproducible)`, and `LLM.{messages,transcript}`. Zero removals, zero kind changes, and zero secret-scheme or `engine.json` key changes.
- **8-SDK & Go CI Module Regeneration:** Regenerated Rust, Swift, C#, and Blood generated schemas, updated `sdks/zig/src/gen.zig` with the new `ArtifactChange*` types and `Artifacts.changes`, regenerated all 6 Go CI module bindings for `v1.0.1`, updated `EXPECTED_DAGGER_VERSION` handling across live SDK tests, and removed the superseded `specs/upstream/dagger-v1.0.0-introspection.json`.
- **Version Synchronization & SBOM Refresh:** Synchronized `RELEASE_VERSION` (`1.0.1-rc.1`) across all Cargo/Zig manifests, deploy tags, and `third_party/vendor-*/VENDOR_MANIFEST.json`, re-froze `specs/formal/manifest.sha384.json` (11 pinned files), and refreshed `compliance/sbom/dagger-stack.cdx.json` and `compliance/oscal/*.json`.
- **Documentation & Visual Reconciliation:** Reconciled stale `LIBDAGGER_1.1`, `32 exports`, `56/56`, `64/64`, `7-SDK`, `10 pinned`, and `POAM-2026-05` references across `README.md`, `SECURITY.md`, `docs/`, `compliance/`, `sdks/*/README.md`, and the 4 HTML architecture visuals to match the verified state (`LIBDAGGER_1.2`, `0x00010200`, `34` exports, Lean 4 `66/66`, Z3 `12/12`, OPA `27/27`, `11` pinned specs, `8` SDKs, `57` SDK audit checks, `POAM-2026-05` closed, `POAM-2026-01..04` open).

## [1.0.0-rc.2] - 2026-12-29

### Added

- **Toolchain Pinning:** Root `rust-toolchain.toml` pinning **`1.100.1`** (`rustfmt`, `clippy`, `wasm32-unknown-unknown`) and Go **`1.27`** (`go 1.27.0` across `sdks/go-purego` and all 6 Go CI modules; `GOFIPS140=v1.26.0`).
- **`LIBDAGGER_1.2` C ABI and Cross-Platform Conformance:** Added `dagger_eval_submit` (asynchronous evaluation returning a request ID and delivering through the event queue) and `dagger_client_wait_handle` (native Windows wait handle) in both `libdagger-ffi` (Rust) and `libdagger-zig` (Zig), bringing the versioned C ABI to 34 exports (`LIBDAGGER_1.0..1.2`). Added Linux `libdagger.so.1` SONAME and symbol-version linkage with cross-platform ABI regression suites under `client-core/conformance/`.
- **Standalone Runtime & Zig SDK:** Added in-repo pure-OCI contract crate `runtime/rust/ckx-oci-contract` (eliminating `../ckodex-libcontainer` coupling) and standalone `sdks/zig/src/sdk_core.zig` (eliminating `../ckodex-dagger-sdk-zig` coupling).
- **Published Release Signing Key:** Added `keys/ckodex-release.pub` and `keys/ckodex-release-allowed-signers` (`ecdsa-sha2-nistp384`, fingerprint `SHA256:9UJjg6JAPTjkbvrGIGvOsXkgLbtxG0FgDa2a2SJX4dE`).
- **Promoted Anti-Trap Sanity Gates (`SC-01..SC-12`):** New `ckx-verify sanity-gates` subcommand wired into `make verify` and GitHub Actions.
- **Go CI Module Wire-Capture Tests:** Added `ci/modules/rust-ci/internal/dagger/dagger_gen_test.go` verifying balanced GraphQL braces, resolved `DirectoryID`/`CacheVolumeID`, empty-token rejection, and HTTP 200 GraphQL error propagation.
- **Typed Swift C VTable Loader:** Added `sdks/swift/Sources/CDaggerABI/{include/dagger_loader.h,dagger_loader.c}`, eliminating `unsafeBitCast` from `DaggerClient.swift`.
- **Blood (`0.0.27`) Dagger `v1.0.0` SDK:** Added `sdks/blood/` with `csrc/cabi_shim.c` (35 `blood_dagger_*` exports over `LIBDAGGER_1.2`, generation-tagged handle tables, deferred `dlclose`/`FreeLibrary`, `D-02` cross-library affinity, `dagger_secure_zero`), `linear struct` handles (`Library`, `Client`, `QueryBuilder`, `CancelToken`, `SecretHandle`, `Scope`), `GraphQlTransport` effect service, `RetryPolicy`/`CircuitBreaker`, `dagger-cabi-gen --emit-blood` (101 objects, 29 enums, 5 inputs, 982 fields), 8-SDK coverage in `ci/ckx-verify`, and `make test-blood-sdk`. Verified on macOS arm64 and bare-metal Ubuntu 24.04 Linux x86_64 (`9/9` passed against both `liblibdagger_ffi` and `libdagger_zig`).
- **Bare-Metal Linux Dagger `v1.0.0` GA Qualification (`POAM-2026-05` Closed):** Executed Tiers 1-4 on Ubuntu 24.04.5 LTS (`kernel 7.0.0-44-generic`, `x86_64`) against official `registry.dagger.io/engine:v1.0.0` with `ckx-oci 0.2.0` via `ckx-dagger-shim` and `AWS-LC FIPS 4.3.0` (CMVP #5314). Verified `runtime/rust` `19/19`, default Dagger-in-Dagger mount and `--insecure-root-capabilities` denied fail-closed, `NoNewPrivs=1`, `Seccomp=2`, `CapEff=0`, `CapBnd=0`, `PR_GET_MDWE=1`, `RWX_MMAP=BLOCKED`, `209/209` Rust FIPS workspace tests, `64/64` `MLKEM1024` mTLS, `64/64` sandbox steps, `8/8` breakout `403`s, `16/16` revoke `403`s, live `v1.0.0` parity (`Rust 18/18`, `Zig 18/18`, `Go 2/2`, `Python 2/2`, `C# 2/2`, `Blood 9/9`), `3/3` `ssdlc-pipeline` FIPS tests, `7` dogfood stage receipts, and `101/101` `ML-DSA-87` receipts. Recorded in `compliance/assessment/bare-metal-v1.0.0-qualification.json` and enforced by `ckx-verify oscal-check`.

### Changed

- **Upstream Dagger `v1.0.0` GA Upgrade:** Promoted schema and provenance from `v1.0.0-beta.32` (`141` non-builtin types) to official **`v1.0.0`** GA (`150` non-builtin / `158` total types, `1034` fields). Breaking beta-to-GA diffs audited (zero hand-written callers affected): removed `ArtifactPath` and `Service.endpoint`, updated `Host.tunnel` return type to `HostTunnel!`, and added additive optional args (`mergeable`, `httpAuthProvider`, `registryAuthProvider`, `allInterfaces`, `name`).
- **Extensible `struct_size` and Formal Proof Alignment:** Updated all seven C ABI option structs in Rust, Zig, the C stub, and the Lean 4 and SMT formal model to accept zero-tailed structs from the v1 minimum up to the ABI cap while rejecting short, oversized, or non-zero-tailed payloads, with updated `specs/formal/manifest.sha384.json` SHA-384 digests and linked OSCAL 1.2.3 evidence.
- **Event Queue, Shutdown Attribution, and SDK Parity:** Fixed the 65,536-call event-pipe hang and stale post-overflow `poll_fd` readability in Rust and Zig by signaling only on empty-to-non-empty transitions and draining on empty transitions; separated client shutdown cancellation from deadline expiry; eliminated TLS partial-flush write-retry prefix duplication; aligned C#, Go, Python, Rust, Swift, and Zig SDKs with `LIBDAGGER_1.2`, cross-backend handle ownership affinity, deferred library close, and Zig `0.16.0` / `0.17.1` portability.
- **Dagger Go CI Module Codegen:** Replaced string-concatenation GraphQL generator in `dagger-cabi-gen` with structured `gqlStep` chain resolving `Directory`/`File`/`CacheVolume` IDs (zero `_ = src`), enforcing balanced braces, requiring `DAGGER_SESSION_TOKEN`, and rejecting HTTP 200 GraphQL `errors`.
- **Zero `#![allow(...)]` Generated Rust SDK:** Removed `#![allow(...)]` from `dagger-cabi-gen` Rust template; `sdks/rust/dagger-client` now passes `cargo clippy --all-targets -- -D warnings` with zero lint suppressions.
- **Version Parity:** Synchronized `RELEASE_VERSION` (`1.0.0-rc.2`) across all 15 package `Cargo.toml` (17 total incl. 2 workspace roots), 3 `build.zig.zon`, and 4 service image tags in `deploy/image-digests.lock.json` and `deploy/*/deployment.yaml`.
- **Dual Online/Air-Gap `Makefile`:** Default `make` targets use online-capable `--locked`; strict disconnected builds use `AIRGAP_OFFLINE=1` or `make airgap-bundle`.
- **Public GitHub Actions (`SC-10`):** Updated `.github/workflows/ssdlc-slsa-release-gate.yml` and `.github/workflows/upstream-parity-watch.yml` to run Go `1.27`, Rust `1.100.1`, Zig `0.17.1`, OpenSSL `4.1.1`, Lean 4 (`v4.36.0`), Z3, OPA, pinned `sbom-tools 0.5.0`, Linux `libdagger.so.1` SONAME and symbol-version checks, C11 ABI (Rust and Zig), Go, Python, C# (`dotnet run`), WASM (`node test_wasm_browser.mjs`), Blood (`0.0.27`, SHA-256 pinned, `make test-blood-sdk`), and all 51 `ckx-verify` checks unconditionally on every PR, `main`, and `v*` tag.
- **Honest SLSA / VSA Labeling:** Updated `compliance/slsa-source-policy.json`, `ci/ssdlc-pipeline`, and `ckx-verify publish-audit` to report `SLSA_SOURCE_LEVEL_2_BOOTSTRAP` (target `SLSA_SOURCE_LEVEL_3`), fail closed on missing/invalid policy, and report `LOCAL_DEV_ATTESTATION` (`ephemeral_local_key: true`) with dynamic `open_poam_items` loaded from `ckodex-poam-oscal.json`.
- **Supply-Chain SBOM Refresh:** Regenerated `compliance/sbom/dagger-stack.cdx.json` across all 12 Rust workspaces with real content hashes (zero synthetic hashes), ML-DSA-87 signature verification, and `sbom-tools 0.5.0` Grade A (`92.8/100`), alongside 5 verified OSCAL 1.2.3 artifacts.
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
