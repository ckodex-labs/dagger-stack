# ADR-0011: Rust 1.101.0 Side-by-Side Qualification Policy (`CKX-TSC-001`)

- **Status:** Proposed — Qualified Candidate (`rust-toolchain.toml` pins **`1.100.1`** as the production baseline; `1.101.0` remains side-by-side in qualification only)
- **Date:** 2026-12-25
- **Historical Pre-Squash Qualification Run (`git_sha`):** `b8cd4fc2c7a64cb207ecad5e034cdb5e2396a4d0` (superseded earlier Wave-1 `CONDITIONAL` pre-squash run `edabbafb3606ba6aa9deba693c0e70a303d23396` after runtime `default_repo_root()` discovery eliminated `env!("CARGO_MANIFEST_DIR")`; neither SHA is an ancestor of squashed `main`/`v1.0.0-rc.1`)
- **Evidence:** [`ci/qualify/rust-1.101/m0-inventory.json`](../../ci/qualify/rust-1.101/m0-inventory.json), [`ci/qualify/rust-1.101/qualification-results.json`](../../ci/qualify/rust-1.101/qualification-results.json), [`ci/qualify/rust-1.101/custodian-verify.go`](../../ci/qualify/rust-1.101/custodian-verify.go)

## Context

Rust `1.101.0` (`rustc 1.101.0 (4fe83d837 2026-12-22)`, `cargo 1.101.0 (6b5fa4792 2026-12-16)`) was installed side-by-side alongside the pinned production baseline `1.100.1` (`rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`). Default `rustc` remains `1.100.1`, and the lockstepped `toolchainImage` default in `ci/modules/rust-ci/main.go` (`registry.internal.corp/toolchains/rust-hardened:1.100-bookworm@sha256:8c98557c192e5af26f32fc971516ebec17d9cf3e8ccfe7db3683ca34db8e1756`) is unchanged.

## Decision

1. **M0-M4 Admission Gates (`CKX-TSC-001`):**
   - **M0 (Inventory):** Programmatic manifest covering all 12 `RUST_WORKSPACES`, editions, MSRV, profiles, `build.rs`, `.cargo/config.toml`, `unsafe` counts, FFI C ABI boundaries (`libdagger-ffi` / `specs/abi/dagger.h`), and 5 platform targets (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-pc-windows-gnu`, `wasm32-unknown-unknown`).
   - **M1 (Differential Offline Matrix):** All 12 workspaces run `cargo test --offline --locked` and `cargo clippy --offline --locked --all-targets` on both `+1.100.1` and `+1.101.0`.
   - **M2 (Dual-Path Reproducibility & Path-Leak Scan):** Release builds compiled from `/tmp/ckx-repro-a` and `/tmp/ckx-repro-b` with `SOURCE_DATE_EPOCH=1735689600`, `CARGO_PROFILE_RELEASE_TRIM_PATHS=object`, and `--remap-path-prefix=<dir>=.`.
   - **M3 (Independent Custodian Verification):** Pure Go stdlib verifier (`custodian-verify.go`) emits an honest verdict (`QUALIFIED_CANDIDATE` / `CONDITIONAL` / `BLOCKED`) without upgrading `FAIL` to `PASS`.
   - **M4 (Promotion):** Only after Linux container `QualifyToolchain` passes with zero failed checks and rollback image remains pinned.

2. **Mandatory Supply-Chain Hardening (Git CLI Default Fetching):**
   - `third_party/vendor-rust/.cargo/config.toml` explicitly pins `offline = true` and `git-fetch-with-cli = false` under `[net]`.
   - `ci/modules/rust-ci/main.go` enforces hermetic env vars in `baseEnv(...)` (`CARGO_NET_OFFLINE=true`, `CARGO_NET_GIT_FETCH_WITH_CLI=false`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/bin/false`, `SSH_AUTH_SOCK=""`, `CARGO_PROFILE_RELEASE_TRIM_PATHS=object`) and exposes `QualifyToolchain(ctx, candidateImage, vendorDir, target)`.

3. **Windows Process Containment Regression (`CKX-SBX-001`):**
   - `services/ckx-agent-sandbox/tests/e2e_agent_sandbox.rs` adds `ckx_sbx_001_explicit_containment_does_not_rely_on_cargo_job_objects`, verifying that `build_sandbox_step_oci_spec_json` emits explicit OCI 1.2.0 isolation (`noNewPrivileges`, non-root `uid`/`gid=1000`, read-only rootfs, empty capabilities, `pids.limit=64`, all 6 Linux namespaces, `SCMP_ACT_ERRNO` default seccomp) and that `cmd.exe`, `powershell`, `curl`, `sudo`, and workspace path traversal fail closed to `403` without invoking the backend. Passed identically on `+1.100.1` and `+1.101.0` (5/5 tests passed, 1 ignored live-Dagger test).

## Measured Results (2026-12-25, `aarch64-apple-darwin`, synced to `qualification-results.json`)

| Check | Result | Detail |
| --- | --- | --- |
| `ROLLBACK-001` | `PASS` | Default `rustc --version` remains `rustc 1.100.1 (20ddd0171 2026-11-25)`. |
| `GITCLI-001` | `PASS` | `third_party/vendor-rust/.cargo/config.toml` sets `offline = true` and `git-fetch-with-cli = false`. |
| `RUSTCI-001` | `PASS` | Hermetic Git/Cargo env vars, `QualifyToolchain`, and lockstepped `toolchainImage` default verified. |
| `M0-001` | `PASS` | 12 workspaces and 5 platform targets inventoried (standalone builds require no sibling `../ckodex-libcontainer` via in-repo `runtime/rust/ckx-oci-contract`; historical 11-workspace mode omitted `runtime/rust`). |
| `QUAL-001` | `PASS` | `12/12` workspaces passed offline locked tests & clippy (`+0` warning delta) on both `1.100.1` and `1.101.0`. |
| `REPRO-001` | `PASS` | `dagger-cabi-gen`: **byte-identical** (`709,056` B, SHA-384 `2b33e0f1…580b80`, zero residual paths). `ckx-verify`: **byte-identical** (`7,135,296` B, SHA-384 `474a0e76…df375e`, zero residual paths). Neither emitted `.trim-paths.json`. |
| `PROBE-001` | `PASS` | `sync_view=NOT_STABILIZED_OR_DIFFERENT_PATH`, `optimize=AVAILABLE_STABLE`, `align_zst=PASS`, `git_cli_refusal=PASS`, `wasm32_parity=true` (`1.100.1`: `2,031,590` B [`41c249cb…`], `1.101.0`: `2,061,690` B [`bdb1a96e…`], `+30,100` B / `+1.48%`). |
| `CRYPTO-001` | `PASS` | Zero banned 256-bit ECC / TLS 1.2 identifiers in qualification artifacts. |

## 1.101.0 API Adoption Matrix

| API / Feature | Measured Status | Policy |
| --- | --- | --- |
| `std::sync::SyncView` | Present in `std::sync` (`SyncView::new` resolves; `.load()` does not exist — `E0599`) | Defer adoption until exact API surface is audited against `services/ckodex-gate/src/server.rs`, `services/ckx-agent-sandbox/src/lib.rs`, and `services/dagger-lb-rs/src/lib.rs`. |
| `#[optimize(speed\|size\|none)]` | `AVAILABLE_STABLE` (compiled with `-O`) | Permitted only with benchmark evidence; **forbidden** on unverified cryptographic hot paths. |
| `pointer::is_aligned` / `align_offset` / ZST | `PASS` | Standard alignment check; ZSTs remain forbidden in `extern "C"` signatures. |
| `trim-paths = "object"` | `PASS` (Wave-2 resolved; Wave-1 `env!("CARGO_MANIFEST_DIR")` leak eliminated) | Enabled in `ci/modules/rust-ci/main.go`. Wave-1's `REPRO-001` warning in `ckx-verify` was resolved in Wave-2 via runtime `default_repo_root()` discovery (zero residual paths in `dagger-cabi-gen` and `ckx-verify`); any future crate must similarly avoid or remap compile-time `CARGO_MANIFEST_DIR` embeddings. |
| Git CLI default-fetch refusal | `PASS` | Hermetic offline env refuses remote git checkouts (`--offline`). |

## Honest Custodian Verdict

`QUALIFIED_CANDIDATE` (`8 passed, 0 warned, 0 failed` in committed `qualification-results.json` from pre-squash run `b8cd4fc2c7a64cb207ecad5e034cdb5e2396a4d0`). Wave-1's `REPRO-001` warning (`env!("CARGO_MANIFEST_DIR")` residual path in `ckx-verify`) was resolved in Wave-2 via runtime `default_repo_root()` discovery. Zero compiler or test regressions were observed between `1.100.1` and `1.101.0` across all `12/12` workspaces, and `wasm32-unknown-unknown` parity passed on both toolchains. Next step to unblock M4 promotion: confirm `QualifyToolchain` inside the digest-pinned Linux builder container.

## Rollback Guarantee

Default toolchain remains `1.100.1`. Removing `1.101.0` (`rustup toolchain uninstall 1.101.0`) leaves production builds and lockstepped CI images completely unaffected.
