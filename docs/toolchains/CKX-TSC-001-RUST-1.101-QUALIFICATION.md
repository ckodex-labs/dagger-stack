# `CKX-TSC-001`: Rust `1.101.0` Toolchain Qualification Guide

Operator and independent assessor guide for qualifying Rust `1.101.0` alongside the pinned `1.100.1` default/rollback baseline under [ADR-0011](../adr/ADR-0011-rust-1-101-qualification-policy.md).

> **Non-Negotiable Rule:** Never run `rustup default` or `rustup update stable`. Rust `1.100.1` MUST remain intact as the rollback baseline until an M3 custodian verdict and explicit human promotion gate approve cutover.

---

## 1. Capability & Hardening Table

| Capability / Change | Enclave Relevance | Status in `CKX-TSC-001` |
| :--- | :--- | :--- |
| **`trim-paths = "object"`** | Strips `rustc` source paths from compiled object files (`.o`/`.rlib`) | Enabled via `CARGO_PROFILE_RELEASE_TRIM_PATHS=object` in `ci/ssdlc-pipeline` (`policy::HERMETIC_ENV_PINS`, [ADR-0013](../adr/ADR-0013-rust-only-active-ci-pipelines.md)); residual linker paths scanned truthfully in M2 |
| **Git CLI Default Fetching** | Changes default Cargo Git fetch behavior, introducing host Git config/credential trust surface | Hardened closed: `git-fetch-with-cli = false`, `offline = true`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/bin/false`, `SSH_AUTH_SOCK=""` |
| **Windows Job-Object / Process Isolation (`CKX-SBX-001`)** | Ensures sandbox containment never depends on Cargo job-object inheritance | Dedicated regression suite in `services/ckx-agent-sandbox/tests/e2e_agent_sandbox.rs` executed on both `+1.100.1` and `+1.101.0` |
| **Pointer Alignment APIs (`is_aligned` / `align_offset`)** | Supports strict FFI struct alignment checks in `libdagger-ffi` | Empirically probed in M2 alongside C ABI ZST checks |
| **`SyncView` / `#[optimize(...)]` Probes** | Potential ergonomic or size improvements in non-crypto paths | Probed in `/tmp` scratch crate only; **unverified `#[optimize(...)]` directives strictly prohibited on cryptographic paths** |
| **`wasm32-unknown-unknown` Parity** | Ensures Browser WASM kernel compiles cleanly with identical behavior | Differential release build size and unit test parity measured in M1 |

---

## 2. Immediate Low-Risk Wins

1. **Explicit Git CLI hardening** in `third_party/vendor-rust/.cargo/config.toml` (`offline = true`, `git-fetch-with-cli = false`).
2. **Hermetic CI environment variables** in `ci/ssdlc-pipeline` (`policy::HERMETIC_ENV_PINS`) plus `policy::qualify_toolchain_spec` ([ADR-0013](../adr/ADR-0013-rust-only-active-ci-pipelines.md)) — while keeping `policy::RUST_HARDENED_TOOLCHAIN_IMAGE` lockstepped with `deploy/image-digests.lock.json`.
3. **Explicit `CKX-SBX-001` regression coverage** proving breakout attempts (`cmd.exe`, `powershell`, `curl`, `sudo`, path traversal) quarantine fail-closed regardless of compiler version.

---

## 3. Risk Register

| Risk ID | Risk Description | Mitigation / Gate |
| :--- | :--- | :--- |
| `TSC-R1` | Ambient host Git configuration, credential helpers, or SSH agents invoked by default Cargo Git CLI | `git-fetch-with-cli = false`, `offline = true`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `SSH_AUTH_SOCK=""` |
| `TSC-R2` | Platform linkers (e.g., macOS Mach-O UUID / debug info) embed workstation paths despite `trim-paths = "object"` | M2 dual-path build (`/tmp/ckx-repro-a` vs `/tmp/ckx-repro-b`) + `strings` scan recorded verbatim in `qualification-results.json` |
| `TSC-R3` | New `1.101.0` clippy lints (e.g., `DropGuard` / `cfg`) break `-D warnings` CI | M1 records clippy counts across all 12 workspaces on both `+1.100.1` and `+1.101.0` |
| `TSC-R4` | Windows job-object inheritance change weakens sandbox containment | M1 runs `CKX-SBX-001` regression suite on both toolchains |
| `TSC-R5` | Unverified `#[optimize(size/speed)]` alters constant-time behavior | Strictly forbidden inside Zone `Z2` cryptographic code; probe restricted to non-crypto scratch test |

---

## 4. M0–M4 Admission Gates

| Gate | Artifact / Command | Pass Criteria |
| :--- | :--- | :--- |
| **M0: Inventory** | `ci/qualify/rust-1.101/m0-inventory.json` | All 12 `RUST_WORKSPACES` inventoried (Cargo.toml, edition, MSRV, profiles, `build.rs`, `unsafe` counts, FFI C ABI boundaries, target triples) |
| **M1: Differential Build & Test** | `ci/qualify/rust-1.101/run-qualification.sh` | All 12 workspaces built & tested `--offline --locked` on BOTH `+1.100.1` and `+1.101.0` with exact versions, warnings, and `wasm32-unknown-unknown` sizes captured |
| **M2: Reproducibility & Probes** | `ci/qualify/rust-1.101/qualification-results.json` | Dual-path `trim-paths = "object"` SHA-384 comparison (`SOURCE_DATE_EPOCH=1735689600`), verbatim `strings` residual-path scan, Git CLI refusal probe, `SyncView` / `#[optimize]` / alignment probes |
| **M3: Custodian Adjudication** | `ci/qualify/rust-1.101/custodian-verify.go` | Independent zero-dep Go stdlib verifier inspects M0–M2, config hardening, hermetic env, dual-toolchain parity, and zero banned crypto; emits honest `QUALIFIED_CANDIDATE` / `CONDITIONAL` / `BLOCKED` |
| **M4: Human Promotion / Rollback** | Explicit operator change record | Update pinned default only after M3 passes and human sign-off is recorded; otherwise retain `1.100.1` |

---

## 5. M3 Custodian Runbook

```sh
# 1. Install 1.101.0 strictly side-by-side (never change default!)
rustup toolchain install 1.101.0 \
  --profile default \
  --component rustfmt \
  --component clippy \
  --target wasm32-unknown-unknown \
  --target x86_64-pc-windows-gnu

# 2. Confirm default rollback baseline is still 1.100.1
rustc --version

# 3. Execute M0-M2 qualification + M3 custodian adjudication
make rust-qualify

# 4. Run M3 custodian verifier standalone
cd ci/qualify/rust-1.101
GOPROXY=off CGO_ENABLED=0 GOWORK=off go vet custodian-verify.go
GOPROXY=off CGO_ENABLED=0 GOWORK=off go run custodian-verify.go --repo-root ../../..
```

Assessor checks before accepting the verdict:

1. Confirm `custodian-verify.go` uses only Go standard library packages (`GOPROXY=off CGO_ENABLED=0 GOWORK=off`).
2. Confirm `third_party/vendor-rust/.cargo/config.toml` explicitly contains `offline = true` and `git-fetch-with-cli = false`.
3. Confirm `ci/ssdlc-pipeline` retains the lockstepped `policy::RUST_HARDENED_TOOLCHAIN_IMAGE` default matching `deploy/image-digests.lock.json`.
4. Confirm any `FAIL`, clippy warning, or residual linker path in `qualification-results.json` is preserved verbatim — never downgraded or erased.

---

## 6. Rollback Procedure to `1.100.1`

Because `1.100.1` is never removed or overridden during qualification:

1. Halt any candidate CI rollout referencing `1.101.0`.
2. Verify default toolchain on every runner: `rustc --version` must report `1.100.1`.
3. Remove the candidate toolchain if required: `rustup toolchain uninstall 1.101.0`.
4. Re-run `make verify && make lint && make test-all` on `1.100.1` and record the recovery receipt in the evidence ledger.

---

## 7. Measured Qualification Results (Wave-2 Consolidated Table)

Measured empirical outputs written to [ci/qualify/rust-1.101/qualification-results.json](../../ci/qualify/rust-1.101/qualification-results.json) by `make rust-qualify` on `dd658cdee6b7b32fdabe44446ef207a67f00b283` (Darwin `arm64` reference host, local pre-PR working tree with synced OSCAL `assessment-results`) and adjudicated by `ci/qualify/rust-1.101/custodian-verify.go`:

| Metric | Source Field (`qualification-results.json`) | Measured Value |
| :--- | :--- | :--- |
| Default / Rollback Toolchain | `default_rustc_version` | `rustc 1.100.1 (20ddd0171 2026-11-25)` (intact) |
| Baseline Toolchain | `baseline_rustc_version` | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| Candidate Toolchain | `candidate_rustc_version` | `rustc 1.101.0 (4fe83d837 2026-12-22)` / `cargo 1.101.0 (6b5fa4792 2026-12-16)` |
| 12-Workspace Differential Pass/Fail | `workspaces[]` | **12/12 PASS** on both `1.100.1` and `1.101.0`; clippy **12/12 PASS**, warning delta **+0** |
| `wasm32-unknown-unknown` Size Delta | `wasm32_kernel` | `1.100.1`: `2,074,798` B (`83dc3138…95d82`) vs `1.101.0`: `2,101,310` B (`382bb7d0…7e917`, `+26,512` B / `+1.28%`) |
| `trim-paths = "object"` (`dagger-cabi-gen`) | `reproducibility[0]` | **BYTE-IDENTICAL** (`892,176` B, SHA-384 `a9178648…c1885`, zero residual paths) |
| `trim-paths = "object"` (`ckx-verify`) | `reproducibility[1]` | **BYTE-IDENTICAL** (`7,450,576` B, SHA-384 `30cbd44c…05d99`, zero residual paths) |
| Git CLI Default-Fetch Refusal | `feature_probes.git_cli_refusal_status` | **PASS** (refused offline with `CARGO_NET_GIT_FETCH_WITH_CLI=false`) |
| Feature Probes (`1.101.0`) | `feature_probes` | `SyncView`: `NOT_STABILIZED_OR_DIFFERENT_PATH` (`E0599` on `.load()`); `#[optimize(speed/size)]`: `AVAILABLE_STABLE`; `pointer::is_aligned` + ZST: `PASS` |
| `CKX-SBX-001` Sandbox Regression | `services/ckx-agent-sandbox` | **PASS** on both `1.100.1` and `1.101.0` |
| M3 Custodian Verdict | `custodian-verify.go` stdout JSON | **`QUALIFIED_CANDIDATE`** (`8 PASS`, `0 WARN`, `0 FAIL`, exit `0`) |
