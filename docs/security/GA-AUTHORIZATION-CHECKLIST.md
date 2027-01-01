# `v1.0.1` GA Authorization Checklist

**Baseline Revision:** `dd658cdee6b7b32fdabe44446ef207a67f00b283` (`v1.0.1-rc.6`)  
**Upstream Dagger:** `v1.0.1` (`ac669653c462624f8d14a656e209b40791fba451`)  
**Production Rust / Go Baseline:** `1.100.1` / `1.27`  
**Current Status:** Pre-GA Release Candidate (NOT GA-authorized)

This checklist records the exact technical evidence, open governance gaps, and human sign-off decisions required before authorizing `ckodex-dagger-platform` `v1.0.1` GA. No item below may be marked complete or signed without independent evidence and explicit human release authority.

---

## 1. Technical, Formal, Parity, and SDK Evidence Matrix

| Area | Evidence / Scope | Status |
| :--- | :--- | :--- |
| **Upstream `v1.0.1` Parity** | Full `v1.0.1` introspection (`161` types, `1058` fields); Rust `dagger-client` regenerated schema, `GraphQlExecError`, `SessionConfig`, and `cache` helpers | Verified locally |
| **8-SDK Parity & Cache Helpers** | Rust, Zig, Go (`purego`), C# (`.NET`), Swift 6, Python (`cffi`), WASM (Browser/Node), and Blood (`0.0.27`) all ship structured GraphQL `EXEC_ERROR` parsing, strict `parseSessionPortUri`, validated cache keys/mounts, and 9 standard presets | Verified in Wave 1 |
| **C11 ABI (`LIBDAGGER_1.2`)** | `34` exact exports across Rust (`libdagger-ffi`) and Zig (`libdagger-zig`); Linux `libdagger.so.1` SONAME & symbol versions; Windows MSVC `/DEF:` export parity | Verified (`v1.0.1-rc.6` + Wave 1) |
| **Bare-Metal Linux `v1.0.1`** | Ubuntu 24.04.5 LTS (`7.0.0-44-generic`, `x86_64`), `250/250` FIPS Rust workspace tests (`1` ignored) + `19/19` `runtime/rust` + `38/38` `libdagger-zig` + `5/5` `--self-check` binaries | Recorded in [bare-metal-v1.0.1-qualification.json](../../compliance/assessment/bare-metal-v1.0.1-qualification.json) |
| **Historical `v1.0.0` Record** | Preserved verbatim without retroactive edits | [bare-metal-v1.0.0-qualification.json](../../compliance/assessment/bare-metal-v1.0.0-qualification.json) |
| **Loopback Admission (`POAM-2026-04`)** | Real `ckodex-gate` (`--features fips`) verified on loopback: signed `@sha256:` admitted with `ML-DSA-87` receipt; `:latest`, tampered sig, non-allowlisted digest, and unsigned `initContainer` denied fail-closed | Recorded in [ckodex-gate-admission-qualification.json](../../compliance/assessment/ckodex-gate-admission-qualification.json) |
| **Formal & Policy Gates** | Lean 4 (`66/66`), Z3 (`12/12`), OPA/Rego (`28/28`), `SC-01..SC-13` sanity gates, OSCAL `1.2.3`, CycloneDX `1.7` | Run `make verify` to re-confirm |
| **Doc & Drift Reconciliation** | Retired `SPDX 2.3` removed from live matrix, primary-source CMVP `#5596` facts synced, stale `ci/modules/` live doc refs updated to `ci/ssdlc-pipeline` (`ADR-0013`) | Verified in Wave 1 |

---

## 2. Multi-Platform C ABI Matrix & GitHub Ruleset `30537562`

`ci/ckx-verify/src/cabi_bundle.rs` and `.github/workflows/cabi-release-matrix.yml` now cover 4 platforms with ELF64 LE `e_machine` validation (`0x3e` for `linux-x86_64`, `0xb7` for `linux-arm64`), Mach-O 64/fat checks (`darwin-arm64`), and PE32+ export checks (`windows-x86_64`).

### Required Status Checks Status

| Check Context | Ruleset `30537562` | `slsa-source-policy.json` | Action Needed |
| :--- | :--- | :--- | :--- |
| `Public Standalone Gate (Rust 1.100.1, Go 1.27, C11 ABI, C#, WASM, FIPS, Sanity)` | Active | Listed | None |
| `Public Offline Parity Lockstep & Compliance Gate` | Active | Listed | None |
| `Multi-Platform C ABI & Fresh-Consumer (Linux x86_64)` | Not yet added | Listed | Apply ruleset update after PR merge |
| `Multi-Platform C ABI & Fresh-Consumer (macOS arm64)` | Not yet added | Listed | Apply ruleset update after PR merge |
| `Multi-Platform C ABI & Fresh-Consumer (Windows x86_64)` | Not yet added | Listed | Apply ruleset update after PR merge |
| `Multi-Platform C ABI & Fresh-Consumer (Linux arm64)` | Not yet added | Queued (first green CI run required) | Add after first green `ubuntu-24.04-arm` run |

Ruleset `30537562` mutation is intentionally **not** performed automatically during local preparation. Apply via `gh api -X PUT repos/ckodex-labs/dagger-stack/rulesets/30537562` only after human review.

---

## 3. SLSA Source Track Gap (`L2 Bootstrap` -> `L3`)

Current posture in [compliance/slsa-source-policy.json](../../compliance/slsa-source-policy.json):
- `current_enforced_level`: `SLSA_SOURCE_LEVEL_2_BOOTSTRAP`
- `target_level`: `SLSA_SOURCE_LEVEL_3`
- `two_party_review_enforced_on_github`: `false` (single-maintainer bootstrap)
- `require_two_party_review_for_ga`: `true`

**GA blocker:** Do not promote `current_enforced_level` to `SLSA_SOURCE_LEVEL_3` until at least one independent second reviewer is assigned across Trust Zones `Z0`–`Z4` in `CODEOWNERS`, `require_two_party_review` is set to `true`, and org-admin bypass is removed from ruleset `30537562`.

---

## 4. Open POA&M Register (Truthful Status & Human Disposition)

| ID | Summary | Latest Evidence | Expiry | Status | Human Disposition |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`POAM-2026-01` (`DER-2026-01`)** | Transitional X.509 (`ECDSA-P384-SHA384` / `RSA >= 3072`) pending native `ML-DSA-87` X.509 OIDs | Offline HSM P-384 roots + `ML-DSA-87` dual-signing active | `2027-12-31` | Open | `[ ] Accept residual risk  [ ] Hold GA` |
| **`POAM-2026-02`** | `ML-DSA-87` signer backend uses RustCrypto `ml-dsa` because AWS-LC FIPS v4 rejects non-empty FIPS 204 `ctx` | Tracked in [cmvp-5596-applicability-audit.json](../../compliance/assessment/cmvp-5596-applicability-audit.json) | `2027-09-30` | Open | `[ ] Accept residual risk  [ ] Hold GA` |
| **`POAM-2026-03`** | Zig / OpenSSL `3.5.9` FIPS provider enclave container rollout | [zig-openssl-fips-qualification.json](../../compliance/assessment/zig-openssl-fips-qualification.json) (prior `3.5.9` KAT verified; fresh Dagger container build blocked pending `openssl-3.5.9.tar.gz`) | `2027-03-31` | Open | `[ ] Stage source & complete  [ ] Accept  [ ] Hold GA` |
| **`POAM-2026-04`** | Live enclave registry-side `ML-DSA-87` image signature enforcement (`CM-14`) | [ckodex-gate-admission-qualification.json](../../compliance/assessment/ckodex-gate-admission-qualification.json) (loopback proof passed; cluster rollout pending) | `2027-06-30` | Open | `[ ] Complete cluster rollout  [ ] Accept  [ ] Hold GA` |
| **`POAM-2026-05`** | Bare-metal Linux runtime re-qualification against official Dagger `v1.0.0` GA | [bare-metal-v1.0.0-qualification.json](../../compliance/assessment/bare-metal-v1.0.0-qualification.json) | `2026-12-31` | **Closed** | Closed |
| **`POAM-2026-06`** | `AWS-LC FIPS 4.3.0` / NIST CMVP `#5596` (`4.0.0`, `RelWithDebInfo`, AL2023-only OE) applicability audit | [cmvp-5596-applicability-audit.json](../../compliance/assessment/cmvp-5596-applicability-audit.json) (`closure_feasibility_analysis` added; runtime emits `5596-UNVERIFIED-OE`) | `2027-03-31` | Open | `[ ] Keep 5596-UNVERIFIED-OE  [ ] Pin 4.0.0/AL2023  [ ] Wait AWS-LC 5` |

---

## 5. `CKX-TSC-001` Rust `1.101.0` M4 Cutover Decision

`rust-toolchain.toml` remains pinned to **`1.100.1`** as the production default and rollback baseline. See [CKX-TSC-001-RUST-1.101-QUALIFICATION.md](../toolchains/CKX-TSC-001-RUST-1.101-QUALIFICATION.md) Section 7 for the latest differential matrix and M3 Go stdlib custodian verdict.

- `[ ]` **Option A (Recommended for `v1.0.1` GA):** Stay on `1.100.1` to keep the GA baseline unchanged; schedule `1.101.0` promotion for `v1.0.2`.
- `[ ]` **Option B:** Promote `1.101.0` after M3 reports `QUALIFIED_CANDIDATE` and human sign-off is recorded.

---

## 6. Release-Authority Sign-Off (Do Not Pre-Sign)

| Role | Name / Identity | Decision | Signature / Date |
| :--- | :--- | :--- | :--- |
| Primary Maintainer | Pending | `[ ] Approve  [ ] Hold` | Pending |
| Independent Reviewer (Zone `Z0`–`Z4`) | Pending | `[ ] Approve  [ ] Hold` | Pending |
| Security / Assurance Authority | Pending | `[ ] Approve  [ ] Hold` | Pending |
