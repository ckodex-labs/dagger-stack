# SSDLC, SLSA, NIST SSDF & OWASP 2025 Assurance Matrix

**Platform:** `ckodex-dagger-platform` (`v1.0.1-rc.6`)  
**Assurance Profile:** CNSA 2.0 Sovereign Strict / AWS-LC FIPS 4.3.0 (CMVP #5596 OE under audit) / OSCAL `1.2.3` / CycloneDX `1.7`  
**Primary Gate:** `make publish-audit` & `make release-gates`

This document maps the repository's concrete controls, files, and offline verification gates across the full SSDLC and SLSA spectrum. Open residual risks remain truthfully open until remediated.

---

## 1. NIST SSDF (SP 800-218 & SP 800-218A GenAI Profile)

| Group | Control Scope | Repository Evidence | Automated Gate |
| :--- | :--- | :--- | :--- |
| **`PO.1`–`PO.5`** | Define security requirements, roles, toolchains, criteria, and protected environments | [CODEOWNERS](../../CODEOWNERS), [compliance/repo-manifest.yaml](../../compliance/repo-manifest.yaml), [SECURITY.md](../../SECURITY.md), [CONTRIBUTING.md](../../CONTRIBUTING.md), [ADR-0011](../adr/ADR-0011-rust-1-101-qualification-policy.md) | `ckx-verify publish-audit`, `ckx-verify validate-manifests --strict-enclave-release` |
| **`PS.1`–`PS.3`** | Protect source code, preserve provenance, and archive immutable release evidence | [compliance/slsa-source-policy.json](../../compliance/slsa-source-policy.json), [ci/ckx-verify/src/module_package.rs](../../ci/ckx-verify/src/module_package.rs), [ci/ckx-verify/src/evidence_bundle.rs](../../ci/ckx-verify/src/evidence_bundle.rs) | `make scrutiny-bundle`, `make module-package`, `make publish-audit` |
| **`PW.1`–`PW.9`** | Threat modeling, safe APIs/ABI, dependency pinning, static/formal analysis, and testing | [specs/abi/dagger.h](../../specs/abi/dagger.h), [specs/formal/](../../specs/formal/), [deny.toml](../../deny.toml), [client-core/rust/libdagger-domain/src/lifecycle.rs](../../client-core/rust/libdagger-domain/src/lifecycle.rs) | `make verify`, `make lint`, `make test-all`, `make test-fips`, `make sdk-audit` |
| **`RV.1`–`RV.3`** | Vulnerability identification, CVSS/EPSS/CISA KEV triage, response, and root-cause remediation | [ci/ssdlc-pipeline/src/lifecycle_ci.rs](../../ci/ssdlc-pipeline/src/lifecycle_ci.rs), [compliance/assessment/ckodex-poam-oscal.json](../../compliance/assessment/ckodex-poam-oscal.json), [SECURITY.md](../../SECURITY.md) | `make dogfood-ci`, `ckx-verify sbom-audit`, `cargo-deny advisories` |
| **SP `800-218A`** | GenAI / autonomous engineering separation of producer, verifier, assessor, and authorizer | [client-core/rust/libdagger-domain/src/lifecycle.rs](../../client-core/rust/libdagger-domain/src/lifecycle.rs), [services/ckx-agent-sandbox/](../../services/ckx-agent-sandbox/), [docs/usecases/BEYOND-DEVSECOPS-RUST-SDK-CICD.md](../usecases/BEYOND-DEVSECOPS-RUST-SDK-CICD.md) | `make dogfood-ci` (`ROLE-SEPARATION-COLLUSION` negative drill) |

## 2. SLSA Full Spectrum (Build Track, Source Track & VSA v1.0)

| Track / Level | Status | Implementation & Verification |
| :--- | :--- | :--- |
| **Build Track L0–L1** | Verified locally | Reproducible `in-toto` Statement v1 + SLSA Provenance v1.0 (`provenance.slsa.json`) emitted by `ci/ssdlc-pipeline` with `SOURCE_DATE_EPOCH` and zero synthetic digests |
| **Build Track L2–L3** | Enclave-gated (truthful level) | DSSE v1 (`application/vnd.in-toto+json`) signed with FIPS 204 `ML-DSA-87` (`provenance.intoto.jsonl`); `achievedSlsaBuildLevel` reports `3` strictly under `enclave-release` + external key custody + live FIPS, otherwise `1` |
| **Source Track L0–L3** | Bootstrap enforced (`SLSA_SOURCE_LEVEL_2_BOOTSTRAP`) / Target `SLSA_SOURCE_LEVEL_3` | [compliance/slsa-source-policy.json](../../compliance/slsa-source-policy.json) honestly reports **`SLSA_SOURCE_LEVEL_2_BOOTSTRAP`** currently enforced (`two_party_review_enforced_on_github: false` during single-maintainer bootstrap) and **`SLSA_SOURCE_LEVEL_3`** as the GA target: protected `main`/`release/*`, immutable `v*` tags, signed commits/tags (`ssh-mldsa87-p384` or transitional P-384/RSA-4096), two-party review required for GA (`require_two_party_review_for_ga: true`), zero force-push, Trust-Zone `CODEOWNERS` |
| **SLSA VSA v1.0** | Verified | `SLSA_VSA_V1_PREDICATE` (`https://slsa.dev/verification_summary/v1`) verified by `verify_dsse_slsa_vsa_v1` in [receipt.rs](../../client-core/rust/libdagger-adapters/src/receipt.rs), emitted by `ci/ssdlc-pipeline` and `ckx-verify publish-audit` (`vsa.intoto.jsonl`) |
| **OCI 1.1 Referrers** | Verified offline | Air-gapped `OciLayoutStore` packs manifests, CycloneDX `1.7`, OSCAL `1.2.3`, DSSE provenance, DSSE VSA, and `ML-DSA-87` receipts with SHA-384 verification |

## 3. OWASP Top 10:2025 & NIST SP 800-61 Rev. 3

| Standard | Control / Focus | Implementation & Evidence |
| :--- | :--- | :--- |
| **OWASP Top 10:2025 `A03`** | Software Supply Chain Failures | Digest-pinned container images (`deploy/image-digests.lock.json`), 40-hex SHA-pinned GitHub Actions (`.github/workflows/`), `cargo-deny` (`advisories`, `bans`, `licenses`), `sbom-tools` offline CycloneDX `1.7` validation, `git-fetch-with-cli = false`, `auto-clean-frequency = "never"` |
| **OWASP Top 10:2025 `A10`** | Mishandling of Exceptional Conditions | `#![forbid(unsafe_code)]` across non-FFI/non-WASM Rust crates (`libdagger-ffi` and `wasm32` ABI exports intentionally isolate `unsafe`), zero production `.unwrap()`/`.expect()`, fail-closed policy/crypto/tamper checks, bounded HTTP/1.1 & OCI readers |
| **NIST SP `800-61` Rev. 3** | Incident Response, Recovery & Retirement | Containment, forensic evidence preservation, credential revocation, data integrity check, security requalification (`TECHNICAL-RESTORE-WITHOUT-SECURITY-REQUAL` drill), and EOL retirement gates in `libdagger-domain::lifecycle` |

## 4. Supply-Chain Formats, Cryptography & Verification Suite

- **OSCAL `1.2.3`:** Complete 7-document offline suite (`catalog`, `component-definition`, `profile`, `ssp`, `assessment-plan`, `assessment-results`, `plan-of-action-and-milestones`) verified by `ckx-verify oscal-check`.
- **CycloneDX `1.7` + CBOM:** Generated deterministically and validated offline by `sbom-tools` (`cnsa2,pqc,cisa-2026,ntia,ssdf`).
- **CNSA 2.0 + FIPS 140-3:** Zero active 256-bit ECC, zero TLS 1.2, `ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM`, `SHA-384`, `HMAC-SHA384`. Note: `aws-lc-fips-sys 0.14.6` compiles `AWS-LC FIPS 4.3.0` (NIST CMVP `#5596` static / `#5595` dynamic, NOT `#5314` AWS-LC 3). CMVP `#5596` **does** approve `ML-DSA` (`ML-DSA-44`/`65`/`87` KeyGen/SigGen/SigVer) and `ML-KEM` (KeyGen/EncapDecap), reported at runtime via `CALL_SERVICE_AND_CHECK_APPROVED()` — prior notes citing legacy `fips.c` `kApprovedAlgorithms[]` were inaccurate (see [cmvp-5596-applicability-audit.json](../../compliance/assessment/cmvp-5596-applicability-audit.json)). However, CMVP `#5596` validates `AWS-LC FIPS 4.0.0` (`aws-lc-fips-2025-09-12`) with `RelWithDebInfo` on Amazon Linux 2023 only (Vendor-Affirmed OEs: `N/A`), and `AWS-LC` FIPS module v4 rejects non-empty `ML-DSA` domain-separation contexts (`POAM-2026-02`). Exact OE and build-flag applicability remain open under `POAM-2026-06`; runtime builds emit `5596-UNVERIFIED-OE` rather than asserting validated CMVP compliance.
- **Time-Tampering & Replay Protection:** `libdagger-domain::time_guard` (`UtcTimestamp`, `ClockGuard`, bounded canonical `RCv1` `ReplayCache`) and `libdagger-adapters::time_guard` (`Cnsa2TimestampVerifier` with `ML-DSA-87` + constant-time `HMAC-SHA384`, authenticated snapshot round-tripping), wired live into `ckodex-gate --self-check` and `make dogfood-ci` (`TIME-TAMPER-*` drills).
- **Datetime Hygiene:** `jiff 1.1` mandatory across Rust workspaces; `cargo-deny` runs with zero advisory exceptions (`ignore = []`) and permanently bans `chrono`, `chrono-tz`, `time-tz`, and `temporal`.
- **Zero-Secret & Zero-Leak Hygiene:** `gitleaks` hook and `publish-audit` scan enforcing zero committed secrets and zero personal workstation paths.
- **Air-Gap Transfer & Zero-Cache Verification:** `make airgap-bundle` stages offline vendors (`--standalone-only` stages the 11 host/SDK/service/CI workspaces excluding Linux-only `runtime/rust`), verifies `SHA384SUMS`, and proves zero-cache Rust/Go/C# builds with empty `CARGO_HOME`/`GOMODCACHE`/`NUGET_PACKAGES`; `sdks/csharp/NuGet.Config` clears NuGet feeds, and workflows use `vars.CKX_TOOLCHAIN_REGISTRY` with immutable `@sha256` pins. See [AIRGAP-TRANSFER-RUNBOOK.md](AIRGAP-TRANSFER-RUNBOOK.md).

## 5. Truthful Open POA&M & Derogation Register

| ID | Scope | Expiry | Status |
| :--- | :--- | :--- | :--- |
| **`POAM-2026-01` (`DER-2026-01`)** | Transitional X.509 (`ECDSA-P384-SHA384` / `RSA >= 3072`) interoperability pending native `ML-DSA-87` X.509 OIDs | `2027-12-31` | Open (compensating controls active) |
| **`POAM-2026-02`** | Migration of `ML-DSA-87` signer backend to CMVP-validated AWS-LC FIPS provider once GA | `2027-09-30` | Open |
| **`POAM-2026-03`** | Configured OpenSSL FIPS provider rollout in Zig enclave container images | `2027-03-31` | Open |
| **`POAM-2026-04`** | Live enclave registry-side `ML-DSA-87` image signature enforcement (`CM-14`) | `2027-06-30` | Open |
| **`POAM-2026-05`** | Bare-metal Linux runtime re-qualification against official Dagger `v1.0.0` GA ([evidence](../../compliance/assessment/bare-metal-v1.0.0-qualification.json)) | 2026-12-31 | Closed |
| **`POAM-2026-06`** | AWS-LC FIPS `4.3.0` / NIST CMVP `#5596` Security Policy OE, static build-flag, and algorithm-boundary applicability audit | `2027-03-31` | Open |
