# Changelog

All notable changes to `ckodex-dagger-platform` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0-rc.1] - 2026-12-25

### Added

- **Universal C11 ABI & FIPS/CNSA 2.0 Client Core (`LIBDAGGER_1.1`):** Rust (`libdagger-ffi`) and Zig (`libdagger-zig`) implementations backed by `aws-lc-rs` (FIPS 140-3 CMVP #5314), TLS 1.3 `TLS_AES_256_GCM_SHA384`, `ML-KEM-1024`, `ML-DSA-87`, and `SHA-384`.
- **7 Polyglot SDKs:** Rust (`dagger-client`), Zig, Go (`purego`), Swift 6, C# (`.NET` pure-BCL), WASM browser kernel, and optional Python (`cffi`) user SDK, all verified for schema and C ABI parity.
- **Formal Verification & Policy Engine:** Lean 4 proofs (`37/37`), Z3 SMT checks (`10/10` unsat), OPA/Rego policy gates (`18/18` tests), and embedded `regorus` enforcement.
- **Supply-Chain & Compliance Suite:** Deterministic CycloneDX `1.7` + CBOM generation validated offline via `sbom-tools`, 7-document OSCAL `1.2.3` compliance suite, SLSA Build Level 3 DSSE v1 (`in-toto` Statement v1 + Provenance v1.0), SLSA Source Track Level 3 policy (`compliance/slsa-source-policy.json`), and DSSE + `ML-DSA-87` SLSA VSA v1.0 (`vsa.intoto.jsonl`).
- **Native CNSA 2.0 ORAS / OCI 1.1 Client:** Zero-new-dependency `OciLayoutStore` and `Cnsa2OrasClient` for air-gapped OCI Image Layout `1.0.0` packaging and referrer discovery.
- **Beyond DevSecOps Rust SDK CI:** Pure lifecycle domain kernel (`libdagger-domain::lifecycle`), `GovernedDagRunner` (`dagger-client::workflow`), and offline dogfood CI (`make dogfood-ci`).
- **Air-Gap Module & Static Module Catalog:** Deterministic packaging of 6 Dagger 1.0 Go CI modules and 4 static modules (`static-cabi-rust`, `static-cabi-zig`, `static-wasm-kernel`, `static-rust-sdk-crates`) with CycloneDX `1.7`, OSCAL `1.2.3`, `ML-DSA-87` signing, OCI 1.1 layout, and downstream templates (`make module-package`).
- **Pre-Publish Readiness Gate:** `ckx-verify publish-audit` (`make publish-audit`) enforcing root governance docs, SHA-pinned CI workflows, zero workstation path leaks, SLSA Source L3 policy integrity, SSDLC/SLSA matrix coverage, and signed VSA v1.0 emission.

### Changed

- Migrated vendored `ckx-oci-container` from unmaintained `chrono` (`RUSTSEC-2026-0543`) to `jiff` `1.1`, achieving zero `cargo-deny` advisory exceptions across all 12 Rust workspaces.

### Known Open POA&M Items

- `DER-2026-01`: Transitional X.509 (`ECDSA-P384-SHA384` / `RSA >= 3072`) derogation pending native `ML-DSA-87` X.509 OIDs (`2027-12-31`).
- `POAM-2026-02`: CMVP-validated `ML-DSA-87` signer backend migration once GA (`2027-09-30`).
- `POAM-2026-03`: OpenSSL FIPS provider rollout in Zig enclave container images (`2027-03-31`).
