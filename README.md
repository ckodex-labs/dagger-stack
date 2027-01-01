# ckodex-dagger-platform

> **Maturity Status:** `v1.0.1-rc.6`, **Pre-GA Release Candidate** (not yet GA-authorized).
> Production Rust baseline is pinned to **`1.100.1`** (`rust-toolchain.toml`), Go to **`1.27`**, and upstream Dagger to official **`v1.0.1`** (`161` types / `1058` fields).

Trust-zone partitioned monorepo for air-gapped, high-compliance Dagger `v1.0.1` execution (`libdagger` C ABI in Rust & Zig, self-contained `ckx-oci-contract` + `ckx-zygote`, L7 session-affine `dagger-lb-rs` / `dagger-lb-zig`, and Kata/Cloud Hypervisor GitOps).

## What This Is For

- **Outcome:** Deterministic, verifiable, CNSA 2.0 / FIPS 140-3 governed CI and agent execution over Dagger `v1.0.1`, with zero active 256-bit ECC/TLS 1.2 primitives and reproducible offline supply-chain artifacts.
- **Who notices when it works:** Platform engineers who can clone and run `make verify` / `make test-all` cleanly without hidden sibling repos, security reviewers who can verify `ML-DSA-87` / `SHA-384` attestations and OPA default-deny policies offline, and SDK consumers whose downloaded tarballs include `LICENSE`, `NOTICE`, and build standalone.

## Trust-Zone Architecture

```mermaid
flowchart LR
    Z0["Z0: specs/\nC11 ABI · Lean 4 (66/66)\nZ3 (12/12) · OPA/Rego (28/28)"]
    Z1["Z1: runtime/rust/\nckx-oci-contract\nckx-zygote"]
    Z2["Z2: client-core/\nlibdagger-domain/adapters/ffi\nlibdagger-zig · dagger-cabi-gen"]
    Z3["Z3: sdks/ & services/\n8 Polyglot SDKs · ckodex-gate\ndagger-lb-{rs,zig} · cas-proxy · sandbox"]
    Z4["Z4: ci/, deploy/, compliance/\nckx-verify · Rust CI (ADR-0013)\nKata/SPIRE GitOps · OSCAL 1.2.3"]

    Z1 --> Z0
    Z2 --> Z0
    Z3 --> Z0
    Z3 --> Z2
    Z4 --> Z0
    Z4 --> Z1
    Z4 --> Z2
    Z4 --> Z3
```

| Zone | Path | Responsibility | Deps |
| :--- | :--- | :--- | :--- |
| **Z0** | `specs/` | C11 ABI (`LIBDAGGER_1.2`), Protobufs, Lean 4 (`66/66`), Z3 (`12/12`), Rego (`28/28`), conformance | None |
| **Z1** | `runtime/rust/` | Standalone `ckx-oci-contract` + `ckx-zygote` UDS hardening compiler & FSM | `Z0` |
| **Z2** | `client-core/` | `libdagger-domain`, `libdagger-adapters` (FIPS, SPIFFE, OIDC, `ML-DSA-87`), `libdagger-ffi`, `libdagger-zig`, `dagger-cabi-gen` | `Z0` |
| **Z3** | `sdks/`, `services/` | 8 polyglot SDKs + `dagger-lb-{rs,zig}`, `ckodex-gate`, `cas-proxy`, `agent-sandbox`, `ckx-dagger` | `Z0`, `Z2` |
| **Z4** | `ci/`, `deploy/`, `compliance/`, `docs/` | `ckx-verify` (`SC-01..SC-13`), Rust SDK-only CI (`ci/ssdlc-pipeline`, `ADR-0013`), containers (`1.0.1-rc.6`), OSCAL `1.2.3`, ADRs | `Z0`–`Z3` |

## Cryptographic Posture (CNSA 2.0 + FIPS 140-3)

- **TLS:** `TLSv1.3` only, `TLS_AES_256_GCM_SHA384` only. Zero TLS 1.2 or older.
- **Key Exchange:** `MLKEM1024` (FIPS 203) or transitional hybrid `SecP384r1MLKEM1024`.
- **Signatures & Receipts:** `ML-DSA-87` (FIPS 204, zeroized seed, domain-separated context) + RFC 9162 SHA-384 Merkle flight recorders. Transitional X.509/OIDC derogation (`DER-2026-01`, expiry `2027-12-31`) permits `ECDSA-P384-SHA384` (`ES384`) or `RSA >= 3072` (`RS384`/`RS512`/`PS384`/`PS512`) paired with `MLKEM1024`/`SecP384r1MLKEM1024`.
- **Active Ban & Lockfile Note:** Zero active `Ed25519`, `ECDSA-P256`/`secp256r1`, `X25519`/`Curve25519`, `X25519MLKEM768`, `ring`, `x-wing`, or `libseccomp-sys` edges across `cargo tree --locked --edges all --target all`. Cargo retains `rustls-webpki`'s unactivated optional `ring` entry in `Cargo.lock` with zero compiled edges (see [SECURITY.md](SECURITY.md)).
- **Release Signing Public Keys:** [keys/ckodex-release.pub](keys/ckodex-release.pub) and [keys/ckodex-release-allowed-signers](keys/ckodex-release-allowed-signers) (`ecdsa-sha2-nistp384`, fingerprint `SHA256:9UJjg6JAPTjkbvrGIGvOsXkgLbtxG0FgDa2a2SJX4dE`) for `SHA384SUMS.sig`, and [keys/ckodex-release-mldsa87.pub](keys/ckodex-release-mldsa87.pub) (`ML-DSA-87`, 2592 raw bytes) for signed release manifests.
- **SLSA Source Level Honesty:** Target is `SLSA_SOURCE_LEVEL_3`; current GitHub single-maintainer bootstrap posture is honestly reported as **`SLSA_SOURCE_LEVEL_2_BOOTSTRAP`** (`two_party_review_enforced_on_github: false`). Local CLI attestations are labeled `LOCAL_DEV_ATTESTATION` (`ephemeral_local_key: true`).

## Quickstart (Clean-Room Friendly)

New to the repository? Follow the step-by-step [Standalone Quickstart Tutorial](docs/tutorials/01-standalone-quickstart.md).

Default `make` targets run online with `--locked` lockfile pinning (no vendored crates required on a fresh clone). For strict disconnected air-gap builds, pass `AIRGAP_OFFLINE=1` after staging vendors with `make airgap-bundle`.

```sh
# 1. Verify pinned toolchains (Rust 1.100.1 via rust-toolchain.toml, Go 1.27)
rustc --version && go version

# 2. Full governance, formal (Lean 4 / Z3 / OPA), zero-debt, CNSA 2.0 & SC-01..SC-13 sanity gates
make verify

# 3. Formatting, strict clippy (-D warnings), cargo-deny, Go vet, Zig fmt, JS/C# checks
make lint

# 4. Complete Z0-Z4 test suite (runtime/rust, client-core, all 8 SDKs, all services, C11 harness)
make test-all

# 5. Live FIPS 140-3 (AWS-LC FIPS 4.3.0; CMVP #5596 static, OE applicability under audit via POAM-2026-06) tests
make test-fips

# 6. Deterministic self-contained SDK tarballs (LICENSE, NOTICE, bundled local deps)
make sdk-package

# 7. Live upstream Dagger v1.0.1 parity tests (requires Docker)
make parity-live

# 8. Strict disconnected air-gap vendor staging & zero-cache proof
make airgap-bundle
# Thereafter: AIRGAP_OFFLINE=1 make verify && AIRGAP_OFFLINE=1 make test-all

# 9. Verify a release signature using the published allowed_signers file
ssh-keygen -Y verify -f keys/ckodex-release-allowed-signers -I ckodex-release@ckodex.io -n file -s <artifact>.sig < <artifact>
```

## Viewing Architecture Visuals Locally

GitHub displays `.html` files as source code. To view interactive diagrams and the 3D explainer locally:

- **Editorial Overview & Standalone Visuals:** Open `docs/architecture/dagger-stack-overview.html` or `docs/architecture/visuals/01_trust_zone_cutaway.html`–`03_offline_evidence_chain.html` directly in a browser.
- **3D Explainer (ES modules):** Serve over loopback HTTP (browsers block ES modules on `file://`), e.g.:
  `python3 -m http.server -d docs/architecture 8080` and open `http://127.0.0.1:8080/dagger-stack-3d-explainer.html`. A static SVG fallback renders automatically when WebGL is unavailable.

## Documentation & Governance

| Area | Document | Command |
| :--- | :--- | :--- |
| **Tutorial** | [01-standalone-quickstart.md](docs/tutorials/01-standalone-quickstart.md) | `make verify` |
| **Docs Index** | [docs/README.md](docs/README.md) | `make verify` |
| **Using the SDKs** | [USING-THE-SDKS.md](docs/sdks/USING-THE-SDKS.md) | `ckx-verify feed-build` |
| **8-SDK Matrix** | [docs/sdks/README.md](docs/sdks/README.md) | `make sdk-audit` |
| **FFI Safety** | [RESILIENCE-AND-MEMORY-SAFETY.md](docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md) | `make sdk-audit` |
| **SDK Packages** | [RELEASE-PACKAGING.md](docs/sdks/RELEASE-PACKAGING.md) | `make sdk-package` |
| **Benchmarks** | [BENCHMARKS.md](docs/sdks/BENCHMARKS.md) | `make sdk-bench` |
| **SLSA / SSDF** | [SSDLC-SLSA-ASSURANCE-MATRIX.md](docs/security/SSDLC-SLSA-ASSURANCE-MATRIX.md) | `make publish-audit` |
| **Air-Gap Runbook** | [AIRGAP-TRANSFER-RUNBOOK.md](docs/security/AIRGAP-TRANSFER-RUNBOOK.md) | `make airgap-bundle` |
| **Security** | [SECURITY.md](SECURITY.md) | `make publish-audit` |
| **Changelog** | [CHANGELOG.md](CHANGELOG.md) | `make verify` |
| **Rust Policy** | [ADR-0011](docs/adr/ADR-0011-rust-1-101-qualification-policy.md) | `make rust-qualify` |
