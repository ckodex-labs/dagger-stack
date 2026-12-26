# ckodex-dagger-platform

Trust-zone partitioned monorepo for air-gapped, high-compliance Dagger 1.0 execution (`libdagger` C ABI in Rust & Zig, `ckx-container` + `ckx-zygote`, L7 session-affine `dagger-lb-rs` / `dagger-lb-zig`, and Kata/Cloud Hypervisor GitOps).

## Trust Zones

| Zone | Path | Responsibility | Allowed Dependencies |
| :--- | :--- | :--- | :--- |
| **Z0** | `specs/` | C11 ABI (`dagger.h`), Buf v2 Protobufs, Lean 4 / Z3 proofs, OPA/Rego + CNSA 2.0 audit gates, conformance suites | None |
| **Z1** | `runtime/` + `../ckodex-libcontainer` | Canonical OCI runtime (`ckx-container`, `ckx-oci`, `ckx-dagger-shim`) + `runtime/rust/ckx-zygote` UDS adapter (with zero-LGPL pure-Rust cBPF seccomp compiler) | `Z0` |
| **Z2** | `client-core/` | Pure kernel (`libdagger-domain`), `libdagger-adapters` (CNSA 2.0 `rustls`/`aws-lc-rs`, `--features fips`, SPIFFE `RotatingSvidSource`, RFC 8615 OIDC/JWKS, `TRACEPARENT` propagation, Stage 5.2 PKI Guard, `StrictRuntimeFipsVerifier`, `ML-DSA-87` receipts), `libdagger-ffi` & OpenSSL 3.5+/4.x `libdagger-zig` (`tls://`/`https://`), `dagger-cabi-gen` (AOT `--emit-rust`/`--emit-swift`/`--emit-go-module`/`--emit-csharp`) | `Z0` |
| **Z3** | `sdks/`, `services/` | Seven thin polyglot SDKs (`dagger-zig`, Rust `dagger-client`, Swift 6 `DaggerClient`, C# `Ckodex.Dagger`, Python CFFI, zero-CGo Go `purego`, Browser `wasm32` kernel + Trace & Cache-Diff Studio cockpit) + `dagger-lb-rs`, `dagger-lb-zig` (HTTP/1.1+H2, `ckodex-gate`, upstream mTLS, `-Dfips`), `ckodex-gate` sidecar (embedded Microsoft `regorus`), `ckx-cas-proxy`, `ckx-agent-sandbox`, and unified CLI `ckx-dagger` | `Z0`, `Z2` |
| **Z4** | `ci/`, `deploy/`, `third_party/`, `compliance/`, `docs/` | Zero-Python governance CLI (`ci/ckx-verify`), Dagger 1.0 Go CI modules, self-hosting `ci/ssdlc-pipeline` (`CycloneDX 1.7` + `SPDX 2.3` + SLSA v1.0 + `ML-DSA-87` + RFC 9162 Merkle), air-gap K8s/Kata manifests, hardened multi-stage containerfiles (`deploy/Dockerfile.ckx-services`, `deploy/Dockerfile.ckx-runtime`), `deny.toml` supply-chain policy, OSCAL `v1.2.3`, ADRs | `Z0`–`Z3` |

## Cryptographic Posture (CKODEX CNSA 2.0 + FIPS 140-3)

- **TLS:** `TLSv1.3` only, `TLS_AES_256_GCM_SHA384` only (zero TLS 1.2 or older).
- **Key Exchange:** `MLKEM1024` (FIPS 203) or hybrid `SecP384r1MLKEM1024`.
- **Signatures & Receipts:** `ML-DSA-87` (FIPS 204, zeroized seed, domain-separated context) + RFC 9162 SHA-384 Merkle flight recorders. Transitional X.509/OIDC/Sigstore derogation uses `ECDSA-P384-SHA384` (`ES384`) or `RSA >= 3072` (`RSA-PSS-SHA384/512`) paired with `MLKEM1024`/`SecP384r1MLKEM1024` KEX.
- **SBOM & Supply Chain:** Dual `SPDX 2.3` + `CycloneDX 1.7` (with CBOM), verified offline by `sbom-tools` (`cnsa2,pqc,cisa-2026,ntia,ssdf`, quality `cbom >= 85`), emitting `OSCAL 1.2.3` `assessment-results` (`make sbom-audit`, checked by `ci/ckx-verify`); active CNSA 2.0 supply-chain audit enforced in `make verify`.
- **Banned Active Primitives:** Zero `Ed25519`, `ECDSA-P256`/`secp256r1`, `X25519`/`Curve25519`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `ML-KEM-768`, `ML-DSA-44/65`, `ChaCha20-Poly1305`, or `TLS 1.2`.
- **L7 Load Balancers & Gate:** `services/dagger-lb-rs` (double-hop CNSA 2.0 mTLS + live `ckodex-gate` consultation + SPIFFE hot-rotation) and `services/dagger-lb-zig` (OpenSSL 3.5 Strict CNSA 2.0 `MLKEM1024`/`ML-DSA-87` mTLS + signed Merkle audits).

## Public / Standalone Quickstart & Enclave Reference Topology

- **Standalone clones (without sibling `../ckodex-libcontainer` or `../ckodex-dagger-sdk-zig`):** `make verify`, `make lint`, `make test-all`, `make publish-audit`, and `make airgap-bundle` automatically enter standalone mode (skipping `runtime/rust/ckx-zygote` per [ADR-0004](docs/adr/ADR-0004-ckx-libcontainer-zygote-microvm.md) and `sdks/zig`, which consumes `../ckodex-dagger-sdk-zig`). Pass `AIRGAP_STANDALONE=1` to force standalone mode even when siblings exist.
- **Enclave reference topology:** `*.internal.corp` hostnames (`registry.internal.corp`, `git.internal.corp`, `cas.internal.corp`) and [deploy/image-digests.lock.json](deploy/image-digests.lock.json) describe the sovereign air-gap reference enclave. Public GitHub Actions runs `public-offline-standalone-gate` out of the box; full digest-pinned enclave container gates activate when `vars.CKX_TOOLCHAIN_REGISTRY` or `vars.CKX_ENCLAVE_RUNNER=true` is configured.

## Local Verification & Continuous Upstream Parity

```sh
# 100% Offline Formal, Policy, Zero-Debt, & CNSA 2.0 Supply-Chain Gate
make verify

# Complete Zero-Debt Formatting, Clippy (--offline --locked), cargo-deny, Go Vet, & Python Syntax Gate
make lint

# Complete Z0-Z4 Offline Locked Build & Test Suite (Rust, Zig, C11, Go purego, Swift 6, C#, Browser WASM)
make test-all

# Real FIPS 140-3 (CMVP #5314 AWS-LC FIPS) Linux verification example
cargo test --offline --locked --manifest-path services/ckodex-gate/Cargo.toml --features fips

# Hardened non-root (65532:65532) container packaging (full source-to-image or prebuilt dist/)
# docker build -f deploy/Dockerfile.ckx-services --build-arg CARGO_FEATURES=fips --target ckx-dagger -t ckx-dagger:0.1.0-fips .
# docker build -f deploy/Dockerfile.ckx-runtime --target ckx-dagger -t ckx-dagger:0.1.0-fips .

# DMZ Upstream Watchdog (checks latest v1.0.0* tag, secret schemes, engine.json keys)
make parity-check

# Live Upstream Engine Verification (Rust, Zig, Python, Go purego, Swift 6, Browser V8 WASM against pinned v1.0.0* engine)
make parity-live

# Self-Hosting SSDLC / SLSA v1.0 / ML-DSA-87 Release Pipeline + Swift 6 & WASM Cross-Verification
make release-dogfood

# Launch Local Air-Gapped Browser WASM Verification Cockpit (DAGGER_SESSION_TOKEN stays server-side)
dagger api with-session cargo run --offline --locked --manifest-path services/ckx-dagger/Cargo.toml -- studio

# Optional Python user SDK test (not required by the zero-Python core platform)
make test-python-sdk

# Gated Promotion to a New Upstream Tag (with semantic diff & atomic rollback)
make parity-sync TAG=v1.0.0-beta.32
```

## Documentation, SDKs, Benchmarks & Toolchain Qualification

| Area | Document | Primary Command |
| :--- | :--- | :--- |
| **Documentation Index** | [docs/README.md](docs/README.md) | `make verify` |
| **Editorial Architecture Overview & Visuals** | [docs/architecture/dagger-stack-overview.html](docs/architecture/dagger-stack-overview.html) | Open in browser |
| **Interactive 3D Architecture Explainer** | [docs/architecture/dagger-stack-3d-explainer.html](docs/architecture/dagger-stack-3d-explainer.html) | Serve over loopback HTTP (`ckx-dagger studio` or `python3 -m http.server -d docs/architecture 8080`; `file://` blocks ES modules) |
| **7-SDK Matrix & Quickstarts** | [docs/sdks/README.md](docs/sdks/README.md) | `make sdk-audit` |
| **Resilience & FFI Memory Safety** | [docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md](docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md) | `make sdk-audit` |
| **Offline Deterministic SDK Packaging** | [docs/sdks/RELEASE-PACKAGING.md](docs/sdks/RELEASE-PACKAGING.md) | `make sdk-package` |
| **Cross-SDK Benchmarks** | [docs/sdks/BENCHMARKS.md](docs/sdks/BENCHMARKS.md) | `make sdk-bench` |
| **Production Use Cases** | [docs/usecases/CKODEX-USECASES.md](docs/usecases/CKODEX-USECASES.md) | `make verify` |
| **Beyond DevSecOps & Air-Gap Modules** | [docs/usecases/BEYOND-DEVSECOPS-RUST-SDK-CICD.md](docs/usecases/BEYOND-DEVSECOPS-RUST-SDK-CICD.md) | `make dogfood-ci` / `make module-package` |
| **SSDLC / SLSA Assurance Matrix** | [docs/security/SSDLC-SLSA-ASSURANCE-MATRIX.md](docs/security/SSDLC-SLSA-ASSURANCE-MATRIX.md) | `make publish-audit` |
| **Air-Gap Transfer Runbook** | [docs/security/AIRGAP-TRANSFER-RUNBOOK.md](docs/security/AIRGAP-TRANSFER-RUNBOOK.md) | `make airgap-bundle` |
| **Security & Disclosure Policy** | [SECURITY.md](SECURITY.md) | `make publish-audit` |
| **Rust 1.101.0 Qualification (`CKX-TSC-001`)** | [docs/toolchains/CKX-TSC-001-RUST-1.101-QUALIFICATION.md](docs/toolchains/CKX-TSC-001-RUST-1.101-QUALIFICATION.md) | `make rust-qualify` |
| **Toolchain Policy ADR** | [docs/adr/ADR-0011-rust-1-101-qualification-policy.md](docs/adr/ADR-0011-rust-1-101-qualification-policy.md) | `make rust-qualify` |
