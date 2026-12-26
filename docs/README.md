# Documentation Index (`ckodex-dagger-platform`)

Central navigation index for architecture, ADRs, polyglot SDK guides, security scrutiny, compliance, production use cases, and toolchain qualification (`v1.0.0-rc.1`).

---

## Architecture

| Document | Scope |
| :--- | :--- |
| [canonical-architecture.md](architecture/canonical-architecture.md) | Trust-zone partitioning (`Z0`–`Z4`), pure semantic kernel, dual-backend C11 ABI |
| [dagger-stack-overview.html](architecture/dagger-stack-overview.html) | Interactive air-gap editorial overview with standalone SVG cutaway, Apple M3 Max benchmark multiples, and offline evidence chain ([visuals/](architecture/visuals/)) |
| [dagger-stack-3d-explainer.html](architecture/dagger-stack-3d-explainer.html) | Interactive 5-step Three.js 3D architecture explainer (air-gap vendored Three.js `0.174.0`, mobile-smooth, reduced-motion) |
| [native-dagger-check-changeset-blueprint.md](architecture/native-dagger-check-changeset-blueprint.md) | Native `check` and `changeset` verification blueprint |

## Polyglot SDKs (`sdks/`)

| Document | Scope |
| :--- | :--- |
| [sdks/README.md](sdks/README.md) | 7-SDK matrix, `LIBDAGGER_1.1` status table (`0..17`), copy-paste quickstarts |
| [sdks/RESILIENCE-AND-MEMORY-SAFETY.md](sdks/RESILIENCE-AND-MEMORY-SAFETY.md) | `RetryPolicy` (`DAGGER_ERR_IO=12` only), `CircuitBreaker`, FFI/WASM memory-safety matrix |
| [sdks/RELEASE-PACKAGING.md](sdks/RELEASE-PACKAGING.md) | Deterministic per-SDK tarballs, `SDK_RELEASE_MANIFEST.json`, `ML-DSA-87` + `SHA384SUMS` |
| [sdks/BENCHMARKS.md](sdks/BENCHMARKS.md) | `WARMUP=100` / `SAMPLES=1000` methodology and measured Apple M3 Max results |

Per-SDK READMEs: [Rust](../sdks/rust/README.md) | [Zig](../sdks/zig/README.md) | [Go `purego`](../sdks/go-purego/README.md) | [Swift 6](../sdks/swift/README.md) | [C# (.NET)](../sdks/csharp/README.md) | [Python (CFFI)](../sdks/python-cffi/README.md) | [WASM (Browser/Node)](../sdks/wasm-browser/README.md)

## Security, Compliance & Scrutiny

| Document | Scope |
| :--- | :--- |
| [CYBER-SECURITY-SCRUTINY-PACKAGE.md](security/CYBER-SECURITY-SCRUTINY-PACKAGE.md) | STRIDE threat model, CBOM, derogations, closed findings, assessor runbook |
| [SSDLC-SLSA-ASSURANCE-MATRIX.md](security/SSDLC-SLSA-ASSURANCE-MATRIX.md) | Full SSDLC, NIST SSDF (800-218/218A), SLSA Build/Source L3 + VSA v1.0, OWASP 2025, NIST 800-61r3 traceability matrix |
| [AIRGAP-TRANSFER-RUNBOOK.md](security/AIRGAP-TRANSFER-RUNBOOK.md) | DMZ optical-diode staging, `../ckodex-libcontainer` boundary, `CKX_TOOLCHAIN_REGISTRY`, and zero-cache offline proof (`make airgap-bundle`) |
| [SECURITY.md](../SECURITY.md) | Supported versions, vulnerability disclosure, SLAs, offline verification |
| [fedramp-high-control-matrix.md](../compliance/ssp/fedramp-high-control-matrix.md) | FedRAMP High / NIST SP 800-53 Rev. 5 control mapping (`OSCAL 1.2.3`) |

## Production Use Cases & Toolchain Qualification

| Document | Scope |
| :--- | :--- |
| [CKODEX-USECASES.md](usecases/CKODEX-USECASES.md) | 5 production scenarios with Mermaid flows, commands, and receipts |
| [BEYOND-DEVSECOPS-RUST-SDK-CICD.md](usecases/BEYOND-DEVSECOPS-RUST-SDK-CICD.md) | Dogfooded Rust SDK continuous assurance CI/CD (`make dogfood-ci`) and air-gap module catalog (`make module-package`) |
| [CKX-TSC-001-RUST-1.101-QUALIFICATION.md](toolchains/CKX-TSC-001-RUST-1.101-QUALIFICATION.md) | Rust `1.101.0` qualification guide, M0–M4 gates, custodian runbook, measured table |

## Architecture Decision Records (ADRs)

| ADR | Title |
| :--- | :--- |
| [ADR-0001](adr/ADR-0001-trust-zone-monorepo.md) | Trust-Zone Partitioned Monorepo (`Z0`–`Z4`) |
| [ADR-0002](adr/ADR-0002-cnsa2-fips140-3-zero-256ecc.md) | Sovereign CNSA 2.0 + FIPS 140-3, Zero Active 256-bit ECC |
| [ADR-0003](adr/ADR-0003-libdagger-c-abi-rust-zig.md) | Universal `libdagger` C11 ABI (Rust & Zig) |
| [ADR-0004](adr/ADR-0004-ckx-libcontainer-zygote-microvm.md) | `ckx-libcontainer` / `ckx-zygote` / Kata MicroVM Runtime |
| [ADR-0005](adr/ADR-0005-dagger-lb-rust-zig-l7-affinity.md) | Session-Affine L7 Load Balancers (`dagger-lb-rs` & `dagger-lb-zig`) |
| [ADR-0006](adr/ADR-0006-formal-verification-dagger-parity.md) | Formal Verification (Lean 4 + Z3) & Dagger Parity |
| [ADR-0007](adr/ADR-0007-continuous-upstream-parity-reconciliation.md) | Continuous Upstream Parity Reconciliation |
| [ADR-0008](adr/ADR-0008-polyglot-parity-regorus-wasm-dogfood-release.md) | Polyglot Parity, Embedded `regorus`, Browser WASM & Dogfood Release |
| [ADR-0009](adr/ADR-0009-sovereign-module-catalog-cas-sandbox-trace-cli-checks.md) | Sovereign Module Catalog, CAS Proxy, Agent Sandbox, Traces & CLI Checks |
| [ADR-0010](adr/ADR-0010-leased-scope-client.md) | Leased Scope Client (`I1`–`I12`) |
| [ADR-0011](adr/ADR-0011-rust-1-101-qualification-policy.md) | Rust `1.101.0` Side-by-Side Qualification Policy (`CKX-TSC-001`) |
| [ADR-0012](adr/ADR-0012-native-cnsa2-oras-oci11-rust-client.md) | Native Zero-Dependency CNSA 2.0 ORAS / OCI 1.1 Rust Client |

## Primary Verification & Artifact Commands

```sh
make verify           # Offline formal, Rego, CNSA 2.0, FIPS, SLSA, sbom-tools, OSCAL 1.2.3 & zero-debt gates
make sbom-audit       # Offline sbom-tools CycloneDX 1.7 + CBOM -> OSCAL 1.2.3 validation & quality gate
make sdk-audit        # Resilience, memory-safety & Git CLI hardening audit across all 7 SDKs
make sdk-bench        # Cross-SDK benchmark sweep -> ci/bench/results/sdk-benchmarks.json
make sdk-package      # Deterministic ML-DSA-87 signed SDK archives + CDX 1.7 + OSCAL 1.2.3 -> artifacts/sdk-packages/
make scrutiny-bundle  # Self-contained OSCAL 1.2.3 + CDX 1.7 assessor bundle -> artifacts/scrutiny-bundle/
make rust-qualify     # CKX-TSC-001 Rust 1.100.1 vs 1.101.0 matrix + M3 Go stdlib custodian verdict
```
