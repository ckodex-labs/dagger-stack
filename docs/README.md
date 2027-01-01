# Documentation Index (`ckodex-dagger-platform`)

Central Diátaxis navigation index for tutorials, operator how-to guides, reference specifications/security matrices, and architectural explanations (`v1.0.1-rc.6`, Dagger `v1.0.1`, Rust `1.100.1`, Go `1.27`).

---

## 1. Tutorials (Learning-Oriented)

Step-by-step guided onboarding for first-time engineers and reviewers:

| Tutorial | Scope |
| :--- | :--- |
| [01-standalone-quickstart.md](tutorials/01-standalone-quickstart.md) | Fresh-clone walkthrough: toolchain check (`1.100.1` / `1.27`), `make verify`, `make lint`, `make test-all`, `make sdk-package`, `make parity-live`, `make airgap-bundle` + `AIRGAP_OFFLINE=1`, local visual server, and troubleshooting |

---

## 2. How-To Guides (Task-Oriented)

Goal-driven procedures for packaging, air-gap transfer, qualification, CI/CD, and production scenarios:

| Guide | Scope |
| :--- | :--- |
| [RELEASE-PACKAGING.md](sdks/RELEASE-PACKAGING.md) | Deterministic per-SDK tarballs (`LICENSE`, `NOTICE`, vendored local deps), `SDK_RELEASE_MANIFEST.json`, `ML-DSA-87`, `keys/ckodex-release-allowed-signers`, and `SHA384SUMS` |
| [AIRGAP-TRANSFER-RUNBOOK.md](security/AIRGAP-TRANSFER-RUNBOOK.md) | Default `--locked` vs `AIRGAP_OFFLINE=1` + `make airgap-bundle`, DMZ optical-diode staging, `CKX_TOOLCHAIN_REGISTRY`, and zero-cache offline proof |
| [BEYOND-DEVSECOPS-RUST-SDK-CICD.md](usecases/BEYOND-DEVSECOPS-RUST-SDK-CICD.md) | Dogfooded Rust SDK continuous assurance CI/CD (`make dogfood-ci`) and air-gap module catalog (`make module-package`) |
| [CKODEX-USECASES.md](usecases/CKODEX-USECASES.md) | Five production deployment scenarios with Mermaid flows, commands, and evidence receipts |
| [CKX-TSC-001-RUST-1.101-QUALIFICATION.md](toolchains/CKX-TSC-001-RUST-1.101-QUALIFICATION.md) | Side-by-side Rust `1.101.0` qualification guide, M0–M4 gates, custodian runbook, and measured results |

---

## 3. Reference (Information-Oriented)

Authoritative matrices, status tables, security controls, compliance mappings, and verification commands:

### Polyglot SDKs & Benchmarks (`sdks/`)

| Document | Scope |
| :--- | :--- |
| [sdks/README.md](sdks/README.md) | 8-SDK matrix, `LIBDAGGER_1.2` status table (`0..17`), copy-paste quickstarts |
| [sdks/USING-THE-SDKS.md](sdks/USING-THE-SDKS.md) | 1-command multi-ecosystem SDK feed install guide (`PyPI PEP 503`, `NuGet v3`, `Cargo sparse`, `npm/WASM`, `Go`, `Zig`), bundled loaders, cache helpers, and live sessions |
| [sdks/RESILIENCE-AND-MEMORY-SAFETY.md](sdks/RESILIENCE-AND-MEMORY-SAFETY.md) | `RetryPolicy` (`DAGGER_ERR_IO=12` only), `CircuitBreaker`, FFI/WASM memory-safety matrix |
| [sdks/BENCHMARKS.md](sdks/BENCHMARKS.md) | `WARMUP=100` / `SAMPLES=1000` methodology and measured ARM64 Darwin Workstation results |

Per-SDK READMEs: [Rust](../sdks/rust/README.md) | [Zig](../sdks/zig/README.md) | [Go `purego`](../sdks/go-purego/README.md) | [Swift 6](../sdks/swift/README.md) | [C# (.NET)](../sdks/csharp/README.md) | [Python (CFFI)](../sdks/python-cffi/README.md) | [WASM (Browser/Node)](../sdks/wasm-browser/README.md) | [Blood](../sdks/blood/README.md)

### Security, Compliance & Scrutiny

| Document | Scope |
| :--- | :--- |
| [CYBER-SECURITY-SCRUTINY-PACKAGE.md](security/CYBER-SECURITY-SCRUTINY-PACKAGE.md) | STRIDE threat model, CBOM, derogations, closed findings, assessor runbook |
| [SSDLC-SLSA-ASSURANCE-MATRIX.md](security/SSDLC-SLSA-ASSURANCE-MATRIX.md) | Full SSDLC, NIST SSDF (800-218/218A), SLSA Build/Source Track (`SLSA_SOURCE_LEVEL_2_BOOTSTRAP` enforced / `SLSA_SOURCE_LEVEL_3` target) + VSA v1.0, OWASP 2025, NIST 800-61r3 traceability matrix |
| [GA-AUTHORIZATION-CHECKLIST.md](security/GA-AUTHORIZATION-CHECKLIST.md) | `v1.0.1` GA authorization checklist, 4-platform C ABI matrix status, ruleset `30537562` update queue, open POA&M dispositions, and Rust `1.101.0` M4 decision |
| [SECURITY.md](../SECURITY.md) | Supported versions, vulnerability disclosure, SLAs, offline verification |
| [fedramp-high-control-matrix.md](../compliance/ssp/fedramp-high-control-matrix.md) | FedRAMP High / NIST SP 800-53 Rev. 5 control mapping (`OSCAL 1.2.3`) |

### Primary Verification & Artifact Commands

```sh
make verify           # Offline formal, Rego, CNSA 2.0, FIPS, SLSA, sbom-tools, OSCAL 1.2.3 & zero-debt gates
make sbom-audit       # Offline sbom-tools CycloneDX 1.7 + CBOM -> OSCAL 1.2.3 validation & quality gate
make sdk-audit        # Resilience, memory-safety & Git CLI hardening audit across all 8 SDKs
make sdk-bench        # Cross-SDK benchmark sweep -> ci/bench/results/sdk-benchmarks.json
make sdk-package      # Deterministic ML-DSA-87 signed SDK archives + CDX 1.7 + OSCAL 1.2.3 -> artifacts/sdk-packages/
make scrutiny-bundle  # Self-contained OSCAL 1.2.3 + CDX 1.7 assessor bundle -> artifacts/scrutiny-bundle/
make rust-qualify     # CKX-TSC-001 Rust 1.100.1 vs 1.101.0 matrix + M3 Go stdlib custodian verdict
```

---

## 4. Explanation (Understanding-Oriented)

Design rationale, trust-zone architecture, interactive local visuals, and Architecture Decision Records:

### Architecture & Interactive Visuals

| Document / Artifact | Scope |
| :--- | :--- |
| [canonical-architecture.md](architecture/canonical-architecture.md) | Trust-zone partitioning (`Z0`–`Z4`), pure semantic kernel, standalone `ckx-oci-contract`, dual-backend C11 ABI |
| [native-dagger-check-changeset-blueprint.md](architecture/native-dagger-check-changeset-blueprint.md) | Native Dagger `v1.0.0` `Check` and `Changeset` verification blueprint |

**Viewing HTML Visuals Locally:** GitHub renders `.html` files as source code rather than executing them. Open or serve these files locally instead of viewing raw HTML on GitHub:

- **Editorial Overview & Standalone Diagrams:** Open [dagger-stack-overview.html](architecture/dagger-stack-overview.html) or the three standalone visual figures directly in a local browser:
  - [01_trust_zone_cutaway.html](architecture/visuals/01_trust_zone_cutaway.html) - trust-zone cutaway (`Z0`–`Z4` and `LIBDAGGER_1.2` choke point)
  - [02_sdk_benchmark_multiples.html](architecture/visuals/02_sdk_benchmark_multiples.html) — cross-SDK benchmark small multiples (`ce69cfed`)
  - [03_offline_evidence_chain.html](architecture/visuals/03_offline_evidence_chain.html) — offline assurance and evidence pipeline (`13/13` gates, `37` files)
- **Interactive 3D Explainer (ES modules):** Serve locally over loopback HTTP (`python3 -m http.server -d docs/architecture 8080`) and open `http://127.0.0.1:8080/dagger-stack-3d-explainer.html` (or `http://127.0.0.1:8080/dagger-stack-overview.html`).

### Architecture Decision Records (ADRs)

| ADR | Title |
| :--- | :--- |
| [ADR-0001](adr/ADR-0001-trust-zone-monorepo.md) | Trust-Zone Partitioned Monorepo (`Z0`–`Z4`) |
| [ADR-0002](adr/ADR-0002-cnsa2-fips140-3-zero-256ecc.md) | Sovereign CNSA 2.0 + FIPS 140-3, Zero Active 256-bit ECC |
| [ADR-0003](adr/ADR-0003-libdagger-c-abi-rust-zig.md) | Universal `libdagger` C11 ABI (Rust & Zig) |
| [ADR-0004](adr/ADR-0004-ckx-libcontainer-zygote-microvm.md) | `ckx-oci-contract` / `ckx-zygote` / Kata MicroVM Runtime |
| [ADR-0005](adr/ADR-0005-dagger-lb-rust-zig-l7-affinity.md) | Session-Affine L7 Load Balancers (`dagger-lb-rs` & `dagger-lb-zig`) |
| [ADR-0006](adr/ADR-0006-formal-verification-dagger-parity.md) | Formal Verification (Lean 4 + Z3) & Dagger Parity |
| [ADR-0007](adr/ADR-0007-continuous-upstream-parity-reconciliation.md) | Continuous Upstream Parity Reconciliation |
| [ADR-0008](adr/ADR-0008-polyglot-parity-regorus-wasm-dogfood-release.md) | Polyglot Parity, Embedded `regorus`, Browser WASM & Dogfood Release |
| [ADR-0009](adr/ADR-0009-sovereign-module-catalog-cas-sandbox-trace-cli-checks.md) | Sovereign Module Catalog, CAS Proxy, Agent Sandbox, Traces & CLI Checks |
| [ADR-0010](adr/ADR-0010-leased-scope-client.md) | Leased Scope Client (`I1`–`I12`) |
| [ADR-0011](adr/ADR-0011-rust-1-101-qualification-policy.md) | Rust `1.101.0` Side-by-Side Qualification Policy (`CKX-TSC-001`) |
| [ADR-0012](adr/ADR-0012-native-cnsa2-oras-oci11-rust-client.md) | Native Zero-Dependency CNSA 2.0 ORAS / OCI 1.1 Rust Client |
