# Beyond DevSecOps: Dogfooding the Rust SDK & Air-Gap Module Publishing

Reference mapping of *Beyond DevSecOps: Engineering Trust Across the Complete Software Lifecycle* directly to executable, zero-new-dependency code in `ckodex-dagger-platform`, plus the air-gap publishing guide for downstream and sibling projects.

---

## 1. Architecture & Standards Traceability

| Concept | Concrete Implementation | Primary Symbol / Gate |
| :--- | :--- | :--- |
| **Day 0, Day 1, Day 2+, End of Life** | [lifecycle.rs](../../client-core/rust/libdagger-domain/src/lifecycle.rs) | `LifecyclePhase`, `EngineeringStream` (13 continuous streams) |
| **4-Way Separation (Verify / Assess / Assure / Authorize)** | [lifecycle.rs](../../client-core/rust/libdagger-domain/src/lifecycle.rs) | `evaluate_assessment_adequacy`, `evaluate_release_authorization` (producer != verifier, assessor, authorizer) |
| **Composable Governed DAG & Strict Fan-In** | [workflow.rs](../../sdks/rust/dagger-client/src/workflow.rs) | `GovernedDagRunner`, `validate_workflow_graph`, `evaluate_fan_in` (`Passed`/`Failed`/`Missing`/`Skipped`/`Cancelled`/`Inconclusive`) |
| **Cache Security & Freshness** | [lifecycle.rs](../../client-core/rust/libdagger-domain/src/lifecycle.rs) | `evaluate_cache_for_assurance` (quarantines cross-tenant/upward promotion; rejects stale `policy_epoch` / `vuln_db_epoch` and enforces empty-cache clean room) |
| **Supply Chain Beyond SBOMs** | [lifecycle_ci.rs](../../ci/ssdlc-pipeline/src/lifecycle_ci.rs) + [module_package.rs](../../ci/ckx-verify/src/module_package.rs) | Immutable `@sha256:` ref + approved source/builder + `CycloneDX 1.7` + `OSCAL 1.2.3` + `ML-DSA-87` receipt + OCI Image Layout `1.0.0` |
| **Policy Completeness & Risk Prioritization** | [lifecycle.rs](../../client-core/rust/libdagger-domain/src/lifecycle.rs) + [lifecycle_ci.rs](../../ci/ssdlc-pipeline/src/lifecycle_ci.rs) | Positive/negative/missing-input Rego tests; required-resource coverage check; `prioritize_vulnerability` (CVSS + EPSS + CISA KEV + reachability); `validate_risk_exception` |
| **First-Class Recovery & Requalification** | [lifecycle.rs](../../client-core/rust/libdagger-domain/src/lifecycle.rs) | `evaluate_recovery_authorization` (technical restore alone denied; requires containment, evidence preservation, credential revocation, data integrity, functional + security requal, independent authorizer) |
| **Modernized Standards Baseline** | [lifecycle.rs](../../client-core/rust/libdagger-domain/src/lifecycle.rs) | `StandardControlRef`: `OWASP-2025:A03`, `OWASP-2025:A10`, `NIST-800-61r3`, `SLSA-Build-v1`, `SLSA-Source-v1`, `NIST-SSDF`, `NIST-SSDF-GenAI` |
| **Autonomous Engineering Independence** | [lifecycle_ci.rs](../../ci/ssdlc-pipeline/src/lifecycle_ci.rs) | Distinct SPIFFE identities for producer, verifier, assessor, and authorizer; collusion drill proven `Denied` |

---

## 2. Running the Rust SDK Dogfood Lifecycle CI

Executes the real `DaggerRuntime::init` -> `DaggerClient::open` -> `libdagger-ffi` C11 ABI -> `LoopbackSessionClient` wire path across a 4-wave parallel DAG with dynamic workspace fan-out, embedded `regorus` policy completeness tests, negative collusion / stale-CVE-cache / technical-restore-only drills, RFC 9162 SHA-384 Merkle proofs, `ML-DSA-87` receipt signing, and OCI Image Layout `1.0.0` verification:

```sh
make dogfood-ci
```

Outputs under `artifacts/dogfood-ci/`:
- `lifecycle-assurance-report.json`
- `lifecycle-receipt.mldsa87.json`
- `trusted-root.json`
- `oci-layout/` (2 verified manifests: report subject + signed receipt referrer)

---

## 3. Building & Publishing Air-Gap Modules and Static Modules

Build deterministic, signed, offline-ready archives for all **6 Dagger 1.0 Go CI modules** and **4 static modules** (`static-cabi-rust`, `static-cabi-zig`, `static-wasm-kernel`, `static-rust-sdk-crates`), plus `module-catalog.cdx.json` (`CycloneDX 1.7` + CBOM), `module-catalog-oscal-1.2.3-ar.json`, `MODULE_CATALOG_MANIFEST.sig.json` (`ML-DSA-87`), `SHA384SUMS`, and a 5-manifest `oci-layout/`:

```sh
make module-package
```

### Consuming in Downstream & Sibling Projects (Air-Gap)

`artifacts/module-catalog/downstream/` ships ready-to-copy templates:
- **`dagger.downstream.toml`** — wire the 6 unpacked Dagger 1.0 Go CI modules (`rust-ci`, `zig-ci`, `build-fips`, `verify-parity`, `release-bundle`, `parity-watch`) in any downstream repository with zero internet access.
- **`cargo-offline-sibling.toml`** — `.cargo/config.toml` (`offline = true`, `git-fetch-with-cli = false`) and path-dependency snippet for sibling Rust workspaces consuming `ckodex-static-rust-sdk-crates-<version>.tar.gz`.
- **`publish-enclave-oci.sh`** — verifies `oci-layout/` locally via `ckx-dagger oras layout-verify` and pushes it over CNSA 2.0 mTLS via `ckx-dagger oras layout-push`:

```sh
./artifacts/module-catalog/downstream/publish-enclave-oci.sh \
  https://registry.internal.corp \
  ckodex/dagger-modules \
  /etc/ckx-pki/ca.pem \
  /etc/ckx-pki/client.pem \
  /etc/ckx-pki/client.key
```
