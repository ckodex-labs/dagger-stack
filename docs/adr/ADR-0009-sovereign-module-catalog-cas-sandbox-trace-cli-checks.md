# ADR-0009: Sovereign Module Catalog, Two-Tier CAS Mesh, AI Agent Sandbox, Trace Studio, Unified CLI, and Native `Check`/`Changeset` Governance

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

Following completion of the trust-zone monorepo (`Z0`–`Z4`), 100% polyglot schema parity against Dagger (historical 2026-12-20 `v1.0.0-beta.32` baseline; superseded by `v1.0.0` GA), embedded `regorus`, browser WASM kernel, and zero-technical-debt hardening (ADR-0001 through ADR-0008), six platform capabilities were required to make the sovereign Dagger stack production-complete for teams, CI runners, and AI agents without weakening CNSA 2.0 or Zone `Z0` immutability.

## Decision

1. **Phase 1 — Signed Module Catalog & Capability Attenuation (pre-squash SHAs `d058b2b`, `cbec5a8`):**
   - Pure domain `CapabilityLease` / `ModuleCapabilityManifest` attenuation in `libdagger-domain` (child authority cannot exceed parent pool, secret schemes, network, mounts, or TTL).
   - `ckodex-gate` endpoints `POST /v1/lease/attenuate` and `POST /v1/module/admit` signed with FIPS 204 `ML-DSA-87` and recorded in the bounded epoch-chained RFC 9162 SHA-384 Merkle ledger.
   - OCI 1.1 catalog packager/verifier (`ci/ckx-verify/src/module_catalog.rs`, backed by `libdagger-adapters::oras`) and protobuf contract (`specs/proto/ckx/catalog/v1/catalog.proto`).
   - Showstopper hardening: configurable `DAGGER_SESSION_TIMEOUT_SECS` (default `3600s`), bounded event/secret/Merkle buffers, H2 adaptive backoff, HTTP smuggling rejection, and `engine.json` BuildKit GC bounds.

2. **Phase 2 — Distributed Two-Tier Sovereign CAS Mesh (pre-squash SHA `d1275d5`):**
   - Pure `evaluate_cas_access` rules separating `protected-rw` writes from downward `protected-rw -> isolated-pr-ro` warm read-only hits while quarantining PR writes and upward reads as `CAS_POISONING_ATTEMPT`.
   - `ckodex-gate` `POST /v1/cas/authorize` + CNSA 2.0 mTLS `services/ckx-cas-proxy` verified end-to-end against live `ckodex-zot` (`127.0.0.1:28500`).
   - K8s Deployment, NetworkPolicy, PDB, SPIRE entry, `engine.toml` `[registry."cas.internal.corp"]`, and DMZ lockstep wiring.

3. **Phase 3 — Governed AI Agent Sandbox Runtime (pre-squash SHA `17e8144`):**
   - Pure `AgentSandboxSession`, `AgentSandboxPolicy`, `AgentBudget`, and append-only SHA-384 checkpoint DAG supporting speculative `fork_branch`, `rewind`, `replay`, and `verify_dag_integrity`.
   - `ckodex-gate` `POST /v1/sandbox/authorize-step` + `services/ckx-agent-sandbox` with `SandboxExecBackend` (`DeterministicMockBackend` and live `DaggerGraphQlBackend` enforcing `disableDaggerInDagger: true`, `insecureRootCapabilities: false`, `expect: ANY`).
   - Dedicated `untrusted-sandbox` Kata Cloud Hypervisor StatefulSet (`CKX_CACHE_MODE=none`, `CKX_SANDBOX_NET=isolated`).

4. **Phase 4 — Sovereign Trace & Cache-Diff Studio (pre-squash SHA `adde9be`):**
   - Pure zero-float critical-path analyzer (`cache_hit_ratio_bps` in `0..=10_000`) and semantic cache-diff engine distinguishing root-cause misses from downstream cascades.
   - Wired into `sdks/wasm-browser/kernel` (`analyze_trace`, `diff_traces`), bounded local OTLP/HTTP JSON trace collector in historical deleted `sdks/wasm-browser/web/bridge.py` (`POST /v1/traces`, `GET /v1/traces`, zero WebSockets; superseded by `ckx-dagger studio`), and Panel 4 in the offline cockpit UI.

5. **Phase 5 — Zero-Friction `ckx-dagger` CLI (pre-squash SHA `5c66402`):**
   - Unified `#![forbid(unsafe_code)]` Rust CLI (`services/ckx-dagger`) covering `doctor`, `init`, `verify`, `lease mint|attenuate`, `cas check`, `sandbox`, `trace analyze|diff|push`, `query`, and `--self-check` with `--json` output.

6. **Phase 6 — Native `dagger check` + `Changeset` Governance:**
   - Pure `evaluate_changeset` (enforcing frozen Zone `Z0` immutability, path-traversal quarantine, prefix/size bounds, and `FAIL`/`FAIL_EARLY` conflict modes) and `evaluate_check_suite` (hard-invariant dominance for required checks).
   - Typed `Changeset` and `Check` GraphQL builders in `sdks/rust/dagger-client/src/v1.rs` matching historical `v1.0.0-beta.32` introspection (now updated to Dagger `v1.0.0` GA).
   - `ckx-dagger check` and `ckx-dagger changeset check` commands plus `specs/proto/ckx/check/v1/check.proto`.

## Invariants Preserved

- All 9 historically frozen Zone `Z0` files remain byte-for-byte unchanged in the 2026-12-20 snapshot (`specs/formal/manifest.sha384.json`, later expanded to 10 pinned files incl. `specs/policy/leased_scope.rego`).
- Zero active 256-bit ECC, zero `TLS 1.2`, zero WebSockets, zero `unsafe` inside domain/service kernels, zero production `.unwrap()`/`.expect()`, zero `#[allow(`, zero `TODO`/`FIXME`.
- All Rust workspaces resolve strictly `--offline --locked` with zero banned dependencies in `ci/ckx-verify` (`audit-cnsa2`).

## Update Note (`v1.0.0-rc.2`)

- **Historical Pre-Squash Commit SHAs:** Commit SHAs cited above (`d058b2b`, `cbec5a8`, `d1275d5`, `17e8144`, `adde9be`, `5c66402`) reference pre-squash development commits and are not ancestors of squashed `main`/`v1.0.0-rc.1`.
- **Zero-Python Studio Bridge:** `sdks/wasm-browser/web/bridge.py` (deleted) was replaced by the pure-Rust `ckx-dagger studio` command (`services/ckx-dagger/src/studio.rs`).
- **Dagger `v1.0.0` GA:** Generated schemas, `v1.rs` builders, and parity gates now target official Dagger `v1.0.0` GA (`specs/upstream/UPSTREAM_PROVENANCE.json`).
