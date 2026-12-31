# ADR-0007: Continuous Upstream Dagger v1 Parity Reconciliation

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Tracking upstream Dagger `v1.0.0-beta.x` toward `v1.0.0` GA requires detecting upstream changes (new GraphQL schema types/fields/enums, secret provider schemes, `engine.json` schema keys) without introducing external network dependencies into the air-gapped formal verification path.

## Decision

Separate Day-2 parity maintenance into two strict planes:

1. **Enclave Offline Gate (`make verify`):** Zero external network access. Reads pinned metadata from `specs/upstream/UPSTREAM_PROVENANCE.json`, enforces 4-way secret-scheme lockstep (`Rust <-> Zig <-> C11 <-> Lean 4`) via historical `specs/upstream/schema_diff.py` (deleted; superseded by `ci/ckx-verify schema-diff-test`), audits the pinned introspection schema via `dagger-cabi-gen`, verifies SHA-384 manifest coherence (historically 9 files; now 10 incl. `specs/policy/leased_scope.rego`), and runs Lean 4.36.0 + Z3 5.5.0 + OPA + 3-way C11 ABI + negative tamper checks.
2. **DMZ Watchdog & Atomic Sync (`make parity-check`, `make parity-sync TAG=...`):** Runs exclusively on DMZ staging runners or GitHub Actions schedule (`.github/workflows/upstream-parity-watch.yml`). Compares upstream `v1.0.0*` tags, `secretprovider.go`, and `engine/config/config.go` into `specs/upstream/drift-report.json`. On promotion (`--apply`), computes semantic GraphQL diffs (`COHERENT` / `PARTIAL` / `DECOHERENT`), runs live `dagger api with-session` tests for both Rust and Zig C11 ABIs, re-freezes `manifest.sha384.json`, and atomically rolls back on any verification failure.

## Update Note (`v1.0.0-rc.2`)

- **Zero-Python Upstream Parity Tooling:** `specs/upstream/schema_diff.py` was replaced by the pure-Rust `ci/ckx-verify` subcommands (`ckx-verify schema-diff-test` and `ckx-verify parity-sync`), tracking official Dagger `v1.0.0` GA (`specs/upstream/UPSTREAM_PROVENANCE.json`).

## Update Note (`v1.0.1-rc.1`)

- **Watchdog Scope Fix:** Expanded `ci/ckx-verify/src/schema.rs` and `.github/workflows/upstream-parity-watch.yml` from `v1.0.0*` to `v1.0.*` so patch releases are discovered automatically. Fixed `parity-sync` to accept `/response/data/__schema`, update `ci/modules/*/dagger-module.toml` with atomic rollback, and preserve `schema`, `non_builtin_types`, and `public_api_counts` in `UPSTREAM_PROVENANCE.json`.
- **Dagger `v1.0.1` Promotion:** Promoted to `v1.0.1` (`ac669653c462624f8d14a656e209b40791fba451`). The `v1.0.0` to `v1.0.1` diff is strictly additive (new `ArtifactChange`/`ArtifactChangeKind`/`ArtifactChanges` types, new fields on `Agent`, `Artifacts`, `LLM`, `LLMMessage`, new enum values `AgentMessageDelivery.EXPIRED` and `LLMMessageRole.SUMMARY`, and nullable `Boolean` optional arguments including `Container.withExec(reproducible)`). `specs/formal/manifest.sha384.json` pins 11 files.
