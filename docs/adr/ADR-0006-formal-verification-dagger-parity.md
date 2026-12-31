# ADR-0006: 5-Stage Proof-Driven Engineering (PDE) Formal Verification for Dagger 1.0 Parity

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Claims of full parity with Dagger 1.0 across `libdagger` (Rust + Zig C11 ABI), `ckx-container` / `ckx-zygote`, `dagger-lb-rs` / `dagger-lb-zig`, and OPA/Rego enclave policies require mathematical assurance against specification drift, hidden proof axioms, PR cache-poisoning regressions, and 256-bit ECC / TLS 1.2 policy escapes.

## Decision

Adopt the 5-stage Proof-Driven Engineering (PDE) verification suite under `specs/formal/`:

1. **Frozen Specification & SHA-384 Manifest (`specs/formal/lean/DaggerParity/Spec.lean`, `specs/formal/manifest.sha384.json`):** Separates normative specification from proofs and verifies SHA-384 digests before trusting any proof run (failing closed with `DECOHERENT` on drift).
2. **Machine-Checked Lean 4.36.0 Proofs (`specs/formal/lean/DaggerParity/Proofs.lean`, `AxiomAudit.lean`):** Proves 23 theorems spanning secret URI/128 KB/cache-key non-interference, workspace precedence and `[sdks.*]` non-inheritance, `check-generated` drift rejection, L7 PR cache-poisoning non-interference, CNSA 2.0 + zero-256-bit-ECC/TLS 1.3 rules, FFI `struct_size`/POST invariants, OCI lifecycle FSM safety, 6D anti-invariant dominance, and strict Trust-Zone DAG acyclicity. Every theorem is audited via `#print axioms` against `{propext, Classical.choice, Quot.sound}` only (`sorryAx`, `Lean.ofReduceBool`, and `Lean.trustCompiler` forbidden).
3. **Independent Z3 5.5.0 SMT-LIB2 Cross-Verification (`specs/formal/smt/dagger_parity.smt2`):** Independently proves 7 `unsat` obligations over the same invariants.
4. **Differential Parity Oracle (historical `specs/formal/oracle/parity_oracle.py`, deleted — superseded by `ci/ckx-verify`):** Cross-checks OPA/Rego (`39` cases), C11 ABI (`harness` + `harness-rust` + 23 `LIBDAGGER_1.0` symbols), Rust + Zig offline test suites, and a 14-point Dagger 1.0 parity feature matrix.
5. **Fail-Closed Negative Tamper Tests & Evidence Receipt (historical `specs/formal/test_negative_tamper.py`, deleted — superseded by `ci/ckx-verify`; `specs/formal/receipt.json`):** Proves tampered SHA-384 manifests, `sorryAx`, and weakened SMT properties fail closed, and records an explicit Dependency & Assumption Boundary DAG distinguishing machine-proved invariants from assumed external boundaries (AWS-LC FIPS #5314, Linux kernel syscalls, Kata KVM hardware, upstream Dagger Go Engine).

## Update Note (`v1.0.0-rc.2`)

- **Expanded Formal Scope:** Lean 4.36.0 proofs expanded from 23 to **56/56** theorems (covering Leased Scope invariants `I1`–`I12` per [ADR-0010](ADR-0010-leased-scope-client.md), reset-evidence gates, and positive non-vacuity witnesses), Z3 SMT-LIB2 expanded to **12/12** `unsat` obligations (`PROVE_HASH_AND_RESET_EVIDENCE_GATES`, `PROVE_NON_VACUITY_WITNESSES`), OPA/Rego policy suite expanded to **27/27** default-deny tests, and C11 ABI coverage expanded from 23 `LIBDAGGER_1.0` symbols to **32** `LIBDAGGER_1.1` symbols.
- **Zero-Python Governance CLI:** `specs/formal/oracle/parity_oracle.py` and `specs/formal/test_negative_tamper.py` were replaced by the pure-Rust `ci/ckx-verify` subcommands (`ckx-verify formal`, `ckx-verify negative-tamper`, and `make verify`).
