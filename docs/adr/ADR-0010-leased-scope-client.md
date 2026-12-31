# ADR-0010: Leased Scope — Context Propagation, Dual-Cause Cancellation, Informed Init, and Graceful Shutdown

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

Prior to this decision, the `dagger-stack` client stack modeled four tightly coupled governance concerns independently:

1. `CapabilityLease` attenuated authority and expiry, but did not carve resource budgets across child scopes (`Σ children ≤ parent`), enforce a `Draining ⟹ ¬derive` phase guard, or derive child W3C `traceparent` spans.
2. `DaggerCancelToken` was a flat `Arc<AtomicBool>` with no parent-to-child cancellation tree, no typed `CancelCause`, no remaining-duration wire deadline, and no heartbeat-backed revocation.
3. Cancelled operations returned `Err(DomainError::Cancelled)` without emitting an `ML-DSA-87` receipt.
4. `dagger_client_open` / `dagger_client_close` did not enforce a boot-time `Quarantine` history gate or a phased `Drain -> Settle -> Cancel -> Abort -> Finalize -> Release` shutdown lifecycle.

## Decision

Implement **Leased Scope** across Zone Z2 (`client-core/rust/libdagger-domain`, `client-core/rust/libdagger-adapters`, `libdagger-ffi`, `libdagger-zig`) and Zone Z3 (`sdks/rust/dagger-client`, `sdks/go-purego`, `sdks/zig`, `sdks/swift`, `sdks/python-cffi`), preserving 100% compatibility with the 23 `LIBDAGGER_1.0` C symbols and extending `specs/abi/dagger.h` additively to `LIBDAGGER_1.1` (32 symbols). All 9 pinned Zone Z0 files in `specs/formal/manifest.sha384.json` were re-frozen as formal/ABI specs evolved in Tracks B and C while the 3 Rego policies, `UPSTREAM_PROVENANCE.json`, and upstream introspection schema remained unchanged.

### Architectural Choices

1. **Zero `tokio`, Zero New External Crates:**
   - `libdagger-domain/src/leased_scope.rs` (`#![forbid(unsafe_code)]`, zero external deps) owns the pure deterministic state machine, `ScopeBudget` atomic carving, `TraceContext` span derivation, `HeartbeatTracker`, topological dependency ordering, sealed `EvidenceLeaseContract`, and invariants I1–I12.
   - `libdagger-adapters/src/leased_scope.rs` (`#![forbid(unsafe_code)]`) implements synchronous `std::sync` (`Arc`, `Mutex`, `Condvar`, `AtomicBool`) supervision (`LiveScope`), `ML-DSA-87` signed wire tokens (`SignedScopeLeaseToken`), signed reset evidence (`SignedResetEvidence`), and receipt emission (`SignedScopeReceipt`) anchored in the RFC 9162 SHA-384 `MerkleFlightRecorder`.
   - `sdks/rust/dagger-client/src/scope.rs` (`#![forbid(unsafe_code)]`) binds `DaggerClient` queries to `LiveScope`, wiring cancellation directly to an FFI `CancelToken` and emitting signed `CancelledActionReceipt` evidence on cancellation.
   - `sdks/go-purego/scope.go` (`CGO_ENABLED=0`, pure Go stdlib) maps Leased Scope directly onto Go `context.WithCancelCause`, `context.WithDeadlineCause`, `context.AfterFunc`, unexported context keys, and a single lint-guarded `newEvidenceContext` wrapper around `context.WithoutCancel`.
2. **Enforced `WithoutCancel` Containment:**
   - `TestWithoutCancelLintRule` (Go AST check) and `ci/ckx-verify/src/zero_debt.rs` enforce that `context.WithoutCancel` is only called inside `newEvidenceContext` in `sdks/go-purego/scope.go`.
3. **Wire Propagation Without Clock-Skew Extension:**
   - Additive `WireScopeHeaders` (`traceparent`, `x-ckx-lease-id`, `x-ckx-lease-deadline-ms`, `x-ckx-lease-token`) transmit remaining duration rather than absolute timestamps across `http://127.0.0.1`, `unix://`, and CNSA 2.0 `tls://`/`https://` transports.

### Invariant Contract (I1–I12)

| ID | Invariant |
| :--- | :--- |
| **I1** | `child.authority ⊆ parent.authority` (attenuation only via `attenuate_capability_lease`) |
| **I2** | `child.deadline ≤ parent.deadline` (monotonic clamp; remaining duration on wire) |
| **I3** | `Σ children.budget ≤ parent.budget_remaining` (atomic all-or-nothing carve) |
| **I4** | `parent.state = Draining ⟹ ¬derive` (and `Closed` / non-`Serving` denied) |
| **I5** | `parent.cancelled ⟹ ◇≤3·hb child.cancelled` (`HeartbeatTracker` `missed > 3` + remote revoke) |
| **I6** | `cancelled(L) ⟹ cause(L) ∈ CancelCause` (dual-cause `CancelRecord`) |
| **I7** | `evidence_lease.effects ⊆ {emit_receipt}` (sealed capability witness; Go `WithoutCancel` guard) |
| **I8** | `cancelled(L) ⟹ ◇≤evidence_deadline receipt(L, cause)` (`ML-DSA-87` + SHA-384 Merkle) |
| **I9** | `last_shutdown.effective_cause = Quarantine ∧ ¬reset_evidence ⟹ init_refused` |
| **I10** | `state = Ready ⟹ readiness_receipt ∧ ∀d ∈ deps. granted(d)` (topological order + rollback) |
| **I11** | `close(L) ⟹ ∀c ∈ children(L). closed(c)` (no orphans by construction) |
| **I12** | `Σ phase_budgets ≤ shutdown_deadline` (checked overflow-safe addition, `finalize > 0`) |

### Resolutions to Design Open Questions

1. **First-cause-wins vs severity ordering:** Adopt **dual-cause tracking** (`CancelRecord`): `first_cause` is immutable for forensic timeline reconstruction, while `effective_cause` escalates monotonically by severity rank (`Quarantine(7) > Revoked(6) > Drift(5) > BudgetExhausted(4) > Shutdown(3) > ParentCancelled(2) > Deadline(1)`). A `Deadline` arriving before `Quarantine` can never mask the quarantine or bypass **I9** at reboot.
2. **`3 × heartbeat` vs push revocation:** Keep `heartbeat_missed > 3` as the mandatory partition/silence fail-closed backstop everywhere; layer push revocation from `ckodex-gate` / `dagger-lb` for GAL ≥ 3 autonomous mutation workloads.
3. **`decay_fn` cut:** Confirmed cut. Monotonic deadline plus atomic budget carving cover resource decay; anomaly step-down is modeled by deriving a narrower child scope or revoking and re-issuing.
4. **Naming ("Leased Scope"):** Retained; does not collide with structured-concurrency or object-capability literature (`StructuredTaskScope`, `TaskGroup`, `Nursery`, Gray–Cheriton `Lease`).

### Observability & Tap-In Contract (Four Truth Channels)

Every Leased Scope emits correlated, bounded (`MAX_OBSERVABILITY_EVENTS = 1024`) events through a shared `ObservabilityHub` inherited by derived children, keeping CKODEX's four truth channels distinct:

| Channel | Emitted Events |
| :--- | :--- |
| **Telemetry** | `scope.heartbeat` ticks (`acked`, `missed_count`, `remote_revoked`), dependency elapsed ms, action duration ms |
| **Execution** | `scope.boot.phase`, `scope.dep.acquire`, `scope.dep.release`, `scope.shutdown.<phase>`, `scope.action` |
| **Decision** | `scope.history_gate` (I9), `scope.derive` (I1–I3), `scope.derive.denied` (`I1`–`I4`), `scope.cancel` (dual-cause escalation & cascade, I6) |
| **Evidence** | `scope.receipt.<kind>` (`readiness`, `init_failed`, `cancelled_action`, `shutdown`) with `receipt_sha384` & RFC 9162 Merkle leaf/root (I7–I8) |

Consumers can tap in via:
- **In-process live observers:** `LiveScope::boot_observed` / `tap` / `tap_with_replay` (auto-detaching `TapHandle` in Rust) and `BootConfig.InitialObserver` / `Tap` / `TapWithReplay` (Go). Observers are invoked strictly outside mutex locks to prevent deadlocks.
- **Live tree introspection:** `snapshot()` (Rust & Go) returning a read-only recursive `ScopeSnapshot` with remaining deadlines, budgets, active tasks, heartbeat misses, cancel records, and children.
- **Studio & OTLP/HTTP JSON:** `export_trace_snapshot`, `export_otlp_json`, and loopback-only `push_to_studio` / `PushToStudio` emit canonical `ckx.scope.*` and `ckodex.*` attributes. `ckx-dagger studio` (`POST /v1/traces`, `GET /v1/traces`, `GET /v1/traces/<run_id>`) preserves structured `leased_scope` metadata, `merkle_leaf_index`, top-level `evidence_merkle_root_sha384`, `cancelled_span_count`, and `quarantined` status.

### Cross-Process Coordination (Track A — Completed)

- **`ckodex-gate` Scope Registry (`services/ckodex-gate/src/scope_registry.rs`):** Bounded (`MAX_REGISTERED_SCOPES = 2048`, ancestor depth capped at `64`) `ML-DSA-87`-signed endpoints committed to `GateFlightRecorder`:
  - `POST /v1/scope/register` (enforces I9 Quarantine History Gate and rejects registration under revoked/quarantined parents)
  - `POST /v1/scope/heartbeat` (walks ancestor chain, expires elapsed deadlines, returns signed liveness/revocation state)
  - `POST /v1/scope/revoke` (authorized actors only, dual-cause severity dominance, cascades revocation/quarantine to registered descendants)
  - `POST /v1/scope/reset` (human/secops-only `ML-DSA-87` `ResetEvidence` issuance; agents/CI workloads cannot self-reset)
  - `GET /v1/scope/status` and `GET /v1/scope/status/<lease_id>`
- **Sandbox & Client Wiring:**
  - `ckx-agent-sandbox` accepts optional `scope_lease_id` on `POST /v1/sessions` and forwards it to `ckodex-gate` `POST /v1/sandbox/authorize-step` so revoked/quarantined scopes immediately halt sandbox execution fail-closed.
  - `LiveScope` / `ScopedDaggerClient` (Rust) and `Scope` (Go `purego`) provide loopback-validated `register_with_gate` / `RegisterWithGate`, `poll_gate_heartbeat` / `PollGateHeartbeat`, and `start_gate_heartbeat_loop`.
  - `ckx-dagger scope register|heartbeat|revoke|reset|status` and `sandbox create --scope-lease-id` expose the full operator surface.

### Formal Verification (Track B — Completed)

- **Lean 4.36.0 Domain G (`specs/formal/lean/DaggerParity/{Spec,Proofs,AxiomAudit}.lean`):** Added pure definitions for `ScopePhase`, `CancelCause`, `causeSeverity`, `escalateCause`, `ScopeEffect`, `evidenceAllowsEffect`, `carveBudget`, `admitDerive`, `heartbeatCancelled`, `admitCancelEvidence`, `admitBootHistoryGate`, `admitReady`, and `admitClose`, plus 13 new theorems covering I1–I12 (historical 2026-12-22 milestone: 37 theorems; current suite: **56/56** total, 0 `sorry`, 0 forbidden axioms; only `propext`, `Classical.choice`, and `Quot.sound`).
- **Z3 5.5.0 SMT-LIB2 (`specs/formal/smt/dagger_parity.smt2`):** Added 3 independent `unsat` obligations (`PROVE_LEASED_SCOPE_DERIVE_I1_I4`, `PROVE_LEASED_SCOPE_CANCEL_EVIDENCE_I5_I9`, `PROVE_LEASED_SCOPE_LIFECYCLE_I10_I12`) for a historical 2026-12-22 milestone of 10 `unsat` obligations (current suite: **12/12** `unsat`).
- **Verifier & Manifest (`ci/ckx-verify/src/formal.rs`, `specs/formal/manifest.sha384.json`):** Updated `EXPECTED_LEAN_THEOREMS = 37`, `EXPECTED_Z3_OBLIGATIONS` (10 entries) at the 2026-12-22 snapshot (now `56` theorems and `12` obligations), and dynamic `z3={}/{}` reporting, and re-froze `specs/formal/manifest.sha384.json` (only `Spec.lean` and `dagger_parity.smt2` digests updated; the other 7 pinned hashes remain identical).

### C11 ABI & Polyglot Parity (Track C — Completed)

- **Zone Z0 ABI (`specs/abi/dagger.h`, `libdagger.map`, `abi-baseline.json`):** Promoted additively to `LIBDAGGER_1.1` (`0x00010100`) with 4 new error codes (`14..=17`), 4 enums, 4 naturally aligned structs (`120`, `88`, `64`, `56` bytes), and 9 new symbols (**32 total**). Synced byte-for-byte to `sdks/swift/Sources/CDaggerABI/include/dagger.h`.
- **Zone Z2 Implementations (`libdagger-ffi`, `libdagger-zig`):** Both Rust and Zig implement full I1–I12 enforcement, dual-cause escalation, `ML-DSA-87` receipt emission, real `verifyMlDsa87` Quarantine reset verification, Four Truth Channels observability JSON export, and wire header propagation (`traceparent`, `x-ckx-lease-id`, `x-ckx-lease-deadline-ms`, `x-ckx-lease-token`).
- **3-Way C11 Conformance (`specs/conformance/cabi-harness/`):** Strict C11 stub, Rust FFI, and Zig CABI all pass `68/68` assertions.
- **Polyglot SDK Parity:** Rust SDK, Zig SDK (`CabiScope`), Go `purego` (`CabiScope`, `CGO_ENABLED=0` + Windows vet/test-c), Swift 6 (`DaggerScope`), and Python ctypes (`libdagger_client.py`) updated and verified against both Rust and Zig shared libraries.
- **Manifest Re-Freeze:** Re-froze `specs/formal/manifest.sha384.json` updating only `specs/abi/dagger.h` and `specs/abi/abi-baseline.json`.

### Full-Stack Convergence (Track D — Completed)

- **Zone Z0 Protobuf v1 (`specs/proto/ckx/scope/v1/scope.proto`, `specs/proto/ckx/trace/v1/trace.proto`):** Added `ScopeGovernanceService`, §12 lease/receipt/observability messages, and additive `LeasedScopeSpanMetadata` on `TraceSpanRecord` (field 15) plus `cancelled_span_count` / `quarantined` on `TraceRunSnapshot` (fields 8–9). `buf lint` passes cleanly.
- **Zone Z0 OPA / Regorus Policy (`specs/policy/leased_scope.rego`, `specs/policy/policy_test.rego`):** Added portable `rego.v1` invariant policy enforcing I1–I12 (historical 2026-12-22 `18/18` OPA tests pass; current OPA suite is **27/27** default-deny tests) while leaving the 3 frozen policies untouched.
- **Browser WASM Kernel & Studio Cockpit (`sdks/wasm-browser/`):** Embedded `leased_scope.rego` inside Microsoft `regorus 0.15.0` (`wasm32-unknown-unknown`) and added `inspect_leased_scope_trace` (Four Truth Channels breakdown, Merkle anchor count, Quarantine decoherence state vector) plus UI presets/button in `cockpit.mjs`.
- **L7 Load Balancers & Gate Route Enforcement (`ckodex-gate`, `dagger-lb-rs`, `dagger-lb-zig`):** Added optional `scope_lease_id` enforcement to `POST /v1/authorize-route` (`SAFE_HOLD` + `DECOHERENT` on Quarantine), fail-closed `408 Request Timeout` on expired/malformed `x-ckx-lease-deadline-ms`, deadline-clamped upstream timeouts, and end-to-end forwarding of `traceparent` + `x-ckx-lease-*` headers.

### Update Note (`v1.0.0-rc.2`)

- **Manifest Pin Expansion:** References above to 9 pinned Zone `Z0` files reflect the historical 2026-12-22 snapshot; `specs/formal/manifest.sha384.json` now pins **10** files (including `specs/policy/leased_scope.rego`).
- **Formal & Policy Count Sync:** References above to 37 Lean theorems, 10 Z3 obligations, and 18 OPA tests reflect the historical 2026-12-22 snapshot; current verified totals in `ci/ckx-verify/src/formal.rs` and `specs/policy/policy_test.rego` are **56/56** Lean 4 theorems, **12/12** Z3 `unsat` obligations, and **27/27** OPA/Rego default-deny tests.
