# CKODEX Production Use Cases (`dagger-stack`)

Five production-accurate deployment and governance scenarios grounded in actual `dagger-stack` crates, services, policies, C11 ABI symbols (`LIBDAGGER_1.2`), and verification gates.

---

## Use Case 1: Air-Gapped FedRAMP High / CNSA 2.0 CI Pipeline

**Problem:** Execute multi-language CI builds inside an isolated enclave with zero external network egress, zero active 256-bit ECC, and mandatory FIPS 140-3 TLS 1.3 termination in front of the Dagger Engine (`GOFIPS140=v1.26.0`).

### Architecture

```mermaid
flowchart LR
    CLI["ckx-dagger (Zone Z3)"] -->|"TLS 1.3 + MLKEM1024"| LB["dagger-lb-rs (L7 Affinity)"]
    LB -->|"POST /v1/authorize-route"| GATE["ckodex-gate (regorus + Scope Registry)"]
    GATE -->|"ML-DSA-87 + Merkle Leaf"| REC["GateFlightRecorder (SHA-384)"]
    LB -->|"mTLS (256-bit AEAD)"| ENG["Dagger Engine (Kata CLH Pool)"]
    ENG -->|"UDS / AF_UNIX"| SHIM["ckx-dagger-shim (ckx-zygote)"]
    SHIM -->|"CapEff=0, NoNewPrivs=1"| VM["3-Tier Kata MicroVM Pools"]
```

### Policy & Transport Contract

- **TLS Profile:** `TLSv1.3` only, `TLS_AES_256_GCM_SHA384` only, `MLKEM1024` (or `SecP384r1MLKEM1024` under `DER-2026-01` transitional X.509 derogation).
- **Zero-256-ECC Enforcement:** Enforced by `specs/policy/fips_crypto.rego`, `deny.toml`, and `ckx-verify audit-cnsa2`.
- **Runtime Containment:** Kata `kata-clh` microVMs mount `ckx-dagger-shim` read-only at `/usr/bin/crun` and `/usr/local/bin/runc` with `CapEff=0`, `CapBnd=0`, `NoNewPrivs=1`, and `Seccomp=2`.

### Commands

```sh
# 1. Offline formal, Rego, zero-debt, and CNSA 2.0 supply-chain gate
make verify

# 2. Verify live FIPS 140-3 (CMVP #5314 AWS-LC FIPS) gate and LB self-checks
cargo test --offline --locked --manifest-path services/ckodex-gate/Cargo.toml --features fips
cargo run --offline --locked --manifest-path services/dagger-lb-rs/Cargo.toml -- --self-check
cargo run --offline --locked --manifest-path services/ckodex-gate/Cargo.toml -- --self-check

# 3. Verify workstation/enclave posture via unified CLI
cargo run --offline --locked --manifest-path services/ckx-dagger/Cargo.toml -- doctor

# 4. Build hardened non-root (65532:65532) container image
docker build -f deploy/Dockerfile.ckx-services --build-arg CARGO_FEATURES=fips --target ckx-dagger -t ckx-dagger:1.0.1-rc.1-fips .
```

### Expected Evidence Receipts

- `ckodex-gate` decision trace + `GateFlightRecorder` `RFC 9162` SHA-384 Merkle root.
- `artifacts/scrutiny-bundle` (OSCAL `v1.2.3`, Lean 4 + Z3 proof verdicts, CBOM, and `SHA384SUMS`) via `make scrutiny-bundle`.

---

## Use Case 2: Polyglot Enterprise Application Embedding

**Problem:** Embed Dagger 1.0 execution across Rust, Go (`CGO_ENABLED=0`), C# (.NET pure-BCL), and Swift 6 services while certifying **only one** FIPS 140-3 cryptographic boundary instead of four fragmented TLS/identity stacks.

### Architecture

```mermaid
flowchart TD
    RS["sdks/rust/dagger-client"] --> ABI["LIBDAGGER_1.2 C11 ABI (34 exports)"]
    GO["sdks/go-purego (purego, CGO_ENABLED=0)"] --> ABI
    CS["sdks/csharp (SafeHandle, zero NuGet)"] --> ABI
    SW["sdks/swift (Swift 6, NSLock)"] --> ABI
    ABI --> LIB["client-core/rust/libdagger-ffi (AWS-LC FIPS #5314)"]
    ABI -. "Dual-backend parity" .-> ZIG["client-core/zig/libdagger-zig (OpenSSL 3.5+)"]
```

### Policy & ABI Contract

- **Single header & symbol map:** [dagger.h](../../specs/abi/dagger.h) + [libdagger.map](../../specs/abi/libdagger.map) (`0x00010100`).
- **Extensible options:** Every options struct enforces `struct_size = sizeof(*opts)` and rejects non-zero `flags` (`DAGGER_ERR_STRUCT_SIZE = 2`, `DAGGER_ERR_UNKNOWN_FLAGS = 3`).
- **Zero C-to-Go callbacks:** Go `purego` and Python CFFI consume `dagger_client_poll_fd()` + `dagger_client_drain_events()`.
- **Fail-closed resilience:** All SDKs retry only `DAGGER_ERR_IO` (`12`) under bounded `RetryPolicy` + `CircuitBreaker`; FIPS/SLSA/scope/cancel statuses propagate immediately (see [RESILIENCE-AND-MEMORY-SAFETY.md](../sdks/RESILIENCE-AND-MEMORY-SAFETY.md)).

### Commands

```sh
# Build the single Zone Z2 C11 ABI library (FIPS mode)
cd client-core/rust && cargo build --offline --locked -p libdagger-ffi --features fips --target-dir target-cabi-fips

# Build Zig mirror backend
cd client-core/zig/libdagger-zig && zig build

# Run 3-way C11 ABI conformance + polyglot test suites
make -C specs/conformance/cabi-harness test-rust test-zig
cd sdks/rust/dagger-client && cargo test --offline --locked
cd sdks/go-purego && GOPROXY=off CGO_ENABLED=0 GOWORK=off go test -v ./...
cd sdks/swift && swift test --filter testUniversalCabiParityOnRustAndZig
dotnet run --project sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj -c Release
```

### Expected Evidence Receipts

- `dagger_fips_status()` returning `post_verified = true` and `active_profile = DAGGER_CRYPTO_CNSA2_STRICT (1)` (`module_name` starting with `AWS-LC FIPS`).
- `68/68` C11 conformance harness assertions across Rust FFI (`harness-rust`) and Zig CABI (`harness-zig`).

---

## Use Case 3: Untrusted AI Coding Agent Sandboxing with Leased Scopes

**Problem:** Run an untrusted autonomous coding agent inside a bounded microVM with strict budget clamping, immediate revocation/quarantine propagation, and non-repudiable post-cancellation receipts.

### Architecture

```mermaid
flowchart LR
    AGENT["AI Coding Agent"] -->|"POST /v1/sessions (scope_lease_id)"| SBX["ckx-agent-sandbox"]
    SBX -->|"POST /v1/sandbox/authorize-step"| GATE["ckodex-gate (Scope Registry)"]
    SDK["ScopedDaggerClient (I1-I12)"] -->|"heartbeat (3x miss fail-closed)"| GATE
    SDK -->|"6-Phase Shutdown"| RCPT["ML-DSA-87 CancelledActionReceipt"]
    RCPT -->|"evidence_lease (I7: emit_receipt only)"| MERKLE["RFC 9162 SHA-384 Merkle Log"]
```

### Policy & Invariant Contract

- **Authority & Deadline Clamping (`I1`, `I2`):** `child.authority ⊆ parent.authority` and `child.deadline ≤ parent.deadline` using remaining-duration wire headers (`x-ckx-lease-deadline-ms`).
- **Atomic Budget Carving (`I3`):** `Σ children.budget ≤ parent.budget_remaining` (`wall_ms`, `output_bytes`, `steps`, `checkpoints`, `branches`). Exhaustion returns `DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED (15)`.
- **Dual-Cause Severity Escalation (`I6`, `I9`):** `first_cause` stays immutable for forensics; `effective_cause` escalates monotonically (`Quarantine(7) > Revoked(6) > Drift(5) > BudgetExhausted(4) > Shutdown(3) > ParentCancelled(2) > Deadline(1)`). A quarantined scope refuses reboot (`DAGGER_ERR_SCOPE_QUARANTINED = 16`) until a human/secops-signed `ResetEvidence` is presented.
- **6-Phase Shutdown (`I11`, `I12`):** `Drain -> Settle -> Cancel -> Abort -> Finalize -> Release` with checked phase-budget summation (`finalize > 0`).
- **Process Isolation (`CKX-SBX-001`):** `ckx-agent-sandbox` containment never relies on Cargo job-object inheritance; breakout attempts (`cmd.exe`, `powershell`, `curl`, `sudo`, path traversal) trigger fail-closed quarantine.

### Commands

```sh
# 1. Self-check sandbox service and run regression tests
cd services/ckx-agent-sandbox && cargo test --offline --locked && cargo run --offline --locked -- --self-check

# 2. Register, inspect, or revoke a Leased Scope via ckx-dagger
ckx-dagger scope register --lease-id lease-agent-01 --scope-urn urn:ckx:agent:build
ckx-dagger scope status --lease-id lease-agent-01
ckx-dagger sandbox create --scope-lease-id lease-agent-01
ckx-dagger scope revoke --lease-id lease-agent-01 --cause quarantine

# 3. Verify Rego I1-I12 policy tests
opa test -v specs/policy
```

### Expected Evidence Receipts

- Signed `ReadinessReceipt`, `CancelledActionReceipt`, and `ShutdownReceipt` anchored in the `RFC 9162` SHA-384 Merkle flight recorder with `evidence_merkle_root_sha384` and `receipt_sha384`.
- Four distinct truth channel streams exported via `dagger_scope_export_observability()` (Telemetry, Execution, Decision, Evidence).

---

## Use Case 4: Offline Supply-Chain Release Attestation & Zero-Network Browser Cockpit

**Problem:** Produce a self-hosting SLSA v1.0 release with a `CycloneDX 1.7` SBOM + CBOM, `ML-DSA-87` signatures, and `RFC 9162` Merkle proofs — and allow security reviewers to independently verify the entire bundle inside an air-gapped browser with zero network calls.

### Architecture

```mermaid
flowchart LR
    PIPE["ci/ssdlc-pipeline (FIPS)"] -->|"Builds + Dual SBOM/CBOM"| REL["artifacts/release/"]
    REL -->|"ML-DSA-87 DSSE + Merkle"| VERIFY["ckx-verify sdk-package --verify"]
    REL -->|"Cross-verify"| CS_SW["C# .NET & Swift 6 Verifiers"]
    REL -->|"Zero-network local load"| WASM["sdks/wasm-browser (regorus + ml-dsa)"]
    WASM -->|"POST /v1/traces (loopback)"| STUDIO["ckx-dagger studio (server-side token)"]
```

### Policy & Security Contract

- **SBOM + CBOM:** `CycloneDX 1.7` emitted automatically alongside SLSA v1.0 DSSE attestations.
- **Zero-Network WASM Kernel:** `sdks/wasm-browser/kernel` (`#![forbid(unsafe_code)]`, compiled to `wasm32-unknown-unknown`) embeds `fips_crypto.rego`, `zone_boundaries.rego`, `supply_chain.rego`, and `leased_scope.rego` via Microsoft `regorus 0.15.0`, plus pure-Rust `ml-dsa 0.1.3` verification.
- **Input Hardening:** `MAX_WASM_INPUT_BYTES` (2 MiB) and `MAX_JSON_DEPTH` (64) guard all exported JSON entrypoints against memory/stack exhaustion.
- **Server-Side Token Custody:** `DAGGER_SESSION_TOKEN` stays strictly inside `ckx-dagger studio`; it is never exposed to browser JS.

### Commands

```sh
# 1. Run self-hosting SSDLC release pipeline + C#, Swift 6, and WASM cross-verification
make release-dogfood

# 2. Package and verify all 8 SDKs offline
make sdk-package

# 3. Run standalone WASM browser/Node verification tests
node sdks/wasm-browser/web/test_wasm_browser.mjs

# 4. Launch local air-gapped Trace & Cache-Diff Studio cockpit
dagger api with-session cargo run --offline --locked --manifest-path services/ckx-dagger/Cargo.toml -- studio
```

### Expected Evidence Receipts

- `artifacts/release/release-manifest.json` (`release_version` matching `RELEASE_VERSION`, `fips_module_name` starting with `AWS-LC FIPS`).
- `artifacts/sdk-packages/SDK_RELEASE_MANIFEST.json`, `SDK_RELEASE_MANIFEST.sig.json` (`ML-DSA-87`), `trusted-root.json`, and `SHA384SUMS`.
- Browser Studio snapshot showing `merkle_leaf_index`, `evidence_merkle_root_sha384`, `cancelled_span_count`, and `quarantined` status.

---

## Use Case 5: Governed Compiler Admission (`CKX-TSC-001` Rust `1.101.0`)

**Problem:** Evaluate and qualify a new Rust compiler (`1.101.0`) across all 12 workspaces without mutating the rollback baseline (`1.100.1`), enforcing Git CLI trust-boundary hardening, testing `trim-paths = "object"` reproducibility honestly, verifying Windows `CKX-SBX-001` isolation, and requiring an independent M3 custodian adjudication.

### Architecture

```mermaid
flowchart LR
    M0["M0 Inventory (12 workspaces)"] --> M1["M1 Differential Build/Test (+1.100.1 vs +1.101.0)"]
    M1 --> M2["M2 Repro (trim-paths=object + strings scan)"]
    M2 --> M3["M3 Independent Custodian (custodian-verify.go)"]
    M3 -->|"QUALIFIED_CANDIDATE / CONDITIONAL / BLOCKED"| M4["M4 Human Promotion or Rollback to 1.100.1"]
```

### Policy & Control Contract

- **Dual-Toolchain Safety:** `1.100.1` remains the intact default rollback toolchain; `1.101.0` is installed strictly side-by-side.
- **Git CLI Hardening:** `third_party/vendor-rust/.cargo/config.toml` sets `offline = true` and `git-fetch-with-cli = false`; `ci/ssdlc-pipeline` (`policy::HERMETIC_ENV_PINS`, [ADR-0013](../adr/ADR-0013-rust-only-active-ci-pipelines.md)) enforces `CARGO_NET_OFFLINE=true`, `CARGO_NET_GIT_FETCH_WITH_CLI=false`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/bin/false`, `SSH_AUTH_SOCK=""`, and `CARGO_PROFILE_RELEASE_TRIM_PATHS=object`.
- **Truthful Reproducibility:** Residual linker/Mach-O paths discovered by `strings` across two separate build paths are recorded verbatim — never stripped from the report or rewritten to `PASS`.
- **Full Operator Guide:** See [CKX-TSC-001-RUST-1.101-QUALIFICATION.md](../toolchains/CKX-TSC-001-RUST-1.101-QUALIFICATION.md) and [ADR-0011](../adr/ADR-0011-rust-1-101-qualification-policy.md).

### Commands

```sh
# Run M0-M2 differential qualification + M3 independent Go stdlib custodian verdict
make rust-qualify

# Verify custodian directly (zero external Go deps)
cd ci/qualify/rust-1.101 && GOPROXY=off CGO_ENABLED=0 GOWORK=off go run custodian-verify.go --repo-root ../../..

# Verify sandbox containment across both toolchains
cd services/ckx-agent-sandbox && cargo +1.100.1 test --offline --locked && cargo +1.101.0 test --offline --locked
```

### Expected Evidence Receipts

- `ci/qualify/rust-1.101/m0-inventory.json` (12 Rust workspaces, editions, `unsafe` file counts, FFI boundaries, targets).
- `ci/qualify/rust-1.101/qualification-results.json` (exact compiler versions, pass/fail, clippy warnings, `wasm32-unknown-unknown` sizes, dual-path SHA-384 digests, residual `strings` path hits, and standalone feature probes).
- Honest M3 custodian JSON verdict (`QUALIFIED_CANDIDATE`, `CONDITIONAL`, or `BLOCKED`).
