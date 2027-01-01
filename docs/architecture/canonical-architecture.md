# Canonical Architecture: `ckodex-dagger-platform`

**Status:** Active Release Baseline (`v1.0.1-rc.1`), Dagger `v1.0.1`, Rust `1.100.1` (`rust-toolchain.toml`), Go `1.27`

## 1. Architectural Signature

`ckodex-dagger-platform` follows a strict Trust-Zone partitioned monorepo architecture anchored on:

- **Pure Semantic Kernels (`libdagger-domain`, `ckx-oci-contract`):** Zero silent infrastructure dependencies; infrastructure depends inward via explicit Hexagonal Ports & Adapters.
- **Dagger `v1.0.1` Split Workspace Model:** `dagger.toml` + `dagger.lock` (workspace policy and immutable `@sha256:`/commit pins) decoupled from `dagger-module.toml` (executable modules with ahead-of-time `dagger generate` and `check-generated = true`).
- **Air-Gap Rust (`1.100.1`) & Zig Build Parity:** Rust-only active CI (`ci/ssdlc-pipeline`, see [ADR-0013](../adr/ADR-0013-rust-only-active-ci-pipelines.md)) orchestrates hermetic `--locked` builds via `policy::HERMETIC_ENV_PINS`, `policy::RUST_HARDENED_TOOLCHAIN_IMAGE`, and `policy::qualify_toolchain_spec` (`AIRGAP_OFFLINE=1` -> `--offline` with `cargo vendor`) alongside `zig build --system` (`$ZIG_GLOBAL_CACHE_DIR/p`), while host/polyglot consumers attach via `libdagger.so.1` (`specs/abi/dagger.h`).
- **Vector State & Hard Invariants:** Conformance and admission evaluate a 6D State Vector (`Presence`, `Valence`, `Coherence`, `EvidenceStatus`, `LifecycleState`, `epoch`) plus structural `AntiRelation` edges (`ATTACKS`, `INVALIDATES`, `CONTRADICTS`) that dominate aggregate scoring.

## 2. Trust-Zone Partitioning (`Z0`–`Z4`)

- **Zone Z0 (`specs/`):** Normative contracts (`dagger.h`, `libdagger.map`, Buf v2 `ckx.{zygote,lb,evidence}.v1`, OPA/Rego policies, C11 ABI & OCI CVE conformance suites). Zero dependencies.
- **Zone Z1 (`runtime/rust/`):** Self-contained `ckx-oci-contract` + `ckx-zygote` UDS OCI spec hardening compiler & container FSM (pure-Rust cBPF seccomp; OS `execve`/`SO_PEERCRED` run in Linux deployment shim). Depends only on `Z0` (standalone build requires no sibling `../ckodex-libcontainer`).
- **Zone Z2 (`client-core/`):** Audited FIPS 140-3 C ABI client core (`libdagger-ffi` & `libdagger-zig`) + AOT `dagger-cabi-gen` (`--emit-rust`, `--emit-swift`, `--emit-go-module`, `--emit-csharp`, `--emit-blood`). Depends only on `Z0`.
- **Zone Z3 (`sdks/`, `services/`):** Eight thin zero-crypto SDKs (`rust`, `zig`, `go-purego` on Go `1.27`, `swift`, `csharp`, `python-cffi`, `wasm-browser`, `blood`), L7 session-affine load balancers (`dagger-lb-rs` primary + `dagger-lb-zig` mirror), `ckodex-gate`, `ckx-cas-proxy`, `ckx-agent-sandbox`, and unified CLI `ckx-dagger`. Depends on `Z0`, `Z2`.
- **Zone Z4 (`ci/`, `deploy/`, `third_party/`, `compliance/`, `docs/`):** Zero-Python governance CLI (`ci/ckx-verify` incl. `sdk-audit` & `sdk-package`), self-hosting `ci/ssdlc-pipeline`, hermetic Dagger `v1.0.1` pipelines, `CKX-TSC-001` Rust `1.101.0` side-by-side qualification harness alongside pinned Rust `1.100.1` ([ADR-0011](../adr/ADR-0011-rust-1-101-qualification-policy.md)), Kata Cloud Hypervisor + `engine.json`/`engine.toml`, SPIRE + Vault OIDC RFC 8615, DMZ vendor root, and OSCAL `v1.2.3` compliance artifacts.

## 3. Reconciled Decisions Over Raw Input Dossier

1. **CKODEX Sovereign CNSA 2.0 + Zero Active 256-bit ECC (`ADR-0002`):** Replaced every active `P-256`/`ES256`/`X25519`/`X25519MLKEM768`/`SecP256r1MLKEM768` reference with `TLSv1.3` + `TLS_AES_256_GCM_SHA384` + `MLKEM1024` / `SecP384r1MLKEM1024` KEX, `ML-DSA-87` receipts, and documented `ECDSA-P384-SHA384` (`ES384`) / `RSA >= 3072` transitional X.509/OIDC derogation while AWS-LC FIPS #5314 lacks ML-DSA validation.
2. **Rust & Zig TLS 1.3 Termination for `dagger-lb` (`ADR-0005`):** Standardized `dagger-lb` on Rust (`services/dagger-lb-rs` with `rustls` + `aws-lc-rs`) and Zig (`services/dagger-lb-zig`) rather than standalone Go `CGO_ENABLED=0` TLS termination, because Go stdlib `crypto/tls` ignores `Config.CipherSuites` in TLS 1.3 and prefers `TLS_AES_128_GCM_SHA256` on AES hardware.
