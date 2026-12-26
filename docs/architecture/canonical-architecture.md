# Canonical Architecture: `ckodex-dagger-platform`

**Status:** Active Release Baseline (`v1.0.0-rc.1`)

## 1. Architectural Signature

`ckodex-dagger-platform` follows a strict Trust-Zone partitioned monorepo architecture anchored on:

- **Pure Semantic Kernels (`libdagger-domain`, `ckx-container`):** Zero silent infrastructure dependencies; infrastructure depends inward via explicit Hexagonal Ports & Adapters.
- **Dagger 1.0 Split Workspace Model:** `dagger.toml` + `dagger.lock` (workspace policy and immutable `@sha256:`/commit pins) decoupled from `dagger-module.toml` (executable modules with ahead-of-time `dagger generate` and `check-generated = true`).
- **Air-Gap Rust & Zig Build Parity:** Go-hosted Dagger 1.0 CI modules (`ci/modules/rust-ci`, `ci/modules/zig-ci`) orchestrate strictly offline `cargo --locked --offline` (`cargo vendor`) and `zig build --system` (`$ZIG_GLOBAL_CACHE_DIR/p`), while host/polyglot consumers attach via `libdagger.so.1` (`specs/abi/dagger.h`).
- **Vector State & Hard Invariants:** Conformance and admission evaluate a 6D State Vector (`Presence`, `Valence`, `Coherence`, `EvidenceStatus`, `LifecycleState`, `epoch`) plus structural `AntiRelation` edges (`ATTACKS`, `INVALIDATES`, `CONTRADICTS`) that dominate aggregate scoring.

## 2. Trust-Zone Partitioning (`Z0`–`Z4`)

- **Zone Z0 (`specs/`):** Normative contracts (`dagger.h`, `libdagger.map`, Buf v2 `ckx.{zygote,lb,evidence}.v1`, OPA/Rego policies, C11 ABI & OCI CVE conformance suites). Zero dependencies.
- **Zone Z1 (`runtime/` + `../ckodex-libcontainer`):** Canonical OCI runtime (`ckx-container`, `ckx-oci`, `ckx-dagger-shim`, `ckx-runner signerd`) resides in sibling repository `../ckodex-libcontainer` (zero duplication); `runtime/rust/ckx-zygote` provides the Dagger-stack UDS adapter depending on `ckx-container::oci` and `Z0`.
- **Zone Z2 (`client-core/`):** Audited FIPS 140-3 C ABI client core (`libdagger-ffi` & `libdagger-zig`) + AOT `dagger-cabi-gen` (`--emit-rust`, `--emit-swift`, `--emit-go-module`, `--emit-csharp`). Depends only on `Z0`.
- **Zone Z3 (`sdks/`, `services/`):** Seven thin zero-crypto SDKs (`rust`, `zig`, `go-purego`, `swift`, `csharp`, `python-cffi`, `wasm-browser`), L7 session-affine load balancers (`dagger-lb-rs` primary + `dagger-lb-zig` mirror), `ckodex-gate`, `ckx-cas-proxy`, `ckx-agent-sandbox`, and unified CLI `ckx-dagger`. Depends on `Z0`, `Z2`.
- **Zone Z4 (`ci/`, `deploy/`, `third_party/`, `compliance/`, `docs/`):** Zero-Python governance CLI (`ci/ckx-verify` incl. `sdk-audit` & `sdk-package`), self-hosting `ci/ssdlc-pipeline`, hermetic Dagger 1.0 pipelines, `CKX-TSC-001` Rust `1.101.0` qualification harness ([ADR-0011](../adr/ADR-0011-rust-1-101-qualification-policy.md)), Kata Cloud Hypervisor + `engine.json`/`engine.toml`, SPIRE + Vault OIDC RFC 8615, DMZ vendor root, and OSCAL `v1.2.3` compliance artifacts.

## 3. Reconciled Decisions Over Raw Input Dossier

1. **CKODEX Sovereign CNSA 2.0 + Zero Active 256-bit ECC (`ADR-0002`):** Replaced every active `P-256`/`ES256`/`X25519`/`X25519MLKEM768`/`SecP256r1MLKEM768` reference with `TLSv1.3` + `TLS_AES_256_GCM_SHA384` + `MLKEM1024` / `SecP384r1MLKEM1024` KEX, `ML-DSA-87` receipts, and documented `ECDSA-P384-SHA384` (`ES384`) / `RSA >= 3072` transitional X.509/OIDC derogation while AWS-LC FIPS #5314 lacks ML-DSA validation.
2. **Rust & Zig TLS 1.3 Termination for `dagger-lb` (`ADR-0005`):** Standardized `dagger-lb` on Rust (`services/dagger-lb-rs` with `rustls` + `aws-lc-rs`) and Zig (`services/dagger-lb-zig`) rather than standalone Go `CGO_ENABLED=0` TLS termination, because Go stdlib `crypto/tls` ignores `Config.CipherSuites` in TLS 1.3 and prefers `TLS_AES_128_GCM_SHA256` on AES hardware.
