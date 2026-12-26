# ADR-0005: Mirrored Rust & Zig L7 Session-Affine Load Balancers (`dagger-lb-rs` / `dagger-lb-zig`)

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Dagger CLI sessions open multiple concurrent connections (`Control/Info`, reverse attachables, `/query`, `/shutdown`) that must land on the same engine. Kubernetes `sessionAffinity: ClientIP` collapses when CI runners share a NAT gateway. Additionally, Go stdlib `crypto/tls` ignores `Config.CipherSuites` in TLS 1.3 and prefers `TLS_AES_128_GCM_SHA256` on AES hardware, violating CNSA 2.0 `TLS_AES_256_GCM_SHA384`-only policy if terminated directly in Go.

## Decision

Implement `dagger-lb` in Rust (`services/dagger-lb-rs`, primary via `rustls` + `aws-lc-rs` FIPS #5314) and Zig (`services/dagger-lb-zig`, mirror via `@cImport` AWS-LC FIPS #5314), enforcing:
1. Strict `TLSv1.3` + `TLS_AES_256_GCM_SHA384` + `MLKEM1024`/`SecP384r1MLKEM1024` SPIFFE mTLS termination.
2. Branch-isolated `ProtectedRw` vs `IsolatedPrRo` engine pools preventing cache poisoning.
3. Session UUID pinning + deterministic FNV-1a 64-bit Rendezvous hashing (`specs/conformance/airgap-fixtures/lb-hashring-vectors.json`) with cgroup load spillover and graceful `/shutdown` draining.
