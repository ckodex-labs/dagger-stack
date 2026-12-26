# ADR-0002: CKODEX Sovereign CNSA 2.0, FIPS 140-3 & Zero Active 256-bit ECC

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

The initial architecture dossier contained 256-bit ECC and mixed cipher references (`P-256`, `ES256`, `SecP256r1MLKEM768`, `X25519MLKEM768`) that violate the CKODEX Cardinal Cryptography Rule banning all active 256-bit ECC (`Ed25519`, `ECDSA-P256`, `X25519`/`Curve25519`) and `TLS 1.2`. Additionally, as of December 2026, AWS-LC FIPS v3 (CMVP #5314) validates `ML-KEM-1024`, `AES-256-GCM`, `SHA-384/512`, `ECDSA-P384`, and `RSA >= 3072`, but does not yet validate `ML-DSA` for X.509 certificate chains.

## Decision

1. **Zero Active 256-bit ECC & Zero TLS 1.2:** Strictly forbid `Ed25519`, `P-256`/`ES256`, `X25519`/`Curve25519`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `ML-KEM-768`, `ML-DSA-44/65`, `ChaCha20-Poly1305`, `TLS_AES_128_GCM_SHA256`, and `TLS 1.2` across all active code, configs, `deny.toml`, and `specs/policy/fips_crypto.rego`.
2. **Sovereign Transport & KEX:** Enforce `TLSv1.3` only + `TLS_AES_256_GCM_SHA384` only + `MLKEM1024` (or `SecP384r1MLKEM1024` under explicit interoperability profile).
3. **Receipts & Leases:** Sign all `ExecutionReceipt` and capability artifacts with FIPS 204 `ML-DSA-87` (zeroized seed, domain-separation `ctx <= 255` bytes).
4. **Transitional X.509 / OIDC / Private Sigstore Derogation:** While AWS-LC FIPS #5314 lacks ML-DSA OID validation, X.509 leaf/CA and Vault OIDC (`ES384`) signatures use **`ECDSA-P384-SHA384`** (`secp384r1`) or **`RSA >= 3072`** (`RSA-PSS-SHA384/512`) paired with TLS 1.3 `MLKEM1024`/`SecP384r1MLKEM1024` KEX, recorded as an explicit time-bounded `DerogationRecord` (never rewritten to `PASS`).
5. **Go Engine Caveat Mitigation:** Rebuilt Dagger Engine (`GOFIPS140=v1.26.0`, `GODEBUG=fips140=only`) sits strictly behind `dagger-lb-rs`/`dagger-lb-zig` TLS 1.3 termination so Go `crypto/tls` cannot negotiate `TLS_AES_128_GCM_SHA256` externally.
