# ADR-0012: Native Zero-Dependency CNSA 2.0 ORAS / OCI 1.1 Rust Client

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

`ckodex-dagger-platform` relies on OCI 1.1 Referrers to attach CycloneDX `1.7` SBOMs, SPDX `2.3` SBOMs, OSCAL `1.2.3` `assessment-results`, and `ML-DSA-87` signed receipts to immutable `@sha256:` image digests. Two gaps remained:

1. `ci/ckx-verify` previously carried a plaintext-only `http_request` helper without loopback restriction, CNSA 2.0 `TLS 1.3` support, or bounded response reads.
2. Attaching OCI 1.1 Referrers relied on shelling out to the external Go `oras` CLI in `ci/modules/release-bundle/main.go`.

Pulling upstream `oras-project/rust-oci-client` (`oci-client`) into the sovereign core was evaluated and rejected: it depends on `tokio` + `reqwest` + `hyper` + `tower` (~100+ transitive crates to vendor offline under `deny.toml` `allow-registry = []`), and default `reqwest`/`rustls` configurations do not enforce CKODEX CNSA 2.0 invariants (`TLS 1.3` only, `TLS_AES_256_GCM_SHA384`, `MLKEM1024`/`SecP384r1MLKEM1024`, `verify_cert_spki_cnsa2`) without heavy overriding.

## Decision

Add a native, zero-new-dependency, `#![forbid(unsafe_code)]` ORAS / OCI 1.1 client and air-gapped OCI Image Layout `1.0.0` store in `client-core/rust/libdagger-adapters/src/oras.rs`:

1. **Transport security (`OciTransportConfig` + `Cnsa2OrasClient`):**
   - `https://` endpoints require an explicit internal CA PEM path and connect exclusively through `TlsSessionClient::connect_verified()` (inheriting CNSA 2.0 `TLS 1.3`, `TLS_AES_256_GCM_SHA384`, `MLKEM1024`/`SecP384r1MLKEM1024`, and SPKI verification).
   - Plain `http://` is permitted strictly on loopback (`127.0.0.1`, `localhost`, `[::1]`); non-loopback `http://`, `tcp://`, `ws://`, `wss://`, and embedded-credential URLs fail closed with `CryptoPolicyViolation`.
   - Upload `Location` redirects reject cross-origin hosts and TLS downgrades.
   - Bounded HTTP/1.1 framing (`MAX_OCI_HEADER_BYTES = 64 KiB`, `MAX_OCI_RESPONSE_BYTES = 64 MiB`) rejects duplicate/conflicting `Content-Length`, simultaneous `Transfer-Encoding` + `Content-Length`, and premature EOF.
2. **OCI 1.1 Distribution & Referrers:**
   - Content-addressed `push_blob` / `pull_blob` (`HEAD` dedup + mandatory digest verification on pull), `push_manifest` / `pull_manifest` (`Docker-Content-Digest` check), `push_artifact`, `attach_referrer` (`subject` + `artifactType`), `discover_referrers` (`GET /v2/<repo>/referrers/<digest>?artifactType=...` with client-side filter fallback), and `attach_signed_receipt` (companion `ML-DSA-87` `SignedOfflineBundle` layer).
3. **Offline OCI Image Layout `1.0.0` (`OciLayoutStore`):**
   - Air-gapped `init`, `open`, `write_blob`, `read_blob_verified`, `pack_artifact`, `verify_all`, `push_to_registry`, and `pull_from_registry(..., include_referrers)`.
4. **Platform wiring:**
   - Removed plaintext `http_request` from `ci/ckx-verify/src/lib.rs`; `module_catalog::push_to_oci` and `ckx-verify catalog push` now delegate to `Cnsa2OrasClient` with `--tls-ca`/`--tls-cert`/`--tls-key`/`--tls-profile`/`--server-name`.
   - Added `ckx-dagger oras attach|discover|pull|layout-pack|layout-verify|layout-push` in `services/ckx-dagger/src/lib.rs`.
   - Verified OCI 1.1 `/v2/<repo>/referrers/<digest>` read authorization for `isolated-pr-ro` and write quarantine (`403 Forbidden`, `poisoning_attempt: true`) in `services/ckx-cas-proxy/tests/e2e_cas_proxy.rs`.
   - Wired `OciLayoutStore` emission and verification directly into `ci/ssdlc-pipeline` (`ckx-release`, packing `release-manifest.json` + CycloneDX `1.7`, SPDX `2.3`, and DSSE/`ML-DSA-87` referrers into `oci-layout/`) and `ci/ckx-verify` (`make scrutiny-bundle`, packing `evidence-manifest.json` + CycloneDX `1.7`, OSCAL `1.2.3`, and `ML-DSA-87`/trusted-root referrers into `oci-layout/` pinned in `SHA384SUMS`).

## Invariants Preserved

- Zero new Cargo dependencies or `Cargo.lock` changes across all Rust workspaces.
- Zero `unsafe` code, zero production `.unwrap()`/`.expect()`, zero `#[allow(`, zero active banned crypto strings.
- Upstream `oras` CLI remains optional only inside DMZ edge tooling if third-party cloud OAuth2 registry quirks are needed.
