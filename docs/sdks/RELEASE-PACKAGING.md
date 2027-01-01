# Offline Deterministic SDK Release Packaging

This document describes the air-gap-ready packaging, cryptographic signing, SBOM/provenance integration, path hygiene, and independent consumer verification workflow for all eight `dagger-stack` SDKs and the Zone `Z0` C11 ABI headers.

---

## 1. Packaging & Verification Commands

Implemented in `ci/ckx-verify` ([sdk_assurance.rs](../../ci/ckx-verify/src/sdk_assurance.rs)) and exposed through the root [Makefile](../../Makefile):

```sh
# 1. Run static resilience, memory-safety, and Git CLI hardening audit across all 8 SDKs
make sdk-audit

# 2. Build deterministic per-SDK tarballs, generate SDK_RELEASE_MANIFEST.json,
#    sign with ML-DSA-87, emit SHA384SUMS, and verify immediately
make sdk-package
```

Direct CLI invocation (for custom output directories or air-gapped verification hosts):

```sh
cargo run --offline --locked --manifest-path ci/ckx-verify/Cargo.toml -- \
  sdk-package --out artifacts/sdk-packages

cargo run --offline --locked --manifest-path ci/ckx-verify/Cargo.toml -- \
  sdk-package --verify artifacts/sdk-packages

(cd artifacts/sdk-packages && shasum -a 384 -c SHA384SUMS)
```

---

## 2. Deterministic Archive Format

`ckx-verify sdk-package --out <dir>` packages all eight SDKs (`rust`, `zig`, `go-purego`, `swift`, `csharp`, `python-cffi`, `wasm-browser`, `blood`) plus the Zone `Z0` C11 ABI headers (`specs/abi/dagger.h`, `specs/abi/libdagger.map`) into reproducible per-SDK `.tar.gz` archives:

- **Timestamp pinning:** `SOURCE_DATE_EPOCH` fixes archive header modification times.
- **Canonical ordering:** Directory entries are sorted lexicographically prior to insertion.
- **Fixed ownership:** Archive `uid` and `gid` are normalized deterministically.
- **No build caches:** Excludes `target/`, `target-cabi/`, `target-wasm/`, `.zig-cache/`, `zig-out/`, `.build/`, `bin/`, `obj/`, and `__pycache__/`.
- **Self-contained legal & local dependency bundling:** Every SDK archive embeds root `LICENSE` and `NOTICE` (`<sdk>/LICENSE`, `<sdk>/NOTICE`), plus vendored local in-repo dependencies with rewritten internal manifest paths (zero escaping `../` dependencies) so `rust` (`client-core/rust/{libdagger-domain,libdagger-adapters,libdagger-ffi}`), `wasm-browser` (`client-core/rust/libdagger-domain` and `specs/policy/*.rego`), and `zig` (`client-core/zig/libdagger-zig` under `vendor/libdagger-zig` plus air-gap fixtures) build standalone. In-repo workspace builds pin Rust `1.100.1` via root [rust-toolchain.toml](../../rust-toolchain.toml).

---

## 3. Output Artifacts & Manifest Schema

```text
artifacts/sdk-packages/
├── ckodex-dagger-sdk-<sdk>-<version>.tar.gz  # Deterministic archive per SDK + abi headers
├── sdk-packages.cdx.json                     # CycloneDX 1.7 + CBOM (validated by sbom-tools)
├── sdk-packages-oscal-1.2.3-ar.json          # OSCAL 1.2.3 assessment-results (sbom-tools -o oscal-json)
├── SDK_RELEASE_MANIFEST.json                 # Version, git commit, cleanliness, digests, posture
├── SDK_RELEASE_MANIFEST.sig.json             # ML-DSA-87 signature over manifest (OFFLINE_BUNDLE_CONTEXT)
├── trusted-root.json                         # Verifying key metadata for offline verification
└── SHA384SUMS                                # SHA-384 checksums covering all packaged files
```

### `SDK_RELEASE_MANIFEST.json` Fields

| Field | Source |
| :--- | :--- |
| `schema` | `"ckodex.dagger.sdk-release-manifest.v1"` |
| `release_version` | Exact contents of [RELEASE_VERSION](../../RELEASE_VERSION) (`1.0.1-rc.4`) |
| `git_commit` | `git rev-parse HEAD` |
| `git_tree_clean` | Working-tree cleanliness boolean |
| `source_date_epoch` | Deterministic archive epoch resolved from `SOURCE_DATE_EPOCH` env var, then `git log -1 --format=%ct`, then fallback `1735689600` (`resolve_source_date_epoch`) |
| `bundle_root_sha384` | Root SHA-384 digest over packaged archives and ABI headers |
| `abi_headers` | Map of `specs/abi/dagger.h` and `specs/abi/libdagger.map` to their SHA-384 digests |
| `cnsa2_posture` | `{ profile, tls_min_version, signature_algorithm, hash_algorithm, zero_256bit_ecc }` |
| `sdks[]` | Array of `{ name, archive, file_count, size_bytes, sha256, sha384, target_platforms }` |

### Cryptographic Verification

`sdk-package --verify <dir>` performs three independent checks and fails closed on any single-byte mismatch:

1. Recomputes `SHA-256` and `SHA-384` digests for every `.tar.gz` archive and matches them against `SDK_RELEASE_MANIFEST.json`.
2. Verifies `SHA384SUMS` against all files in `<dir>`.
3. Verifies the FIPS 204 `ML-DSA-87` signature in `SDK_RELEASE_MANIFEST.sig.json` against `trusted-root.json` using the domain-separated context `OFFLINE_BUNDLE_CONTEXT` (`ckodex.libdagger.slsa.bundle.v1`).

---

## 4. SBOM, Provenance & Dogfood Release Integration

SDK packaging complements the full self-hosting SSDLC pipeline (`make release-dogfood` via `ci/ssdlc-pipeline`):

- **SBOM + CBOM:** `CycloneDX 1.7` (including Cryptographic Bill of Materials), validated offline via `sbom-tools --offline validate --standard cnsa2,pqc,cisa-2026,ntia,ssdf -o oscal-json` (emitting `OSCAL 1.2.3` `assessment-results`).
- **SBOM & OSCAL Verification:** `make sbom-audit` runs `sbom-tools` quality (`standard >= 80`, `cbom >= 85`) and compliance checks plus `ckx-verify oscal-check` offline.
- **Provenance:** SLSA v1.0 DSSE attestation signed with `ML-DSA-87` (`ml-dsa 0.1.3`, zeroized seed).
- **Transparency Log:** `RFC 9162` SHA-384 Merkle inclusion proof verified offline by `ckx-verify`, C#, Swift 6, and Browser WASM (`sdks/wasm-browser/web/test_wasm_browser.mjs --verify-release`).
- **Assessor Bundle:** `make scrutiny-bundle` exports `artifacts/scrutiny-bundle` (OSCAL `v1.2.3` 7-doc suite + `sbom-platform.cdx.json` + `sbom-assessment-results-oscal.json`, formal proofs, CBOM, `oci-layout/`, and `SHA384SUMS`).

---

## 5. Artifact Path Hygiene (`trim-paths = "object"`)

Release Rust builds configure `CARGO_PROFILE_RELEASE_TRIM_PATHS=object` (enforced in `ci/ssdlc-pipeline` and qualified by `CKX-TSC-001` in [ADR-0011](../adr/ADR-0011-rust-1-101-qualification-policy.md)).

- **What `trim-paths = "object"` removes:** Source file path strings embedded by `rustc` inside compiled object files (`.o`/`.rlib`).
- **Residual paths (documented truthfully):** Platform linkers (notably macOS `ld`/Mach-O UUIDs and debug symbols) or external C/C++ build scripts can still leave residual build-directory paths inside final linked binaries. The `CKX-TSC-001` M2 qualification script (`ci/qualify/rust-1.101/run-qualification.sh`) explicitly scans linked binaries with `strings` across two distinct build paths and records any residual hits verbatim in `qualification-results.json` rather than masking them.

---

## 6. Air-Gap Consumer Verification Checklist

On a disconnected enclave workstation importing `artifacts/sdk-packages`:

```sh
# 1. Verify SHA-384 checksum file
(cd sdk-packages && shasum -a 384 -c SHA384SUMS)

# 2. Verify archive digests + ML-DSA-87 signature against pinned trusted-root.json
ckx-verify sdk-package --verify sdk-packages

# 3. Verify unpacked ABI header matches LIBDAGGER_1.2 (0x00010200) and legal files are bundled
tar -tzf sdk-packages/ckodex-dagger-sdk-rust-1.0.1-rc.4.tar.gz | grep -E 'dagger\.h|LICENSE|NOTICE'

# 4. Verify repository release signatures with the published SSH allowed_signers file
ssh-keygen -Y verify -f keys/ckodex-release-allowed-signers -I ckodex-release@ckodex.io -n file -s <artifact>.sig < <artifact>
```

Published release signing keys live in [keys/ckodex-release-allowed-signers](../../keys/ckodex-release-allowed-signers) and [keys/ckodex-release.pub](../../keys/ckodex-release.pub).

Reject the bundle immediately if `sdk-package --verify` exits non-zero, `trusted-root.json` does not match the enclave's out-of-band pinned root digest, or `git_tree_clean` is `false` for a production release.

---

## 7. Multi-Platform C11 ABI Bundles (`cabi-bundle`)

Per-platform native library bundles are built and verified by `ckx-verify cabi-bundle` ([cabi_bundle.rs](../../ci/ckx-verify/src/cabi_bundle.rs)) across four targets:

| Platform | Archive | Backends | Binary Format Check |
| :--- | :--- | :--- | :--- |
| `linux-x86_64` | `ckodex-cabi-linux-x86_64-<ver>.tar.gz` | Rust + Zig (`libdagger.so.1` SONAME + `.a`) | ELF64 LE (`\x7fELF`, `e_machine = 0x3e` / `EM_X86_64`) |
| `linux-arm64` | `ckodex-cabi-linux-arm64-<ver>.tar.gz` | Rust + Zig (`libdagger.so.1` SONAME + `.a`) | ELF64 LE (`\x7fELF`, `e_machine = 0xb7` / `EM_AARCH64`) |
| `darwin-arm64` | `ckodex-cabi-darwin-arm64-<ver>.tar.gz` | Rust + Zig (`.dylib` + `.a`) | Mach-O 64/fat |
| `windows-x86_64` | `ckodex-cabi-windows-x86_64-<ver>.tar.gz` | Rust (`libdagger_ffi.dll` + import/static lib; optional Zig) | PE/MZ (`MZ`) |

Each bundle embeds `LICENSE`, `NOTICE`, `abi/dagger.h`, and `abi/libdagger.map`, emits `CABI_BUNDLE_MANIFEST-<platform>.json` signed with `ML-DSA-87` (`CABI_BUNDLE_MANIFEST-<platform>.sig.json` + `cabi-<platform>-trusted-root.json`), and writes `SHA384SUMS`. Build and verify locally on Linux or macOS with:

```sh
make cabi-bundle
```

The GitHub Actions workflow `.github/workflows/cabi-release-matrix.yml` builds, verifies, uploads, and runs fresh-consumer tests outside the repository on `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-15`, and `windows-2022`. On `ubuntu-24.04-arm`, the workflow installs official SHA-256-pinned Zig `0.17.1` (`aarch64-linux`) and builds/caches SHA-256-pinned OpenSSL `3.5.9` (without Linuxbrew) for `ZIG_CRYPTO_PREFIX`.
