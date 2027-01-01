# Security Policy

## Supported Versions

| Version | Supported | Assurance Profile |
| :--- | :--- | :--- |
| `1.0.1-rc.4` | Yes (pre-GA) | CNSA 2.0 Sovereign Strict / AWS-LC FIPS 4.3.0 (CMVP #5596 OE under audit) / SLSA Source L2 Bootstrap (Target: L3) |
| `<= 1.0.1-rc.3` | No | Superseded, see `CHANGELOG.md` |

## Reporting a Vulnerability

Do **not** open public issues, pull requests, or discussion threads for undisclosed vulnerabilities.

- **Public disclosures (primary):** Use **GitHub Private Vulnerability Reporting** (`Security` → `Advisories` → `Report a vulnerability` on this repository).
- **Air-gapped enclave deployments:** Route reports internally to your enclave PSIRT (reference alias: `security@ckodex.internal`), encrypted with the organization's approved PQC/GPG key from your enclave trust store.

Include:

- Affected component, commit SHA, or immutable artifact digest (`sha256:` / `sha384:`).
- Minimal offline reproduction steps and expected vs. actual behavior.
- Trust zone impact (`Z0`–`Z4`) and whether a boundary/crypto invariant is violated.

### Response & Remediation SLAs

- **Acknowledgment:** within 24 hours.
- **Triage & CVSS/EPSS/CISA KEV prioritization:** within 48 hours.
- **Critical / actively exploited (CISA KEV) containment:** immediate mitigation or quarantine within 24 hours; durable patch within 7 days.
- **High severity:** remediation target 30 days.
- **Coordinated disclosure:** after verification, patch release, and re-assessment in `compliance/assessment/`.

## Security Boundary & Cryptographic Profile

The repository enforces a five-zone trust architecture defined in [compliance/repo-manifest.yaml](compliance/repo-manifest.yaml) and [CODEOWNERS](CODEOWNERS):

- **Z0 (`specs/`):** Normative C11 ABI (`LIBDAGGER_1.2`), Protobufs, Lean 4 (`66/66`), Z3 (`12/12`), and OPA/Rego (`28/28`) policies.
- **Z1 (`runtime/`):** Privileged OCI runtime and Zygote daemon (`kata-clh` microVM isolation, zero capabilities).
- **Z2 (`client-core/`):** AWS-LC FIPS 4.3.0 (`aws-lc-rs`, NIST CMVP #5596 static reference, OE applicability under audit via `POAM-2026-06`) and CNSA 2.0 Strict TLS 1.3 (`TLS_AES_256_GCM_SHA384`, `ML-KEM-1024`, `ML-DSA-87`, `SHA-384`).
- **Z3 (`sdks/`, `services/`):** Thin zero-crypto polyglot SDKs and hardened L7 proxies.
- **Z4 (`ci/`, `deploy/`, `compliance/`, `third_party/`, `docs/`):** Rust SDK-only active CI (`ci/ssdlc-pipeline`, `ci/ckx-verify`), air-gap manifests, OSCAL 1.2.3 suite, and vendor staging.

Banned primitives (`Ed25519`, `ECDSA-P256`, `X25519`, `X25519MLKEM768`, `TLS 1.2` and older, `ring`, `x-wing`, `libseccomp-sys`) are rejected fail-closed by `deny.toml` and `ckx-verify audit-cnsa2` (`cargo tree --locked --edges all --target all`). Note on Cargo lockfiles: `rustls-webpki` declares an optional `ring` feature, so Cargo records `ring@0.17.14` as an unactivated entry in `Cargo.lock`; zero active normal, build, or dev dependency edges reference or compile `ring`.

Release signing public keys: [keys/ckodex-release.pub](keys/ckodex-release.pub) and [keys/ckodex-release-allowed-signers](keys/ckodex-release-allowed-signers) (`ecdsa-sha2-nistp384`, fingerprint `SHA256:9UJjg6JAPTjkbvrGIGvOsXkgLbtxG0FgDa2a2SJX4dE`) for `SHA384SUMS.sig`, and [keys/ckodex-release-mldsa87.pub](keys/ckodex-release-mldsa87.pub) (`ML-DSA-87`, 2592 raw bytes) for manifest bundles.

## Reproducible Offline Verification

```sh
make verify
make publish-audit
make scrutiny-bundle
make dogfood-ci
make module-package
```

## Open POA&M Items & Derogations

Active residual risks and time-bounded derogations are tracked transparently in [compliance/assessment/ckodex-poam-oscal.json](compliance/assessment/ckodex-poam-oscal.json) and [docs/security/SSDLC-SLSA-ASSURANCE-MATRIX.md](docs/security/SSDLC-SLSA-ASSURANCE-MATRIX.md):

- **`POAM-2026-01` (`DER-2026-01`):** Transitional X.509 (`ECDSA-P384-SHA384` / `RSA >= 3072`) interoperability derogation pending native `ML-DSA-87` X.509 OIDs (expiry `2027-12-31`).
- **`POAM-2026-02`:** Migration of `ML-DSA-87` signer backend to CMVP-validated AWS-LC FIPS provider once GA (expiry `2027-09-30`).
- **`POAM-2026-03`:** Configured OpenSSL FIPS provider rollout in Zig enclave container images (expiry `2027-03-31`).
- **`POAM-2026-04`:** Live enclave registry-side `ML-DSA-87` image signature enforcement (`CM-14`, expiry `2027-06-30`).
- **`POAM-2026-06`:** AWS-LC FIPS `4.3.0` (`awslcfips4`) / NIST CMVP `#5596` Security Policy Operating Environment, static build-flag, and algorithm-boundary applicability audit (expiry `2027-03-31`).

Closed item: **`POAM-2026-05`** closed on 2026-12-31 after Tiers 1 to 4 bare-metal Linux qualification against Dagger `v1.0.0` GA passed (`compliance/assessment/bare-metal-v1.0.0-qualification.json`, preserved verbatim alongside `compliance/assessment/bare-metal-v1.0.1-qualification.json`).
