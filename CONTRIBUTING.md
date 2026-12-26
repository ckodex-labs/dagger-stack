# Contributing to `ckodex-dagger-platform`

## Trust-Zone Review & Signing Requirements

Every change is governed by [CODEOWNERS](CODEOWNERS), [compliance/repo-manifest.yaml](compliance/repo-manifest.yaml), and [compliance/slsa-source-policy.json](compliance/slsa-source-policy.json):

- **Mandatory signed commits and tags:** use `ssh-mldsa87-p384` (or transitional `ecdsa-sha2-nistp384` / `rsa-sha2-512 >= 4096`). `ssh-ed25519` and `ecdsa-sha2-nistp256` signatures are forbidden.
- **Two-party review:** required for all trust zones (`Z0-specs`, `Z1-runtime`, `Z2-client-core`, `Z3-sdks-services`, `Z4-ci-deploy`), root CI workflows, and governance files.
- **Immutable history:** no force pushes or tag rewrites on `main`, `release/*`, or `v*`.
- **Forks & mirrors:** map `CODEOWNERS` teams to your hosting organization, and set `vars.CKX_TOOLCHAIN_REGISTRY` or `vars.CKX_ENCLAVE_RUNNER=true` to enable the full digest-pinned enclave container gates alongside `public-offline-standalone-gate`.
- **Frozen specifications:** do not modify `specs/` without an explicit Architecture Council decision and refreshed formal receipts (`make freeze-manifest`).

## Hard Engineering Prohibitions

- Zero active `Ed25519`, `ECDSA-P256`, `X25519`/`Curve25519`, `X25519MLKEM768`, `TLS 1.2` or older, or plaintext non-loopback transports.
- Zero Kaniko (use Dagger for container builds and CI).
- Zero WebSockets (use gRPC/Protobuf or SSE).
- Zero internal Python outside the optional `sdks/python-cffi/` user SDK.
- Zero production Rust `.unwrap()`/`.expect()`, `#[allow(`, `// nolint`, or debt markers.
- Zero unpinned container images (`@sha256:...` required) or unpinned GitHub Actions (40-hex commit SHA required).
- Zero secrets or personal workstation paths committed to the repository.

## Required Pre-PR Verification

Run the full offline verification suite before opening or updating a pull request:

```sh
make verify && make lint && make sdk-audit && make publish-audit
```

When touching SDKs, runtime, services, or compliance artifacts, also run `make test-all` and `make test-fips`.
