# release-bundle

Generates offline dual-format SBOMs, validates them against `sbom-tools`, verifies signed OCI artifacts offline with `cosign`, and attaches SBOM and OSCAL 1.2.3 artifacts as OCI 1.1 referrers using `oras`.

## Methods

- `New(ws, toolchainImage, sourceDateEpoch)`: validates the digest-pinned `supply-chain:1.0.0` image reference and decimal epoch, and excludes build caches and artifacts from the mounted workspace.
- `GenerateDualSboms(ctx)`: runs with `set -eu` and offline Cargo/cdxgen settings to produce `/out/dagger-stack.cdx.json` (CycloneDX 1.7 via `cdxgen --spec-version 1.7 --no-babel`), per-workspace SPDX 2.3 documents under `/out/spdx/` for all 12 standalone Rust workspaces (plus `/out/dagger-stack.spdx.json` from `client-core/rust`), validates via `sbom-tools --offline validate --standard cnsa2,pqc,cisa-2026,ntia,ssdf -o oscal-json -O /out/sbom-oscal-1.2.3-ar.json`, and enforces `sbom-tools --offline quality --profile cbom --min-score 85` and `--profile standard --min-score 80`.
- `PackageAndAttest(ctx, artifactDigestRef, sbomDir, trustedRoot, certificateIdentityRegexp, certificateOidcIssuer, publicKey, internalCA)`: validates the strict `@sha256:` reference (no whitespace, leading `-`, extra `@`, or `..`), requires either `publicKey` or both `certificateIdentityRegexp` and `certificateOidcIssuer` (`https://`), runs `cosign verify --offline=true --trusted-root ... -- <ref>` **before** `oras attach --artifact-type application/vnd.cyclonedx+json -- <ref> ...`.
