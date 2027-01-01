# Air-Gap DMZ Transfer & Zero-Cache Verification Runbook

**Platform:** `ckodex-dagger-platform` (`v1.0.1-rc.3`)  
**Assurance Profile:** CNSA 2.0 Sovereign Strict / AWS-LC FIPS 4.3.0 (CMVP #5596 OE under audit) / OSCAL `1.2.3` / CycloneDX `1.7`  
**Primary Commands:** `make airgap-bundle`, `make publish-audit`, `make module-package`, `make scrutiny-bundle`

This runbook defines the repeatable procedure for staging, verifying, transferring across an optical diode, and rebuilding `ckodex-dagger-platform` in a fully disconnected sovereign enclave with zero public network egress.

---

## 1. Six Transfer Artifact Classes (DMZ -> Optical Diode -> Enclave)

| # | Class | Source / Staging | Integrity Anchor |
| :--- | :--- | :--- | :--- |
| 1 | **OCI Container Images** | `crane copy` / `oras copy` into enclave Harbor/zot mirror | `deploy/image-digests.lock.json` (`@sha256` digests, `PROMOTED`) |
| 2 | **Rust Vendored Crates** | `artifacts/airgap-bundle/vendors/vendor-rust/` + portable `*.cargo-config.toml` | `third_party/vendor-rust/VENDOR_MANIFEST.json`, `SHA384SUMS` |
| 3 | **Go Vendored Modules** | `artifacts/airgap-bundle/vendors/vendor-go/go-purego/vendor/` (`GOPROXY=off`) | `third_party/vendor-go/VENDOR_MANIFEST.json`, `vendor/modules.txt` |
| 4 | **Zig Toolchain & Packages** | Exact Zig `0.17.1` tarball + `$ZIG_GLOBAL_CACHE_DIR/p` | `third_party/vendor-zig/VENDOR_MANIFEST.json` |
| 5 | **AWS-LC FIPS Source** | Exact `awslcfips4` `4.3.0` source crate/tarball (CMVP #5596 ref, OE under audit) | `third_party/aws-lc-fips/MANIFEST.json` (`SHA-384`) |
| 6 | **Signed Assurance Bundles** | `artifacts/module-catalog/`, `artifacts/sdk-packages/`, `artifacts/scrutiny-bundle/`, `artifacts/publish-readiness/` | `ML-DSA-87` DSSE envelopes, `vsa.intoto.jsonl`, `SHA384SUMS`, OCI 1.1 layouts |

## 2. Online `--locked` Default vs. `AIRGAP_OFFLINE=1` & `make airgap-bundle`

- **Default clean-room mode (online `--locked`):** Standard `make` targets (`make verify`, `make lint`, `make test-all`) pass `--locked` without requiring pre-staged vendor directories.
- **Strict disconnected mode (`AIRGAP_OFFLINE=1`):** First stage offline dependencies and run the zero-cache build proof with `make airgap-bundle`:
  ```sh
  make airgap-bundle
  AIRGAP_OFFLINE=1 make verify && AIRGAP_OFFLINE=1 make test-all
  ```
  Setting `AIRGAP_OFFLINE=1` (or `CARGO_NET_OFFLINE=true`) exports `CARGO_NET_OFFLINE=true`, adds `--offline` to Cargo invocations, and forces `GOPROXY=off` across Go SDK/module checks.
- **Standalone vs. co-packaged vendor staging:** Zone `Z1` (`runtime/rust`) is standalone via `ckx-oci-contract`. `make airgap-bundle` stages all 12 Rust workspaces plus staged `artifacts/airgap-bundle/vendors/vendor-go/go-purego/vendor/`, pinned manifests, and `SHA384SUMS`; passing `AIRGAP_STANDALONE=1 make airgap-bundle` invokes `ckx-verify dmz-stage --stage-vendors --standalone-only --out artifacts/airgap-bundle/vendors` to stage the 11 workspaces excluding `runtime/rust`. Historical/optional sibling repos (`../ckodex-libcontainer` for Linux `ckx-dagger-shim` deployment context and `../ckodex-dagger-sdk-zig` read-only reference context) are not required for standalone builds and are never mutated by `dagger-stack` tooling.

## 3. Enclave vs. Public OCI Registry Mirror Configuration

GitHub Actions workflows in `.github/workflows/` parameterize only the registry host prefix while keeping the immutable `@sha256` digest locked to `deploy/image-digests.lock.json`:

```yaml
image: ${{ vars.CKX_TOOLCHAIN_REGISTRY || 'registry.internal.corp' }}/toolchains/verify-formal@sha256:bceeea5048be0c419b382795118d8f82efcaf2bb96d8e5e7d96297b5a06fa5e9
```

- Air-gap enclaves leave `CKX_TOOLCHAIN_REGISTRY` unset (defaults to `registry.internal.corp`).
- Organizations mirroring the digest-verified image to another registry set repository variable `CKX_TOOLCHAIN_REGISTRY` with zero workflow edits.
- On public GitHub runners without `CKX_TOOLCHAIN_REGISTRY` or `CKX_ENCLAVE_RUNNER=true`, the `public-offline-standalone-gate` job runs unconditionally while the full `verify-formal@sha256:...` container jobs remain gated on `vars.CKX_TOOLCHAIN_REGISTRY != '' || vars.CKX_ENCLAVE_RUNNER == 'true'`.

## 4. Mandatory Offline Environment Controls

Every offline build and audit enforces:

- `CARGO_NET_OFFLINE=true`
- `CARGO_NET_GIT_FETCH_WITH_CLI=false`
- `GOPROXY=off`, `CGO_ENABLED=0`, `GOWORK=off`
- `DO_NOT_TRACK=1`
- `DOTNET_CLI_TELEMETRY_OPTOUT=1`, `DOTNET_NOLOGO=1`
- `SBOM_TOOLS_OFFLINE=1`
- `[cache] auto-clean-frequency = "never"` in Cargo configs
- `sdks/csharp/NuGet.Config` cleared (`<clear />`) with zero remote feeds
- `specs/conformance/airgap-fixtures/trusted-root.json` pinned to `offlineOnly: true`, `tufRequired: false`

## 5. Zero-Cache Verification Procedure

`make airgap-bundle` executes a real zero-cache build proof after staging:

1. **Checksum verification:** `(cd artifacts/airgap-bundle/vendors && shasum -a 384 -c SHA384SUMS)`
2. **Rust empty `CARGO_HOME` proof:** `cargo check --offline --locked` on `client-core/rust` and `cargo test --offline --locked --lib` on `sdks/rust/dagger-client` pointing solely at `artifacts/airgap-bundle/vendors/vendor-rust/*.cargo-config.toml`.
3. **Go empty `GOMODCACHE` proof:** `go vet -mod=vendor ./...` and `go test -mod=vendor -c ./...` inside `artifacts/airgap-bundle/vendors/vendor-go/go-purego`.
4. **C# empty `NUGET_PACKAGES` proof:** `dotnet build sdks/csharp/src/Ckodex.Dagger/Ckodex.Dagger.csproj -c Release -p:RestoreSources=""`.
5. **Pre-publish & OCI layout verification:**
   ```sh
   make publish-audit
   cargo run --offline --locked --quiet --manifest-path services/ckx-dagger/Cargo.toml -- \
     oras layout-verify --layout artifacts/publish-readiness/oci-layout --json
   ```

## 6. Enclave `provenance_scope` Promotion Gate

`deploy/image-digests.lock.json` tracks `"provenance_scope"`:

- `ENCLAVE_REFERENCE_PIN_REPLACE_VIA_DMZ_PROMOTE` — reference pins committed in the public repository; must be replaced with digests built inside the target enclave registry.
- `ENCLAVE_PROMOTED_VERIFIED` — automatically set by `ckx-verify dmz-stage --promote-digests <digests.json>` when all 12 images in `deploy/image-digests.lock.json` are promoted together.

Enclave deployment pipelines enforce promoted digests with:

```sh
ckx-verify validate-manifests --strict-enclave-release --require-enclave-promoted-scope
```
