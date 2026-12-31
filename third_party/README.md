# Air-Gap DMZ Staging & Mirroring Root (`third_party/`)

Populated across the DMZ transfer boundary using six artifact classes:

1. **Container Images & Engine Binaries:** `crane copy --platform linux/amd64,linux/arm64` into Harbor/zot (`registry.internal.corp`); pin CLI binary to exact engine version (`v1.0.0`; legacy `v0.21.12` historical reference only).
2. **Helm Charts:** Mirror `oci://registry.dagger.io/dagger-helm` via `oras copy` / `helm pull` into internal OCI 1.1 registry.
3. **Audited Git Forks & SDKs:** Internal Git forge locked by immutable commit SHA in `dagger.lock`.
4. **Committed Bindings & Lockfiles:** `dagger generate` run in staging, committed before air-gap transfer.
5. **Offline Language Stores:**
   - Rust: `cargo vendor` (`vendor-rust/vendor/`, gitignored via `third_party/vendor-*/vendor/`) + offline RustSec advisory DB clone. Stage using the template at `third_party/vendor-rust/.cargo/config.toml`:
     ```toml
     [source.crates-io]
     replace-with = "vendored-sources"

     [source.vendored-sources]
     directory = "vendor"

     [net]
     offline = true
     git-fetch-with-cli = false

     [cache]
     auto-clean-frequency = "never"
     ```
     Or generate per-workspace staged configs and checksums via `make airgap-bundle` (outputs under `artifacts/airgap-bundle/vendors/` with `SHA384SUMS`).
   - Zig: `zig build --fetch` (`$ZIG_GLOBAL_CACHE_DIR/p`) staged with exact Zig version (`0.17.1`) into `vendor-zig/`.
   - Go: `go mod vendor` (`vendor-go/vendor/`, gitignored) for FIPS engine/CLI source builds (`GOFIPS140=v1.26.0`).
6. **AWS-LC FIPS Source:** Exact source crate tarball + SHA-384 manifest (`aws-lc-fips/MANIFEST.json`, `tarball_sha384`, `status: VERIFIED_SHA384`) verified against NIST CMVP #5314.
