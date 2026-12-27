# Air-Gap DMZ Staging & Mirroring Root (`third_party/`)

Populated across the DMZ transfer boundary using six artifact classes:

1. **Container Images & Engine Binaries:** `crane copy --platform linux/amd64,linux/arm64` into Harbor/zot (`registry.internal.corp`); pin CLI binary to exact engine version (`v1.0.0`; legacy `v0.21.12` historical reference only).
2. **Helm Charts:** Mirror `oci://registry.dagger.io/dagger-helm` via `oras copy` / `helm pull` into internal OCI 1.1 registry.
3. **Audited Git Forks & SDKs:** Internal Git forge locked by immutable commit SHA in `dagger.lock`.
4. **Committed Bindings & Lockfiles:** `dagger generate` run in staging, committed before air-gap transfer.
5. **Offline Language Stores:**
   - Rust: `cargo vendor` (`vendor-rust/`) + offline RustSec advisory DB clone.
   - Zig: `zig build --fetch` (`$ZIG_GLOBAL_CACHE_DIR/p`) staged with exact Zig version (`0.17.1`) into `vendor-zig/`.
   - Go: `go mod vendor` (`vendor-go/`) for FIPS engine/CLI source builds (`GOFIPS140=v1.26.0`).
6. **AWS-LC FIPS Source:** Exact source tarball + SHA-256 manifest verified against NIST CMVP #5314 (`aws-lc-fips/`).
