# build-fips

Compiles offline FIPS-configured artifacts inside the digest-pinned `fips-builder:1.0.0` container (Go 1.27+, Rust, and Zig 0.17.1) with `CARGO_NET_OFFLINE=true`, `CARGO_NET_GIT_FETCH_WITH_CLI=false`, `GOPROXY=off`, `DO_NOT_TRACK=1`, and `SOURCE_DATE_EPOCH`.

## Methods

- `New(ws, toolchainImage, sourceDateEpoch)`: validates the digest-pinned image reference and decimal epoch, and excludes build caches and artifacts from the mounted workspace.
- `BuildFipsEngine(ctx, engineSource, goarch, internalCA)`: cross-compiles `./cmd/engine` for `linux/amd64` or `linux/arm64` with `CGO_ENABLED=0`, `GOFIPS140=v1.26.0`, `GODEBUG=fips140=only`, and `-trimpath`.
- `BuildCabiLibs(ctx, internalCA)`: builds `libdagger-ffi` (`--features fips`) and `libdagger-zig` (`-Doptimize=ReleaseSafe -Dfips=true`) offline into `/out`, including any companion `libaws_lc_fips_*_crypto.*` shared library built under `client-core/rust/target/release`.
- `BuildServices(ctx, internalCA)`: builds `dagger-lb-rs`, `ckodex-gate`, `ckx-cas-proxy`, `ckx-agent-sandbox`, and `ckx-dagger` (`--features fips`), plus `dagger-lb-zig` (`-Doptimize=ReleaseSafe -Dfips=true`), into `/out`.
