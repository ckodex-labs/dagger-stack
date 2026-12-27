# verify-parity

Executes `make verify` offline inside the digest-pinned `verify-formal:1.0.0` container (Lean 4, Z3, OPA, Buf, Rust, Zig, Go, and Node.js) with `CARGO_NET_OFFLINE=true`, `CARGO_NET_GIT_FETCH_WITH_CLI=false`, `GOPROXY=off`, `CGO_ENABLED=0`, and `DO_NOT_TRACK=1`.

## Methods

- `New(ws, toolchainImage)`: validates the digest-pinned image reference and excludes build caches and artifacts from the mounted workspace.
- `VerifyAll(ctx)`: runs `make verify` in `/src` and returns combined stdout. All formal proof, policy, protobuf, C11 ABI parity, and Zone Z4 gates are defined by the repository `Makefile`.
