# parity-watch (DMZ Continuous Upstream Reconciliation Spec)

Runs on an internet-facing DMZ staging runner (never inside the disconnected enclave) to keep `ckodex-dagger-platform` synchronized with upstream `dagger/dagger` `v1.0.0*` releases:

1. **Detect Drift (`make parity-check`):** Queries `git ls-remote` for `v1.0.0*` tags, inspects upstream `secretprovider.go` and `engine/config/config.go`, checks 4-way secret-scheme lockstep (`Rust <-> Zig <-> C11 <-> Lean 4`), and emits `specs/upstream/drift-report.json`.
2. **Gated Promotion (`make parity-sync TAG=<v1.0.0-...>`):** Downloads and SHA-256 verifies the upstream binary, boots it to extract the live introspection schema, computes semantic diff (`COHERENT` / `PARTIAL` / `DECOHERENT`), runs `live-upstream-rust` and `live-upstream-zig`, re-freezes `manifest.sha384.json`, and runs `make verify` with automatic atomic rollback on any failure.
3. **Air-Gap Transfer:** Only after `make verify` and `make parity-live` pass is the updated repository commit, tarball, and SHA-384 receipt moved across the DMZ diode into the enclave.
