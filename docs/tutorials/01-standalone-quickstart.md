# Tutorial 1: Standalone Quickstart (`v1.0.1-rc.1`)

This tutorial walks through verifying a fresh clone of `ckodex-dagger-platform` from scratch, building and testing all Trust Zones (`Z0`–`Z4`), packaging standalone SDK tarballs, staging an offline air-gap bundle, and viewing the architecture visuals locally.

No sibling repositories are required for standalone builds: Zone `Z1` includes `runtime/rust/ckx-oci-contract` directly in-repo.

---

## Prerequisites

- **Rust `1.100.1`** (pinned automatically by [rust-toolchain.toml](../../rust-toolchain.toml), with `rustfmt`, `clippy`, and target `wasm32-unknown-unknown`)
- **Go `1.27`** (`CGO_ENABLED=0` for `sdks/go-purego` and the 6 Go CI modules)
- **Zig**, **.NET SDK**, **Swift**, **Node.js**, **OPA**, and **Buf** for full `make lint` / `make test-all` coverage (plus **Lean 4** and **Z3** for formal checks in `make verify`)
- **Docker** (optional, needed only for live engine tests in `make parity-live`)

Verify your pinned Rust and Go toolchains first:

```sh
rustc --version && go version
```

Expected: `rustc 1.100.1 (...)` and `go version go1.27...`.

---

## Step 1: Run Offline Governance, Formal & Security Gates

Run the full Zone `Z0`–`Z4` verification suite. Default `make` targets resolve crates online with `--locked` lockfile pinning (no pre-staged vendor directory needed on a fresh clone):

```sh
make verify
```

This builds `ci/ckx-verify` and runs schema diff tests, 100% SDK schema coverage (`103` public objects / `30` enums / `1006` fields for Dagger `v1.0.1`), Lean 4 (`66/66` theorems) + Z3 (`12/12` obligations) + negative tamper drills, CNSA 2.0 & FIPS 140-3 audits, SLSA/SBOM/OSCAL `1.2.3` checks, publish-audit, zero-debt, sanity gates (`SC-01..SC-13`), `buf lint`, and `opa test -v specs/policy` (`28/28`).

---

## Step 2: Run Formatting, Linting & Supply-Chain Checks

Verify formatting, strict `-D warnings` Clippy across all Rust workspaces, `cargo-deny` (required by default; pass `REQUIRE_CARGO_DENY=0` only when bootstrapping without `cargo-deny`), Zig formatting, `go vet`, Node syntax checks, and C# release compilation:

```sh
make lint
```

---

## Step 3: Run the Complete `Z0`–`Z4` Test Suite

Execute unit, FFI, C11 harness, service self-checks, and all 8 polyglot SDK test suites:

```sh
make test-all
```

This runs `verify` and `lint` first, then tests `runtime/rust`, `client-core/rust`, `libdagger-ffi`, `dagger-cabi-gen`, `libdagger-zig`, the 6 core SDKs (`rust`, `zig`, `go-purego`, `swift`, `csharp`, `wasm-browser`) plus `blood` when the `blood` toolchain is installed (and optional `python-cffi` via `make test-python-sdk`), all Zone `Z3` services (`ckodex-gate`, `dagger-lb-rs`, `ckx-cas-proxy`, `ckx-agent-sandbox`, `ckx-dagger`, `dagger-lb-zig`), `ci/ssdlc-pipeline`, `ci/ckx-verify`, and the C11 conformance harness.

---

## Step 4: Build Deterministic SDK Packages

Generate reproducible, `ML-DSA-87`-signed per-SDK tarballs under `artifacts/sdk-packages/` (each bundling `LICENSE`, `NOTICE`, C11 ABI headers, and local in-repo dependencies) and verify them immediately:

```sh
make sdk-package
```

Inspect `artifacts/sdk-packages/SHA384SUMS` and `artifacts/sdk-packages/SDK_RELEASE_MANIFEST.json` to confirm all 8 archives passed digest and signature verification.

---

## Step 5: Run Live Upstream Dagger `v1.0.1` Parity Tests (Optional)

If Docker and a pinned `.cache/dagger-v1.0.1/dagger` binary are available, validate live `dagger api with-session` parity across Rust, Zig, Go, Swift, C#, and Browser WASM (Blood parity runs offline in `make test-blood-sdk`):

```sh
make parity-live
```

---

## Step 6: Stage and Prove Disconnected Air-Gap Builds

To prepare for a zero-network enclave transfer, stage all Rust, Go, and C# dependencies and run the zero-cache offline proof (`empty CARGO_HOME`, `GOMODCACHE`, `NUGET_PACKAGES`):

```sh
make airgap-bundle
```

Once staged, enforce strict disconnected mode (`--offline` and `GOPROXY=off`) on subsequent runs:

```sh
AIRGAP_OFFLINE=1 make verify && AIRGAP_OFFLINE=1 make test-all
```

See [AIRGAP-TRANSFER-RUNBOOK.md](../security/AIRGAP-TRANSFER-RUNBOOK.md) for optical-diode transfer and `AIRGAP_STANDALONE=1` details.

---

## Step 7: View the Interactive Architecture Visuals Locally

GitHub renders `.html` files as raw source code. Serve `docs/architecture` over loopback HTTP so the 3D explainer's ES modules load cleanly:

```sh
python3 -m http.server -d docs/architecture 8080
```

Then open in your browser:

- `http://127.0.0.1:8080/dagger-stack-overview.html` (editorial overview and standalone SVG architecture diagrams)
- `http://127.0.0.1:8080/dagger-stack-3d-explainer.html` (interactive 5-step Three.js 3D explainer; falls back to SVG if WebGL is unavailable)

---

## Common Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `rustc --version` is not `1.100.1` | `rustup` toolchain `1.100.1` or `wasm32-unknown-unknown` target not installed | Run `rustup show` in repo root to let `rustup` install from [rust-toolchain.toml](../../rust-toolchain.toml). |
| `AIRGAP_OFFLINE=1 make verify` fails with missing crate cache | Offline mode enabled before staging vendors | Run `make airgap-bundle` online first, or omit `AIRGAP_OFFLINE=1` to use default `--locked` online resolution. |
| `dagger-stack-3d-explainer.html` shows blank canvas on `file://` | Browser blocks ES module imports over `file://` | Serve locally via `python3 -m http.server -d docs/architecture 8080` and open `http://127.0.0.1:8080/dagger-stack-3d-explainer.html`. |
| `make parity-live` fails on missing `.cache/dagger-v1.0.1/dagger` or socket | Docker daemon stopped or upstream Dagger `v1.0.1` CLI not cached | Start Docker and stage `.cache/dagger-v1.0.1/dagger`, or run offline `make test-all` instead. |
| `make verify` fails on `opa` or `buf` | `opa` or `buf` CLI missing from `PATH` | Install `opa` (e.g., `/opt/homebrew/bin/opa` or on `PATH`) and `buf`, then re-run `make verify`. |
