# Using the Dagger Stack SDKs (`v1.0.1-rc.6`)

This guide covers installing, verifying, mirroring, and calling the eight Zone `Z3` Dagger SDKs published from `https://ckodex-labs.github.io/dagger-stack/` and GitHub Releases (`v1.0.1-rc.6`).

All SDKs keep zero cryptographic logic in Zone `Z3`. TLS 1.3 (`TLS_AES_256_GCM_SHA384`), `ML-KEM-1024` / `SecP384r1MLKEM1024`, FIPS 140-3 POST, `ML-DSA-87` verification, secret scrubbing, and Merkle receipt anchoring run inside Zone `Z2` (`libdagger-ffi`, `libdagger-zig`, or the `wasm32-unknown-unknown` verification kernel).

> **Pre-GA notice:** `v1.0.1-rc.6` is a release candidate, not a GA release. Review [GA-AUTHORIZATION-CHECKLIST.md](../security/GA-AUTHORIZATION-CHECKLIST.md) for open governance items (`SLSA_SOURCE_LEVEL_2_BOOTSTRAP` pending two-party review, open POA&M items, and release-authority sign-off).

---

## 1. Quick Install

Live feed root: `https://ckodex-labs.github.io/dagger-stack/`

| SDK | 1-Command Install | Default Loader |
| :--- | :--- | :--- |
| **Rust** (`dagger-client`) | Cargo git: `dagger-client = { git = "https://github.com/ckodex-labs/dagger-stack.git", tag = "v1.0.1-rc.6" }`<br>Sparse registry: `dagger-client = { version = "1.0.1-rc.6", registry = "ckodex" }` with `ckodex = { index = "sparse+https://ckodex-labs.github.io/dagger-stack/cargo/" }` | Linked directly (`libdagger-ffi`) |
| **Python** (`ckodex-dagger`) | `pip install --extra-index-url https://ckodex-labs.github.io/dagger-stack/pypi/simple/ ckodex-dagger==1.0.1rc6` | `open_bundled()` (native `libdagger` bundled inside wheel) |
| **C# (.NET)** (`Ckodex.Dagger`) | `dotnet add package Ckodex.Dagger --version 1.0.1-rc.6 --source https://ckodex-labs.github.io/dagger-stack/nuget/v3/index.json` | `DaggerLibrary.OpenBundled()` (4-OS native runtimes bundled) |
| **WASM / Node** (`@ckodex/dagger-wasm`) | Scoped registry: `npm install --@ckodex:registry=https://ckodex-labs.github.io/dagger-stack/npm/ @ckodex/dagger-wasm@1.0.1-rc.6`<br>Direct tarball: `npm install https://ckodex-labs.github.io/dagger-stack/npm/ckodex-dagger-wasm-1.0.1-rc.6.tgz` | `DaggerWasmKernel.loadBundled()` (prebuilt `.wasm` bundled) |
| **Go (`purego`)** | `go get github.com/ckodex-labs/dagger-stack/sdks/go-purego@v1.0.1-rc.6` | `OpenDefault()` or `DAGGER_LIB_PATH` |
| **Zig** (`dagger_sdk`) | `zig fetch --save=dagger_zig_sdk https://ckodex-labs.github.io/dagger-stack/sdks/ckodex-dagger-sdk-zig-1.0.1-rc.6.tar.gz` | Self-contained (`vendor/libdagger-zig`) |
| **Swift 6** (`DaggerClient`) | `.package(url: "https://github.com/ckodex-labs/dagger-stack.git", exact: "1.0.1-rc.6")` | `LibDagger.openDefault()` / `DAGGER_LIB_PATH` |
| **Blood (`0.0.27`)** | `blood pkg add https://github.com/ckodex-labs/dagger-stack.git --name dagger --path=sdks/blood --tag=v1.0.1-rc.6 --allow-ffi --caps=Clock,Env` | `Library.open_env()` / `DAGGER_LIB_PATH` |

For Cargo sparse registry setup, add to `.cargo/config.toml`:

```toml
[registries.ckodex]
index = "sparse+https://ckodex-labs.github.io/dagger-stack/cargo/"
```

### Shared Native Runtime Install (Go, Swift, Blood)

Python wheels, C# NuGet packages, WASM npm tarballs, Rust crates, and Zig archives are self-contained. Go (`OpenDefault()`), Swift (`LibDagger.openDefault()`), and Blood (`Library.open_env()`) share one per-user native library directory (`~/.local/lib/ckodex-dagger/<platform>/`), or read `DAGGER_LIB_PATH`.

```sh
# Example for darwin-arm64 (use linux-x86_64, linux-arm64, or windows-x86_64 as needed)
PLAT=darwin-arm64
DIR_PLAT=darwin-arm64
LIB=rust/liblibdagger_ffi.dylib   # linux: rust/libdagger.so.1 | windows: rust/libdagger_ffi.dll
VER=1.0.1-rc.6
mkdir -p "$HOME/.local/lib/ckodex-dagger/${DIR_PLAT}" /tmp/ckx-cabi
curl -fsSL -o "/tmp/ckx-cabi/ckodex-cabi-${PLAT}-${VER}.tar.gz" \
  "https://ckodex-labs.github.io/dagger-stack/cabi/ckodex-cabi-${PLAT}-${VER}.tar.gz"
curl -fsSL -o /tmp/ckx-cabi/SHA384SUMS \
  "https://github.com/ckodex-labs/dagger-stack/releases/download/v${VER}/SHA384SUMS"
(cd /tmp/ckx-cabi && grep "  ckodex-cabi-${PLAT}-${VER}.tar.gz$" SHA384SUMS | shasum -a 384 -c -)
tar -xzf "/tmp/ckx-cabi/ckodex-cabi-${PLAT}-${VER}.tar.gz" -C /tmp/ckx-cabi
cp "/tmp/ckx-cabi/cabi-${PLAT}/${LIB}" "$HOME/.local/lib/ckodex-dagger/${DIR_PLAT}/"
rm -rf /tmp/ckx-cabi
```

---

## 2. Cryptographic Verification

Verify every feed index, release archive, and checksum manifest before installing or mirroring.

### 2.1 Verify `feed.json` with `ML-DSA-87` and `SHA384SUMS`

The static feed bundle includes `feed.json`, `feed.json.sig.json`, `trusted-root.json`, and `SHA384SUMS`. Verify a mirrored feed directory offline with `ckx-verify`:

```sh
cargo run --manifest-path ci/ckx-verify/Cargo.toml --locked -- feed-build --verify <feed-dir>
```

Note: CI signs the static feed manifest with an `ML-DSA-87` manifest bundle during deployment; the underlying `v1.0.1-rc.6` release assets carry durable offline SSH P-384 and `ML-DSA-87` signatures pinned to `keys/ckodex-release-allowed-signers` and `keys/ckodex-release-mldsa87.pub`.

### 2.2 Verify `SHA384SUMS` with SSH Allowed Signers

```sh
curl -fsSLO https://github.com/ckodex-labs/dagger-stack/releases/download/v1.0.1-rc.6/SHA384SUMS
curl -fsSLO https://github.com/ckodex-labs/dagger-stack/releases/download/v1.0.1-rc.6/SHA384SUMS.sig
ssh-keygen -Y verify \
  -f keys/ckodex-release-allowed-signers \
  -I ckodex-release@ckodex.io \
  -n file \
  -s SHA384SUMS.sig < SHA384SUMS
sha384sum -c SHA384SUMS
```

---

## 3. Air-Gap Static Mirror

The published feed (`_site/`) is a plain static directory with no server-side runtime.

1. Mirror the verified `_site/` tree onto internal media and verify `feed.json.sig` (`ML-DSA-87`) plus `SHA384SUMS.sig` across the transfer boundary.
2. Serve `_site/` from any internal static HTTPS (TLS 1.3) server, or point package managers at a local filesystem path:
   - Cargo: `index = "sparse+https://packages.internal/dagger-stack/cargo/"`
   - pip: `pip install --no-index --find-links /mirror/pypi/packages ckodex-dagger==1.0.1rc6`
   - NuGet: `dotnet add package Ckodex.Dagger --version 1.0.1-rc.6 --source /mirror/nuget/v3/index.json`
   - npm: `npm install /mirror/npm/ckodex-dagger-wasm-1.0.1-rc.6.tgz`
   - Native libraries (Go, Swift, Blood): set `DAGGER_LIB_PATH=/mirror/cabi/<platform>/libdagger.so.1` (or `.dylib` / `.dll`).

---

## 4. Live Dagger `v1.0.1` Session Contract

- **Rust `DaggerSession::connect`:** Launches the local `dagger session` CLI strictly offline (never downloads binaries). Session tokens and timeouts are injected directly into `libdagger-ffi` in memory without mutating process environment variables.
- **Session URI & token rules across all 8 SDKs:**
  - `DAGGER_SESSION_PORT` must parse strictly as an integer in `1..=65535` via `parseSessionPortUri` / `parse_session_port_uri` / `ParseSessionPortURI` / `SessionConfig.ParseSessionPortUri`, producing `http://127.0.0.1:<port>/query`.
  - `DAGGER_SESSION_TOKEN` must be non-empty. Empty, missing, or malformed port/token combinations fail closed immediately.
- **Crypto profile:** Always initialize native runtimes with `CryptoProfile::Cnsa2Strict` (`1`).

---

## 5. Copy-Paste Examples

### 5.1 Loading the Library (Zero-Config Bundled & Default Loaders)

Python (`open_bundled`):

```python
from libdagger_client import DAGGER_CRYPTO_CNSA2_STRICT, open_bundled

lib = open_bundled()
# Non-FIPS pre-release builds require require_fips_post=False; FIPS builds default to True.
lib.init(profile=DAGGER_CRYPTO_CNSA2_STRICT, require_fips_post=False)
```

C# (`OpenBundled`):

```csharp
using Ckodex.Dagger;

using var lib = DaggerLibrary.OpenBundled();
// Non-FIPS pre-release builds require requireFipsPost: false; FIPS builds default to true.
lib.Initialize(DaggerCryptoProfile.Cnsa2Strict, requireFipsPost: false);
```

WASM / Node (`loadBundled`):

```js
import { DaggerWasmKernel } from "@ckodex/dagger-wasm";

const kernel = await DaggerWasmKernel.loadBundled();
console.log(kernel.info());
```

Go (`OpenDefault`):

```go
package main

import (
    "log"
    dagger "github.com/ckodex-labs/dagger-stack/sdks/go-purego"
)

func main() {
    lib, err := dagger.OpenDefault()
    if err != nil {
        log.Fatal(err)
    }
    defer lib.Close()
}
```

Blood (`Library.open_env`):

```blood
let lib = Library.open_env()?
```

### 5.2 Cache Helpers (`CacheKeyBuilder`, `CacheMountSpec`, 9 Presets)

All 8 SDKs validate cache keys against `[a-zA-Z0-9._:-]` (`1..=128` bytes), reject relative or `..`-containing mount paths, and ship the same 9 presets: `cargo_registry_cache`, `cargo_git_cache`, `cargo_target_cache`, `go_mod_cache`, `go_build_cache`, `zig_global_cache`, `dotnet_nuget_cache`, `swift_pm_cache`, and `pip_cache`.

Rust (`mount_cache_spec` and `mount_rust_workspace_caches`):

```rust
use dagger_client::cache::{
    CacheKeyBuilder, CacheMountSpec, cargo_registry_cache, mount_cache_spec,
    mount_rust_workspace_caches,
};
use dagger_client::schema;

let key = CacheKeyBuilder::new("acme.ci", "rust-1.100", "aarch64-unknown-linux-gnu")
    .variant("cargo-target")
    .lock_digest("sha384-abc_123")
    .build()?;
let spec = CacheMountSpec::new(key, "/workspace/target", schema::CacheSharingMode::LOCKED);
spec.validate()?;

// Or mount a single preset or the full Rust workspace suite (registry, git, target):
let _reg = cargo_registry_cache("acme.ci", "rust-1.100", "aarch64-unknown-linux-gnu")?;
// container = mount_cache_spec(&query, container, &spec)?;
// container = mount_rust_workspace_caches(&query, container, "acme.ci", "rust-1.100", "aarch64-unknown-linux-gnu", "/workspace")?;
```

### 5.3 Structured `GraphQlExecError`

When a container execution fails, all 8 SDKs parse Dagger's `EXEC_ERROR` GraphQL extension into structured fields: `cmd`, `exit_code`, `stdout`, and `stderr`.

```rust
if let Some(exec_err) = err.exec_error() {
    eprintln!(
        "cmd={:?} exit_code={} stdout={} stderr={}",
        exec_err.cmd, exec_err.exit_code, exec_err.stdout, exec_err.stderr
    );
}
```

### 5.4 Async `eval_submit` + `poll_fd` / `wait_handle` + `drain_events`

`LIBDAGGER_1.2` (`0x00010200`) provides non-blocking evaluation without C-to-host reverse callbacks:

1. Submit the query with `dagger_eval_submit` (returns `request_id`).
2. Wait for readiness on `dagger_client_poll_fd()` (POSIX) or `dagger_client_wait_handle()` (Windows).
3. Drain completed events with `dagger_client_drain_events()` and free each payload with `dagger_bytes_free()` (handled automatically by SDK wrappers).

```rust
let request_id = client.eval_submit("{version}", None)?;
let fd = client.poll_fd()?;
let events = client.drain_events(16)?;
for ev in events {
    if ev.request_id == request_id {
        println!("status={} payload={}", ev.status, ev.payload);
    }
}
let _ = fd;
```

---

## 6. Further Reading

- [Polyglot SDKs Matrix](README.md)
- [Resilience & Memory Safety Contract](RESILIENCE-AND-MEMORY-SAFETY.md)
- [Offline Deterministic Release Packaging](RELEASE-PACKAGING.md)
- [`v1.0.1` GA Authorization Checklist](../security/GA-AUTHORIZATION-CHECKLIST.md)
