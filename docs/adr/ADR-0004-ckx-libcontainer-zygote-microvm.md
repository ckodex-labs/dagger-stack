# ADR-0004: `ckx-container` + Resident `ckx-zygote` Inside Kata MicroVMs

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Dagger 1.0 replaced `runc` with `crun`, but still spawns an external CLI process per `withExec`, suffers `EBUSY` rootfs unmount leaks (`#15038`), exposes C/TOCTOU symlink-race surfaces (`CVE-2025-31133`, `CVE-2026-47766`, `CVE-2026-88264`), triggers LGPL-2.1 relinking under static `libcrun` linking, and still requires `--privileged`.

## Decision

1. Consume the canonical pure-Rust (`#![forbid(unsafe_code)]`, Apache-2.0) [`ckodex-libcontainer`](https://github.com/ckodex-labs/ckodex-libcontainer) repository (`../ckodex-libcontainer/crates/ckx-container`) rather than duplicating OCI runtime primitives in `dagger-stack`. `ckodex-libcontainer` provides `ckx-oci` (backed by vendored `ckx-oci-container`/`ckx-cgroups` (Youki v0.8.0), `openat2`/`pathrs`, `PR_SET_MDWE`, `CKXBPF03` seccomp), `ckx-dagger-shim` (dual-mounted at both `/usr/bin/crun` for Dagger `v1.0.0-beta.32` and `/usr/local/bin/runc` for `v0.21.9`, enforcing `NoNewPrivs=1`, `CapEff=0`, `CapBnd=0`, and fail-closed escalation denial including default-mount Dagger-in-Dagger rejection unless `disableDaggerInDagger: true`), and out-of-band `ckx-runner signerd` (`ML-DSA-87` leases and `SHA-384` RFC 9162 `FlightRecorder` receipts).
2. Wire `runtime/rust/ckx-zygote` as the Dagger-stack Zone Z1 UDS adapter directly depending on `ckx-container::oci`, exposing framed `CKXZ` v1 lifecycle RPCs, SHA-384-keyed hardened spec caching, and `MNT_DETACH` teardown accounting without duplicating container runtime logic.
3. Confine every Dagger Engine inside a Kata Containers (Cloud Hypervisor) KVM microVM (`kata-clh`) to satisfy NIST SP 800-53 `SC-39` process isolation.
