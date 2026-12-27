# ADR-0003: Universal C11 ABI (`libdagger.so.1`) in Rust & Zig

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Exporting Dagger's Go client via `go build -buildmode=c-shared` embeds a GC runtime, breaks multi-library coexistence (`Go #65050`), fails under `fork()`, and complicates `dlopen`/`musl` portability. Meanwhile, scattering TLS/SPIFFE/OIDC/SLSA verification across 8+ language SDKs fragments FIPS 140-3 certification scope.

## Decision

Standardize a single hardened C11 ABI (`specs/abi/dagger.h`, `specs/abi/libdagger.map` with `LIBDAGGER_1.0` symbol versioning, opaque handles, `struct_size` extensible options, and `dagger_client_poll_fd` event notification) implemented in Rust (`client-core/rust`) and mirrored in Zig (`client-core/zig`), paired with AOT `dagger-cabi-gen` reading `clientSchemaIntrospectionJson`.

## Update Note (`v1.0.0-rc.2`)

Extended additively by [ADR-0010](ADR-0010-leased-scope-client.md) to `LIBDAGGER_1.1` (`0x00010100`, 32 C11 exports, `specs/abi/libdagger.map`) while preserving 100% compatibility with the original 23 `LIBDAGGER_1.0` symbols.
