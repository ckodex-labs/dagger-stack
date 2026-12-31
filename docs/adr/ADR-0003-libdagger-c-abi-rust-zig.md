# ADR-0003: Universal C11 ABI (`libdagger.so.1`) in Rust & Zig

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Exporting Dagger's Go client via `go build -buildmode=c-shared` embeds a GC runtime, breaks multi-library coexistence (`Go #65050`), fails under `fork()`, and complicates `dlopen`/`musl` portability. Meanwhile, scattering TLS/SPIFFE/OIDC/SLSA verification across 8+ language SDKs fragments FIPS 140-3 certification scope.

## Decision

Standardize a single hardened C11 ABI (`specs/abi/dagger.h`, `specs/abi/libdagger.map` with `LIBDAGGER_1.0` symbol versioning, opaque handles, `struct_size` extensible options, and `dagger_client_poll_fd` event notification) implemented in Rust (`client-core/rust`) and mirrored in Zig (`client-core/zig`), paired with AOT `dagger-cabi-gen` reading `clientSchemaIntrospectionJson`.

## Update Note (`v1.0.0-rc.2`)

Extended additively by [ADR-0010](ADR-0010-leased-scope-client.md) to `LIBDAGGER_1.1` (`0x00010100`, 32 C11 exports, `specs/abi/libdagger.map`) while preserving 100% compatibility with the original 23 `LIBDAGGER_1.0` symbols.

## Update Note (`LIBDAGGER_1.2`)

Extended additively per owner decisions D1(a), D2(a), and D3(a) to `LIBDAGGER_1.2` (`0x00010200`, 34 C11 exports):
- `dagger_eval_submit` — non-blocking asynchronous GraphQL submission delivering both success and failure outcomes through the event queue (`dagger_eval_async` retains its synchronous `LIBDAGGER_1.0` contract).
- `dagger_client_wait_handle` — native waitable manual-reset Win32 Event `HANDLE` on Windows (`NULL` on POSIX); borrowed lifetime valid only while client remains open (`D-09`).
- Extensible `struct_size` validation across all 7 option structs (`InitOptions=32`, `ClientOptions=56`, `SecretOptions=48`, `VerifyOptions=48`, `ScopeOptions=120`, `ScopeDeriveOptions=88`, `ScopeShutdownOptions=64` on 64-bit LP64; `sizeof(v1_struct) <= struct_size <= 4096` with Lean proving exact `tailBytes.length == structSize - ffiMinStructSize s` and zero-tail bytes, while SMT models the zero-tail predicate abstractly via a Boolean flag `tail_zero`), proved in `DaggerParity.Spec.admitOptionsStructSize` / `DaggerParity.Proofs` and mirrored in `specs/formal/smt/dagger_parity.smt2`.
- Release/live-POST vs debug optional-POST `dagger_init` semantics modeled explicitly via `isReleaseBuild`, `requireLivePost`, and `postExplicitFailure` in `DaggerParity.Spec.admitFfiInit` and `specs/formal/smt/dagger_parity.smt2`. The Lean/SMT proofs establish abstract admission predicates over the 7 LP64 option sizes, Lean's exact tail-byte length/zero check (SMT's abstract `tail_zero` flag), 4,096 max, and build-mode POST policy — not C/Rust/Zig memory safety.
