# SDK Resilience and Memory-Safety Engineering Contract

This document specifies the normative resilience, fail-closed retry classification, circuit-breaker FSM, and FFI memory-safety contract enforced across all eight SDKs in `sdks/` and both Zone `Z2` backends (`client-core/rust/libdagger-ffi` and `client-core/zig/libdagger-zig`). Static conformance is verified by `ckx-verify sdk-audit` ([sdk_assurance.rs](../../ci/ckx-verify/src/sdk_assurance.rs)).

---

## 1. Bounded `RetryPolicy` Contract

Retries are bounded, deterministic, cancellation-aware, and **fail-closed on every security, policy, scope, or caller error**.

### Parameters

| Field | Contract |
| :--- | :--- |
| `max_attempts` | Hard upper bound including the initial attempt (`>= 1`). Zero unbounded retry loops. |
| `base_delay` | Initial backoff delay between attempt `1` and attempt `2`. |
| `max_delay` | Ceiling clamping exponential growth (`min(base_delay * 2^(attempt - 1), max_delay)`). |
| `jitter_percent` | Deterministic hash/LCG jitter applied within `[0, jitter_percent]` of the computed delay (zero external RNG dependencies, reproducible under conformance tests). |
| Cancellation | Checked **before** the initial call and **between** every retry sleep via `CancelToken` (Rust/Zig/Swift/Python), `context.Context` (Go), `CancellationToken` (C#), or `AbortSignal` (WASM/JS). |

### Fail-Closed Retry Classification

Across all native SDKs binding `LIBDAGGER_1.2`, **only `DAGGER_ERR_IO` (12)** is retryable:

| Status Range | Examples | Retryable | Rationale |
| :--- | :--- | :--- | :--- |
| `12` | `DAGGER_ERR_IO` | **Yes** (within `max_attempts`) | Transient socket reset, EOF, or temporary I/O interruption |
| `1–3` | `ERR_INVALID_ARG`, `ERR_STRUCT_SIZE`, `ERR_UNKNOWN_FLAGS` | No | Caller contract defect; retrying cannot succeed |
| `4–5` | `ERR_FIPS_POST_FAILED`, `ERR_CRYPTO_POLICY_VIOLATION` | No | Hard cryptographic invariant failure |
| `6–7` | `ERR_SECRET_TOO_LARGE`, `ERR_SECRET_URI_INVALID` | No | Input boundary violation (`> 128000` B or disallowed scheme) |
| `8–10` | `ERR_SPIFFE_UNAVAILABLE`, `ERR_OIDC_FORBIDDEN`, `ERR_SLSA_UNVERIFIED` | No | Identity, trust, or supply-chain verification failure |
| `11` | `ERR_CANCELLED` | No | Explicit cancellation request |
| `13` | `ERR_INTERNAL` | No | Internal fault or caught FFI panic |
| `14–17` | `ERR_SCOPE_DRAINING`, `ERR_SCOPE_BUDGET_EXHAUSTED`, `ERR_SCOPE_QUARANTINED`, `ERR_SCOPE_AUTHORITY_VIOLATION` | No | Leased Scope invariants `I1`–`I4` and `I9` |

For the HTTP-facing WASM/JS adapter (`sdks/wasm-browser/web/dagger-wasm.mjs`), `executeWithResilience(...)` strictly rejects retries on HTTP `400`, `401`, `403`, and any security policy denial.

---

## 2. `CircuitBreaker` State Machine

All eight SDKs implement a thread-safe (or single-threaded JS event-loop) three-state breaker preventing cascading retries against an unhealthy engine or gateway.

```mermaid
stateDiagram-v2
    [*] --> Closed
    Closed --> Open : consecutive retryable failures >= failure_threshold
    Open --> HalfOpen : open_cooldown elapsed
    HalfOpen --> Closed : probe call succeeds
    HalfOpen --> Open : probe call fails
    Open --> Open : fast-fail while cooldown active
```

### Invariants

1. **Non-retryable security errors do not suppress fail-closed errors.** Security/FIPS/SLSA/scope/cancel statuses propagate immediately without masking root cause.
2. **Thread safety without panic propagation.** Rust uses `std::sync::Mutex` with zero `.unwrap()`; Go uses `sync.Mutex`; Swift uses `NSLock` with `Sendable` configuration; C# uses lock-guarded state; Python uses `threading.Lock`; Blood uses explicit value-state transitions inside `linear struct` handles with `cabi_shim.c` mutex protection.
3. **Bounded cooldown.** While `Open` and `now - opened_at < open_cooldown`, calls fail fast without touching the transport or C ABI handle.

---

## 3. Language-by-Language FFI Memory-Safety Matrix

Every SDK honors the ownership rule in [dagger.h](../../specs/abi/dagger.h): **host code never calls `free()` on library-allocated memory.** All buffers and error handles are released via `dagger_bytes_free`, `dagger_error_free`, `dagger_handle_release`, `dagger_query_builder_free`, `dagger_cancel_token_free`, `dagger_scope_free`, or `dagger_client_close`.

| Layer / SDK | Pointer & Slice Validation | Lifetime & Use-After-Free Prevention | Double-Free Prevention | Error / Panic Containment | Secret Scrubbing |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`client-core/rust/libdagger-ffi`** | `safe_slice(ptr, len)` returns `Ok(&[])` when `len == 0` (even if `ptr` is null) and `Err(DAGGER_ERR_INVALID_ARG)` when `len > 0 && ptr.is_null()`; `!ptr.is_null() && ptr.is_aligned()` before every struct deref; `struct_size` and `flags != 0` enforced | Opaque handle pointers validated non-null before use | `dagger_bytes_free` zeroes `{ data: null, len: 0 }`; all `*_free`/`*_close`/`*_release` no-op on null | `std::panic::catch_unwind` wraps every `extern "C"` entrypoint, converting panics to `DAGGER_ERR_INTERNAL` | `Zeroizing<Vec<u8>>` for secret plaintext; `DAGGER_SECRET_MAX_BYTES = 128000` enforced |
| **`client-core/zig/libdagger-zig`** | Null pointer guards, `struct_size` check, `flags != 0` check on all options structs | `errdefer` releases partial allocations on every error path | `dagger_bytes_free` resets `{ .data = null, .len = 0 }`; null-safe disposal | Typed `dagger_status_t` returns; zero leaks verified with `std.testing.allocator` | `std.crypto.secureZero` on secret buffers |
| **Rust (`sdks/rust/dagger-client`)** | Guards `from_raw_parts` against null/zero-len; interior NUL rejected via `CString::new` | `OwnedBytes` RAII drop guard frees C-allocated buffers on early return or panic; `#[must_use]` on handle types/builders | `Drop` invokes C free once per owning struct | `catch_unwind` wraps `extern "C"` callbacks in `eval_async` | Zero copy retained after FFI call; delegated to `libdagger-ffi` |
| **Zig (`sdks/zig`)** | Checked option lengths and `struct_size` initialization | `errdefer` on every allocation | Idempotent `deinit`/`close` sets pointers to `null` after freeing | Explicit Zig error union propagation | `std.crypto.secureZero` on secret buffers |
| **Go (`sdks/go-purego`)** | Interior NUL and oversized secret checks before crossing `purego`; `LP64` layout parity tests | `runtime.KeepAlive(...)` after every `purego` call referencing Go pointers, slices, or C-strings | `sync.Mutex` / `sync/atomic` CAS swaps handle pointer to `0` before C free; use-after-close returns error | `defer` guarantees `dagger_bytes_free` and `dagger_error_free` on all paths (including `DrainEvents` partial failure) | `clear(buf)` zeroes secret plaintext copies after `SetSecret` |
| **Swift 6 (`sdks/swift`)** | `byte` / `Bool` ABI checks; interior NUL & oversized secret rejection | Every wrapper (`DaggerClient`, `QueryBuilder`, `CancelToken`, `SecretHandle`, `DaggerScope`) retains a strong reference to `DaggerLibrary` so `dlclose` cannot fire while handles live | `NSLock` guards `OpaquePointer?`; idempotent `close()` + `deinit` clears pointer to `nil`; use-after-close throws `DaggerError.abiError(code: 1, message: "handle closed")` | `defer` frees `dagger_bytes_t` and `dagger_error_t` on both success and throw paths | Delegated to Zone `Z2`; sensitive temporaries scoped tightly |
| **C# (`sdks/csharp`)** | Interior NUL rejection in `Utf8NativeString`; `byte` booleans match C11 `bool` byte-for-byte | `SafeHandle` subclasses + `DangerousAddRef`/`DangerousRelease` in `try/finally` around every native invocation | `Interlocked.Exchange(ref _disposed, 1)` + idempotent `Dispose()`; `ObjectDisposedException.ThrowIf` on use-after-dispose | `try/finally` guarantees `dagger_bytes_free` and `dagger_error_free` | `CryptographicOperations.ZeroMemory` scrubs temporary UTF-8 secret byte arrays in `finally` |
| **Python (`sdks/python-cffi`)** | `ctypes` struct size checks; interior NUL & oversized secret validation | `weakref.finalize` + strong reference to loaded shared library prevents premature unload / UAF during interpreter shutdown | `threading.Lock` + idempotent `close()` clears handle pointer before freeing; use-after-close raises error | `try/finally` guarantees `dagger_bytes_free` and `dagger_error_free` | Mutable `bytearray` secret buffers scrubbed in `finally` |
| **WASM (`sdks/wasm-browser`)** | `MAX_WASM_INPUT_BYTES = 2 * 1024 * 1024` (2 MiB) and `MAX_JSON_DEPTH = 64` enforced on every exported JSON entrypoint | Memory view refreshed after each `wasm_alloc` in case WASM linear memory grows | `wasm_dealloc` paired strictly in nested `try/finally` blocks | Kernel crate is `#![forbid(unsafe_code)]`; `MAX_RESPONSE_BYTES` enforced in JS host | No secret custody in browser; `DAGGER_SESSION_TOKEN` stays server-side |
| **Blood (`sdks/blood`)** | Zero `std.Unsafe` in Blood source; `cabi_shim.c` enforces 35 `blood_dagger_*` exports, generation-tagged handle tables, and `D-02` cross-library affinity | `linear struct` handles prevent leaks and use-after-close at compile time; deferred `dlclose`/`FreeLibrary` waits for live handles and active calls | Linear consumption moves handles once; `cabi_shim.c` rejects stale generations | Typed `DaggerError` preserving receipt JSON; mutex released before blocking calls | `std.mem.volatile_zero` in Blood plus `dagger_secure_zero` in `cabi_shim.c` |

---

## 4. Adversarial Conformance Coverage

Each SDK test suite exercises the following negative/adversarial scenarios against both `rust-ffi` and `zig-cabi` (or linear memory for WASM):

- Double-`close()` / double-`Dispose()` / double-`dagger_bytes_free()` idempotency.
- Use-after-close fail-closed rejection (never dereferencing freed pointers).
- Concurrent `close()` and in-flight calls (Go `purego`, C#, Rust, Swift).
- Null input pointers, misaligned struct pointers, zero-length slices with null pointers, wrong `struct_size`, and non-zero `flags`.
- Oversized secret rejection (`> 128000` bytes) and interior NUL byte rejection.
- Python `gc.collect()` finalizer safety.
- WASM oversized input (`> 2 MiB`) and deep JSON nesting (`> 64` levels) rejection.
- Retry exhaustion on `DAGGER_ERR_IO`, immediate fail-closed abort on security/FIPS/SLSA/scope/cancelled statuses, `CircuitBreaker` `Closed -> Open -> HalfOpen -> Closed` transitions, and mid-retry cancellation.
