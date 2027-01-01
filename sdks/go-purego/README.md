# Go Purego Binding (`sdks/go-purego`)

- **Zone:** `Z3-sdks-services`
- **CGO Policy:** Built with `CGO_ENABLED=0` and `purego` dynamic FFI calling `libdagger.so.1` (or `liblibdagger_ffi` / `libdagger_zig`).
- **Async Integration:** Uses `dagger_eval_submit`, `dagger_client_poll_fd()`, and `dagger_client_drain_events()` rather than C-to-Go reverse callbacks.
- **Safety:** Automated CI tests verify struct layout alignment against `specs/abi/dagger.h` and `TestWithoutCancelLintRule`.

## Install (`1.0.1-rc.5`)

```sh
go get github.com/ckodex-labs/dagger-stack/sdks/go-purego@v1.0.1-rc.5
```

Use `OpenDefault()` to locate the installed native library automatically, or set `DAGGER_LIB_PATH` to point to a specific `ckodex-cabi-<platform>-1.0.1-rc.5` shared library.

## Key Modules

- `dagger.go` - Dynamic loader (`OpenDefault`), `Client`, `QueryBuilder`, `runtime.KeepAlive`, `sync.RWMutex` idempotent `Close()`, `defer` frees, and `clear(buf)` secret scrubbing.
- `session.go` - `SessionConfig`, `DefaultSessionConfig`, and strict `ParseSessionPortURI`.
- `cache.go` - `CacheSharingMode`, `CacheMountSpec`, validation helpers, and 9 presets.
- `graphql_errors.go` - Structured `GraphQlExecError` parsing for Dagger `EXEC_ERROR` payloads.
- `scope.go` & `scope_observability.go` - Leased Scope `I1`-`I12` (`CabiScope` + `Scope`).
- `resilience.go` - `RetryPolicy` (`StatusErrIO=12` only), `CircuitBreaker`, and `ExecuteGraphQLResilient`.

## Quick Usage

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

    uri, err := dagger.ParseSessionPortURI("8080")
    if err != nil {
        log.Fatal(err)
    }
    _ = uri
}
```

## Test

```sh
cd sdks/go-purego && GOPROXY=off CGO_ENABLED=0 GOWORK=off go test -v ./...
```

See [USING-THE-SDKS.md](../../docs/sdks/USING-THE-SDKS.md), [docs/sdks/README.md](../../docs/sdks/README.md), and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md).
