# Go Purego Binding (`sdks/go-purego`)

- **Zone:** `Z3-sdks-services`
- **CGO Policy:** Built with `CGO_ENABLED=0` and `purego` dynamic FFI calling `libdagger.so.1`.
- **Async Integration:** Uses `dagger_client_poll_fd()` + `dagger_client_drain_events()` rather than C-to-Go reverse callbacks, avoiding `purego` callback limitations.
- **Resilience & Memory Safety:** `resilience.go` provides `RetryPolicy` (`StatusErrIO=12` only), `CircuitBreaker`, and `ExecuteGraphQLResilient` with `context.Context` cancellation; `dagger.go` enforces `runtime.KeepAlive`, `sync.RWMutex` idempotent swap-to-0 `Close()`, `defer` frees, and `clear(buf)` secret scrubbing.
- **Safety:** Automated CI tests verify struct field layout alignment against `specs/abi/dagger.h` and `TestWithoutCancelLintRule`.

## Test

```sh
cd sdks/go-purego && GOPROXY=off CGO_ENABLED=0 GOWORK=off go test -v ./...
```

See [docs/sdks/README.md](../../docs/sdks/README.md) and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md).
