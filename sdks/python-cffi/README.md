# Python CFFI Binding (`sdks/python-cffi`)

- **Zone:** `Z3-sdks-services`
- **Purpose:** Optional thin user SDK proving universal `libdagger.so.1` C ABI consumption (including `asyncio` loop integration via `dagger_client_poll_fd()` and zero-copy `dagger_bytes_t` disposal via `dagger_bytes_free()`). Core platform and governance (`ci/ckx-verify`) remain strictly zero-Python.
- **Resilience & Memory Safety:** `_ManagedHandle` with `weakref.finalize`, `threading.Lock`, strong library retention, idempotent `close()`, `bytearray` secret scrubbing in `finally`, interior-NUL validation, `RetryPolicy` (`DAGGER_ERR_IO=12` only), `CircuitBreaker`, and `execute_graphql_resilient`.

## Test

```sh
python3 sdks/python-cffi/test_universal_cabi.py
```

See [docs/sdks/README.md](../../docs/sdks/README.md) and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md).
