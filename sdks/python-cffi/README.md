# Python CFFI Binding (`sdks/python-cffi`)

- **Zone:** `Z3-sdks-services`
- **Purpose:** Optional thin user SDK proving universal `libdagger.so.1` C ABI consumption (including `asyncio` loop integration via `dagger_client_poll_fd()` and zero-copy `dagger_bytes_t` disposal via `dagger_bytes_free()`). Core platform and governance (`ci/ckx-verify`) remain strictly zero-Python.
- **Resilience & Memory Safety:** `_ManagedHandle` with `weakref.finalize`, `threading.Lock`, strong library retention, idempotent `close()`, `bytearray` secret scrubbing in `finally`, interior-NUL validation, `RetryPolicy` (`DAGGER_ERR_IO=12` only), `CircuitBreaker`, and `execute_graphql_resilient`.

## Install (`1.0.1rc5`)

Wheels bundle the native `libdagger` shared library so `open_bundled()` works zero-config:

```sh
pip install --extra-index-url https://ckodex-labs.github.io/dagger-stack/pypi/simple/ ckodex-dagger==1.0.1rc5
```

Note the PEP 440 version string: `1.0.1rc5` (matches Git tag `v1.0.1-rc.5`).

## Key Features (`libdagger_client.py`)

- `open_bundled()` zero-config native library loader.
- `SessionConfig` and strict `parse_session_port_uri` (`1..=65535` -> `http://127.0.0.1:<port>/query`).
- `CacheKeyBuilder`, `CacheMountSpec`, and 9 standard cache presets.
- Structured `GraphQlExecError` (`cmd`, `exit_code`, `stdout`, `stderr`) parsing.
- Non-blocking `eval_submit` + `poll_fd()` + `drain_events()`.
- `DaggerScope` (`I1`-`I12`), `RetryPolicy`, `CircuitBreaker`, and `execute_graphql_resilient`.

## Quick Usage

```python
from libdagger_client import CryptoProfile, DaggerRuntime, open_bundled

lib = open_bundled()
DaggerRuntime(lib).init(CryptoProfile.CNSA2_STRICT)
```

## Test

```sh
python3 sdks/python-cffi/test_universal_cabi.py
```

See [USING-THE-SDKS.md](../../docs/sdks/USING-THE-SDKS.md), [docs/sdks/README.md](../../docs/sdks/README.md), and [RESILIENCE-AND-MEMORY-SAFETY.md](../../docs/sdks/RESILIENCE-AND-MEMORY-SAFETY.md).
