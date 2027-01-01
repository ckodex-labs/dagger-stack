"""Zone Z3: Universal Python C ABI consumer (`libdagger.so.1` / `.dylib`).

Zero cryptographic logic in Python; delegates all FIPS 140-3 / CNSA 2.0,
secret scrubbing, GraphQL query building, poll_fd async event draining,
and offline SLSA L3 verification to the loaded `LIBDAGGER_1.0` shared library
(either Rust `liblibdagger_ffi` or Zig `libdagger_zig`).
"""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
from enum import Enum
import json
import os
import platform
import sys
import threading
import time
from typing import Callable, Iterator
import weakref
from ctypes import (
    CFUNCTYPE,
    POINTER,
    Structure,
    byref,
    c_bool,
    c_char_p,
    c_int,
    c_size_t,
    c_uint8,
    c_uint32,
    c_uint64,
    c_void_p,
    sizeof,
)
from pathlib import Path

DAGGER_OK = 0
DAGGER_ERR_INVALID_ARG = 1
DAGGER_ERR_STRUCT_SIZE = 2
DAGGER_ERR_UNKNOWN_FLAGS = 3
DAGGER_ERR_FIPS_POST_FAILED = 4
DAGGER_ERR_CRYPTO_POLICY_VIOLATION = 5
DAGGER_ERR_SECRET_TOO_LARGE = 6
DAGGER_ERR_SECRET_URI_INVALID = 7
DAGGER_ERR_SLSA_UNVERIFIED = 10
DAGGER_ERR_CANCELLED = 11
DAGGER_ERR_IO = 12
DAGGER_ERR_INTERNAL = 13
DAGGER_ERR_SCOPE_DRAINING = 14
DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED = 15
DAGGER_ERR_SCOPE_QUARANTINED = 16
DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION = 17

DAGGER_SCOPE_PHASE_SERVING = 4
DAGGER_SCOPE_PHASE_CLOSED = 6
DAGGER_CANCEL_CAUSE_NONE = 0
DAGGER_CANCEL_CAUSE_DEADLINE = 1
DAGGER_CANCEL_CAUSE_QUARANTINE = 7
DAGGER_CANCEL_LEVEL_SOFT = 1
DAGGER_CANCEL_LEVEL_HARD = 2
DAGGER_POOL_ISOLATED_PR_RO = 0
DAGGER_POOL_PROTECTED_RW = 1

DAGGER_CRYPTO_CNSA2_STRICT = 1
DAGGER_CRYPTO_CNSA2_TRANSITIONAL_X509 = 2
DAGGER_SECRET_MAX_BYTES = 128000


class DaggerBytes(Structure):
    _fields_ = [("data", POINTER(c_uint8)), ("len", c_size_t)]

    def to_bytes(self) -> bytes:
        if not self.data or self.len == 0:
            return b""
        return ctypes.string_at(self.data, self.len)


class DaggerFipsInfo(Structure):
    _fields_ = [
        ("fips_version", c_uint32),
        ("post_verified", c_bool),
        ("active_profile", c_int),
        ("module_name", c_char_p),
    ]


class DaggerInitOptions(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("flags", c_uint64),
        ("crypto_profile", c_int),
        ("require_fips_post", c_bool),
        ("simulate_post_failure", c_bool),
        ("trusted_root_path", c_char_p),
    ]


class DaggerClientOptions(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("flags", c_uint64),
        ("engine_uri", c_char_p),
        ("spiffe_socket_path", c_char_p),
        ("ca_pem_path", c_char_p),
        ("oidc_jwks_path", c_char_p),
        ("allow_private_network_issuer", c_bool),
    ]


class DaggerSecretOptions(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("flags", c_uint64),
        ("provider_uri", c_char_p),
        ("cache_key", c_char_p),
        ("plaintext", POINTER(c_uint8)),
        ("plaintext_len", c_size_t),
    ]


class DaggerVerifyOptions(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("flags", c_uint64),
        ("artifact_digest_ref", c_char_p),
        ("bundle_path", c_char_p),
        ("trusted_root_path", c_char_p),
        ("require_offline", c_bool),
    ]


class DaggerEvent(Structure):
    _fields_ = [
        ("request_id", c_uint64),
        ("status", c_int),
        ("payload", DaggerBytes),
    ]


class DaggerScopeOptions(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("flags", c_uint64),
        ("lease_id", c_char_p),
        ("scope_urn", c_char_p),
        ("capability_lock_sha384", c_char_p),
        ("policy_bundle_sha384", c_char_p),
        ("reset_evidence_json", c_char_p),
        ("deadline_ms", c_uint64),
        ("evidence_deadline_ms", c_uint64),
        ("heartbeat_interval_ms", c_uint64),
        ("budget_wall_ms", c_uint64),
        ("budget_output_bytes", c_uint64),
        ("budget_steps", c_uint32),
        ("budget_checkpoints", c_uint32),
        ("budget_branches", c_uint32),
        ("allowed_pool", c_int),
        ("last_shutdown_cause", c_int),
        ("allow_network", c_bool),
    ]


class DaggerScopeDeriveOptions(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("flags", c_uint64),
        ("child_lease_id", c_char_p),
        ("child_scope_urn", c_char_p),
        ("deadline_ms", c_uint64),
        ("evidence_deadline_ms", c_uint64),
        ("budget_wall_ms", c_uint64),
        ("budget_output_bytes", c_uint64),
        ("budget_steps", c_uint32),
        ("budget_checkpoints", c_uint32),
        ("budget_branches", c_uint32),
        ("allowed_pool", c_int),
        ("allow_network", c_bool),
    ]


class DaggerScopeShutdownOptions(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("flags", c_uint64),
        ("shutdown_deadline_ms", c_uint64),
        ("settle_ms", c_uint64),
        ("cancel_ms", c_uint64),
        ("abort_ms", c_uint64),
        ("finalize_ms", c_uint64),
        ("release_ms", c_uint64),
    ]


class DaggerScopeStatus(Structure):
    _fields_ = [
        ("phase", c_int),
        ("first_cause", c_int),
        ("effective_cause", c_int),
        ("cancel_level", c_int),
        ("deadline_remaining_ms", c_uint64),
        ("budget_wall_ms_remaining", c_uint64),
        ("budget_output_bytes_remaining", c_uint64),
        ("budget_steps_remaining", c_uint32),
        ("heartbeat_missed", c_uint32),
        ("open_children", c_uint32),
        ("cancelled", c_bool),
    ]


EVAL_COMPLETE_CB = CFUNCTYPE(None, c_void_p, c_int, DaggerBytes, c_void_p)
LOG_CB = CFUNCTYPE(None, c_void_p, POINTER(c_uint8), c_size_t)


class DaggerAbiError(RuntimeError):
    def __init__(self, status: int, message: str, receipt_json: str | None = None) -> None:
        super().__init__(f"Dagger ABI error {status}: {message}")
        self.status = status
        self.message = message
        self.receipt_json = receipt_json


def _encode_c_str(value: str, field: str) -> bytes:
    if "\x00" in value:
        raise ValueError(f"interior NUL byte rejected before FFI in '{field}'")
    return value.encode("utf-8")


def _encode_opt_c_str(value: str | None, field: str) -> bytes | None:
    if value is None:
        return None
    return _encode_c_str(value, field)


def _scrub_bytearray(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def _validate_cache_segment(value: str, field: str) -> str:
    if "\x00" in value:
        raise ValueError(f"interior NUL byte rejected in cache {field}")
    trimmed = value.strip()
    if not trimmed:
        raise ValueError(f"cache {field} must not be empty")
    if any(ch.isspace() or ch in (":", "/", "\\") for ch in trimmed):
        raise ValueError(f"cache {field} must not contain whitespace, ':', '/', or '\\': {trimmed!r}")
    return trimmed


@dataclass(frozen=True)
class GraphQLErrorLocation:
    line: int
    column: int


@dataclass(frozen=True)
class GraphQLExecError:
    message: str
    locations: tuple[GraphQLErrorLocation, ...] = ()
    path: tuple[str | int, ...] = ()
    extensions: dict[str, object] | None = None


@dataclass(frozen=True)
class GraphQLErrorMessage:
    message: str
    locations: tuple[GraphQLErrorLocation, ...] = ()
    path: tuple[str | int, ...] = ()
    extensions: dict[str, object] | None = None


class DaggerGraphQLError(RuntimeError):
    """Raised when a GraphQL response payload contains one or more errors."""

    def __init__(self, errors: list[GraphQLExecError] | tuple[GraphQLExecError, ...]) -> None:
        self.errors = tuple(errors)
        joined = "; ".join(err.message for err in self.errors) if self.errors else "unknown GraphQL error"
        super().__init__(f"Dagger GraphQL error: {joined}")


def parse_graphql_errors(payload: bytes | str | dict[str, object]) -> list[GraphQLExecError]:
    """Parse RFC-compliant GraphQL `errors` entries from a JSON string, bytes, or dict."""
    if isinstance(payload, (bytes, bytearray)):
        try:
            decoded = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"invalid GraphQL JSON payload: {exc}") from exc
    elif isinstance(payload, str):
        try:
            decoded = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid GraphQL JSON payload: {exc}") from exc
    elif isinstance(payload, dict):
        decoded = payload
    else:
        raise ValueError(f"unsupported GraphQL payload type: {type(payload).__name__}")

    if not isinstance(decoded, dict):
        raise ValueError("GraphQL payload must be a JSON object")

    raw_errors = decoded.get("errors")
    if raw_errors is None:
        return []
    if not isinstance(raw_errors, list):
        raise ValueError("GraphQL 'errors' field must be a list")

    parsed: list[GraphQLExecError] = []
    for entry in raw_errors:
        if not isinstance(entry, dict):
            raise ValueError("GraphQL error entry must be an object")
        msg = entry.get("message")
        if not isinstance(msg, str) or not msg:
            raise ValueError("GraphQL error entry must contain a non-empty string 'message'")

        locations: list[GraphQLErrorLocation] = []
        raw_locs = entry.get("locations")
        if raw_locs is not None:
            if not isinstance(raw_locs, list):
                raise ValueError("GraphQL error 'locations' must be a list")
            for loc in raw_locs:
                if (
                    isinstance(loc, dict)
                    and isinstance(loc.get("line"), int)
                    and not isinstance(loc.get("line"), bool)
                    and isinstance(loc.get("column"), int)
                    and not isinstance(loc.get("column"), bool)
                ):
                    locations.append(GraphQLErrorLocation(line=loc["line"], column=loc["column"]))
                else:
                    raise ValueError("GraphQL error location must contain integer 'line' and 'column'")

        path_items: list[str | int] = []
        raw_path = entry.get("path")
        if raw_path is not None:
            if not isinstance(raw_path, list):
                raise ValueError("GraphQL error 'path' must be a list")
            for seg in raw_path:
                if isinstance(seg, str) or (isinstance(seg, int) and not isinstance(seg, bool)):
                    path_items.append(seg)
                else:
                    raise ValueError("GraphQL error 'path' entries must be strings or integers")

        raw_ext = entry.get("extensions")
        extensions: dict[str, object] | None = None
        if raw_ext is not None:
            if not isinstance(raw_ext, dict):
                raise ValueError("GraphQL error 'extensions' must be an object")
            extensions = dict(raw_ext)

        parsed.append(
            GraphQLExecError(
                message=msg,
                locations=tuple(locations),
                path=tuple(path_items),
                extensions=extensions,
            )
        )
    return parsed


def parse_session_port_uri(raw: str) -> str:
    """Parse a DAGGER_SESSION_PORT string (1..=65535) into a loopback HTTP session URI."""
    if not isinstance(raw, str) or "\x00" in raw:
        raise ValueError("invalid DAGGER_SESSION_PORT: expected integer 1..=65535")
    trimmed = raw.strip()
    if not trimmed or not trimmed.isascii() or not trimmed.isdigit():
        raise ValueError(f"invalid DAGGER_SESSION_PORT '{trimmed}': expected integer 1..=65535")
    port = int(trimmed, 10)
    if port < 1 or port > 65535:
        raise ValueError(f"invalid DAGGER_SESSION_PORT '{port}': port must be in 1..=65535")
    return f"http://127.0.0.1:{port}/query"


@dataclass(frozen=True)
class SessionConfig:
    """Configuration for local loopback Dagger sessions (strictly offline)."""

    workdir_path: str | None = None
    config_path: str | None = None
    load_workspace_modules: bool = False
    cli_path: str | None = None
    connect_timeout_s: float = 30.0
    execute_timeout_s: float | None = None

    def __post_init__(self) -> None:
        if self.connect_timeout_s <= 0:
            raise ValueError("connect_timeout_s must be > 0")
        if self.execute_timeout_s is not None and self.execute_timeout_s <= 0:
            raise ValueError("execute_timeout_s must be > 0 when set")


class CacheSharingMode(str, Enum):
    SHARED = "SHARED"
    PRIVATE = "PRIVATE"
    LOCKED = "LOCKED"


def build_cache_key(
    name: str,
    namespace: str | None = None,
    version: str | None = None,
) -> str:
    """Build a deterministic cache volume key with strict segment validation."""
    clean_name = _validate_cache_segment(name, "name")
    parts = ["ckx-cache"]
    if namespace is not None:
        parts.append(_validate_cache_segment(namespace, "namespace"))
    parts.append(clean_name)
    if version is not None:
        parts.append(_validate_cache_segment(version, "version"))
    return ":".join(parts)


@dataclass(frozen=True)
class CacheMountSpec:
    name: str
    path: str
    sharing: CacheSharingMode = CacheSharingMode.LOCKED
    namespace: str | None = None
    version: str | None = None

    def __post_init__(self) -> None:
        _validate_cache_segment(self.name, "name")
        if self.namespace is not None:
            _validate_cache_segment(self.namespace, "namespace")
        if self.version is not None:
            _validate_cache_segment(self.version, "version")
        if "\x00" in self.path:
            raise ValueError("interior NUL byte rejected in cache path")
        if not self.path or not self.path.startswith("/"):
            raise ValueError(f"cache mount path must be absolute: {self.path!r}")
        if ".." in self.path.split("/"):
            raise ValueError(f"cache mount path must not contain '..' traversal: {self.path!r}")
        if not isinstance(self.sharing, CacheSharingMode):
            raise ValueError(f"invalid cache sharing mode: {self.sharing!r}")

    def key(self) -> str:
        return build_cache_key(self.name, namespace=self.namespace, version=self.version)


def cargo_registry_cache(namespace: str | None = None, version: str | None = None) -> CacheMountSpec:
    return CacheMountSpec(
        name="cargo-registry",
        path="/root/.cargo/registry",
        sharing=CacheSharingMode.LOCKED,
        namespace=namespace,
        version=version,
    )


def cargo_git_cache(namespace: str | None = None, version: str | None = None) -> CacheMountSpec:
    return CacheMountSpec(
        name="cargo-git",
        path="/root/.cargo/git",
        sharing=CacheSharingMode.LOCKED,
        namespace=namespace,
        version=version,
    )


def cargo_target_cache(namespace: str | None = None, version: str | None = None) -> CacheMountSpec:
    return CacheMountSpec(
        name="cargo-target",
        path="/workspace/target",
        sharing=CacheSharingMode.LOCKED,
        namespace=namespace,
        version=version,
    )


def go_mod_cache(namespace: str | None = None, version: str | None = None) -> CacheMountSpec:
    return CacheMountSpec(
        name="go-mod",
        path="/go/pkg/mod",
        sharing=CacheSharingMode.SHARED,
        namespace=namespace,
        version=version,
    )


def go_build_cache(namespace: str | None = None, version: str | None = None) -> CacheMountSpec:
    return CacheMountSpec(
        name="go-build",
        path="/root/.cache/go-build",
        sharing=CacheSharingMode.LOCKED,
        namespace=namespace,
        version=version,
    )


def zig_global_cache(namespace: str | None = None, version: str | None = None) -> CacheMountSpec:
    return CacheMountSpec(
        name="zig-global",
        path="/root/.cache/zig",
        sharing=CacheSharingMode.LOCKED,
        namespace=namespace,
        version=version,
    )


def dotnet_nuget_cache(namespace: str | None = None, version: str | None = None) -> CacheMountSpec:
    return CacheMountSpec(
        name="dotnet-nuget",
        path="/root/.nuget/packages",
        sharing=CacheSharingMode.SHARED,
        namespace=namespace,
        version=version,
    )


def swift_pm_cache(namespace: str | None = None, version: str | None = None) -> CacheMountSpec:
    return CacheMountSpec(
        name="swift-pm",
        path="/root/.cache/org.swift.swiftpm",
        sharing=CacheSharingMode.LOCKED,
        namespace=namespace,
        version=version,
    )


def pip_cache(namespace: str | None = None, version: str | None = None) -> CacheMountSpec:
    return CacheMountSpec(
        name="pip",
        path="/root/.cache/pip",
        sharing=CacheSharingMode.SHARED,
        namespace=namespace,
        version=version,
    )


@dataclass
class _HandleState:
    ptr: int | None
    closing: bool = False
    active_borrows: int = 0


def _destroy_handle_once(
    cond: threading.Condition,
    state: _HandleState,
    c_lib: ctypes.CDLL,
    destroy_fn_name: str,
    on_destroy: Callable[[int], None] | None = None,
) -> None:
    with cond:
        state.closing = True
        while state.active_borrows > 0:
            cond.wait()
        raw_ptr = state.ptr
        if raw_ptr is None or raw_ptr == 0:
            state.ptr = None
            return
        state.ptr = None
    try:
        if on_destroy is not None:
            on_destroy(raw_ptr)
    finally:
        getattr(c_lib, destroy_fn_name)(c_void_p(raw_ptr))


class _ManagedHandle:
    """Thread-safe RAII wrapper with borrow-counted close, weakref.finalize, and strong library retention."""

    def __init__(
        self,
        api: LibDagger,
        raw_ptr: c_void_p,
        destroy_fn_name: str,
        on_destroy: Callable[[int], None] | None = None,
    ) -> None:
        ptr_val = raw_ptr.value if isinstance(raw_ptr, c_void_p) else int(raw_ptr)
        if not ptr_val:
            raise DaggerAbiError(DAGGER_ERR_INTERNAL, f"null native handle for {type(self).__name__}")
        self._api = api
        self._c_lib = api.lib
        self._cond = threading.Condition(threading.Lock())
        self._state = _HandleState(ptr=ptr_val)
        self._finalizer = weakref.finalize(
            self,
            _destroy_handle_once,
            self._cond,
            self._state,
            self._c_lib,
            destroy_fn_name,
            on_destroy,
        )
        self._destroy_fn_name = destroy_fn_name

    @property
    def closed(self) -> bool:
        with self._cond:
            return self._state.closing or self._state.ptr is None

    @contextmanager
    def _borrow_ptr(self) -> Iterator[c_void_p]:
        with self._cond:
            raw_ptr = self._state.ptr
            if self._state.closing or raw_ptr is None:
                raise RuntimeError(f"{type(self).__name__} is closed")
            self._state.active_borrows += 1
            borrowed = c_void_p(raw_ptr)
        try:
            yield borrowed
        finally:
            with self._cond:
                remaining = self._state.active_borrows - 1
                self._state.active_borrows = remaining
                if remaining == 0:
                    self._cond.notify_all()

    def close(self) -> None:
        if self._finalizer.alive:
            self._finalizer()

    def __enter__(self) -> _ManagedHandle:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()


class CancelToken(_ManagedHandle):
    def __init__(self, api: LibDagger, raw_ptr: c_void_p) -> None:
        super().__init__(api, raw_ptr, "dagger_cancel_token_free", on_destroy=api._unregister_token)

    def cancel(self) -> None:
        with self._borrow_ptr() as ptr:
            self._c_lib.dagger_cancel_token_cancel(ptr)


class SecretHandle(_ManagedHandle):
    def __init__(self, api: LibDagger, raw_ptr: c_void_p) -> None:
        super().__init__(api, raw_ptr, "dagger_handle_release")


class QueryBuilder(_ManagedHandle):
    def __init__(self, api: LibDagger, raw_ptr: c_void_p) -> None:
        super().__init__(api, raw_ptr, "dagger_query_builder_free")

    def select(self, field_name: str) -> QueryBuilder:
        with self._borrow_ptr() as ptr:
            field_b = _encode_c_str(field_name, "field_name")
            err = c_void_p()
            st = self._c_lib.dagger_query_builder_select(ptr, field_b, byref(err))
            self._api._raise_if_err(st, err)
            return self

    def arg_str(self, name: str, value: str) -> QueryBuilder:
        with self._borrow_ptr() as ptr:
            name_b = _encode_c_str(name, "name")
            val_b = _encode_c_str(value, "value")
            err = c_void_p()
            st = self._c_lib.dagger_query_builder_arg_str(ptr, name_b, val_b, byref(err))
            self._api._raise_if_err(st, err)
            return self

    def build(self) -> str:
        with self._borrow_ptr() as ptr:
            gql = DaggerBytes()
            err = c_void_p()
            st = self._c_lib.dagger_query_builder_build(ptr, byref(gql), byref(err))
            try:
                self._api._raise_if_err(st, err)
                return gql.to_bytes().decode("utf-8")
            finally:
                self._c_lib.dagger_bytes_free(byref(gql))


class DaggerScope(_ManagedHandle):
    def __init__(self, api: LibDagger, raw_ptr: c_void_p) -> None:
        super().__init__(api, raw_ptr, "dagger_scope_free")

    def derive(
        self,
        child_lease_id: str,
        child_scope_urn: str,
        deadline_ms: int = 2000,
        evidence_deadline_ms: int = 250,
        budget_wall_ms: int = 2000,
        budget_output_bytes: int = 1024,
        budget_steps: int = 4,
        budget_checkpoints: int = 2,
        budget_branches: int = 1,
        allowed_pool: int = DAGGER_POOL_ISOLATED_PR_RO,
        allow_network: bool = False,
    ) -> DaggerScope:
        with self._borrow_ptr() as ptr:
            opts = DaggerScopeDeriveOptions(
                struct_size=sizeof(DaggerScopeDeriveOptions),
                flags=0,
                child_lease_id=_encode_c_str(child_lease_id, "child_lease_id"),
                child_scope_urn=_encode_c_str(child_scope_urn, "child_scope_urn"),
                deadline_ms=deadline_ms,
                evidence_deadline_ms=evidence_deadline_ms,
                budget_wall_ms=budget_wall_ms,
                budget_output_bytes=budget_output_bytes,
                budget_steps=budget_steps,
                budget_checkpoints=budget_checkpoints,
                budget_branches=budget_branches,
                allowed_pool=allowed_pool,
                allow_network=allow_network,
            )
            child_ptr = c_void_p()
            err = c_void_p()
            st = self._c_lib.dagger_scope_derive(ptr, byref(opts), byref(child_ptr), byref(err))
            self._api._raise_if_err(st, err)
            return DaggerScope(self._api, child_ptr)

    def cancel(self, cause: int, level: int, detail: str = "") -> None:
        with self._borrow_ptr() as ptr:
            detail_b = _encode_c_str(detail, "detail")
            err = c_void_p()
            st = self._c_lib.dagger_scope_cancel(ptr, cause, level, detail_b, byref(err))
            self._api._raise_if_err(st, err)

    def heartbeat(self, acked: bool, remote_revoked: bool = False) -> None:
        with self._borrow_ptr() as ptr:
            err = c_void_p()
            st = self._c_lib.dagger_scope_heartbeat(ptr, acked, remote_revoked, byref(err))
            self._api._raise_if_err(st, err)

    def status(self) -> DaggerScopeStatus:
        with self._borrow_ptr() as ptr:
            return self._api.scope_status(ptr)

    def export_observability(self) -> bytes:
        with self._borrow_ptr() as ptr:
            return self._api.export_scope_observability(ptr)

    def shutdown(self) -> bytes:
        with self._borrow_ptr() as ptr:
            return self._api.shutdown_scope(ptr)


class DaggerClient(_ManagedHandle):
    def __init__(self, api: LibDagger, raw_ptr: c_void_p) -> None:
        super().__init__(api, raw_ptr, "dagger_client_close")

    def poll_fd(self) -> int:
        with self._borrow_ptr() as ptr:
            return int(self._c_lib.dagger_client_poll_fd(ptr))

    def wait_handle(self) -> int:
        with self._borrow_ptr() as ptr:
            return self._api.wait_handle(ptr)

    def _ensure_same_library(self, handle: CancelToken | DaggerScope) -> None:
        if handle._api is not self._api:
            label = "cancel_token" if isinstance(handle, CancelToken) else "scope"
            raise ValueError(f"{label} belongs to a different LibDagger instance")

    def eval_submit(self, query: str, cancel_token: CancelToken | c_void_p | None = None) -> int:
        with self._borrow_ptr() as ptr:
            if isinstance(cancel_token, CancelToken):
                self._ensure_same_library(cancel_token)
                with cancel_token._borrow_ptr() as tok_ptr:
                    return self._api.eval_submit(ptr, query, tok_ptr)
            return self._api.eval_submit(ptr, query, cancel_token)

    def execute_graphql(self, query: str, cancel_token: CancelToken | c_void_p | None = None) -> bytes:
        with self._borrow_ptr() as ptr:
            if isinstance(cancel_token, CancelToken):
                self._ensure_same_library(cancel_token)
                with cancel_token._borrow_ptr() as tok_ptr:
                    return self._api.execute_graphql(ptr, query, tok_ptr)
            return self._api.execute_graphql(ptr, query, cancel_token)

    def execute_graphql_scoped(self, scope: DaggerScope | c_void_p, query: str) -> bytes:
        with self._borrow_ptr() as ptr:
            if isinstance(scope, DaggerScope):
                self._ensure_same_library(scope)
                with scope._borrow_ptr() as scope_ptr:
                    return self._api.execute_graphql_scoped(ptr, scope_ptr, query)
            return self._api.execute_graphql_scoped(ptr, scope, query)

    def execute_graphql_resilient(
        self,
        query: str,
        retry_policy: RetryPolicy | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        cancel_token: CancelToken | c_void_p | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> bytes:
        return execute_graphql_resilient(
            self,
            query,
            retry_policy=retry_policy,
            circuit_breaker=circuit_breaker,
            cancel_token=cancel_token,
            sleep_fn=sleep_fn,
        )

    def set_secret(
        self,
        provider_uri: str,
        plaintext: bytes | bytearray | memoryview,
        cache_key: str | None = None,
    ) -> SecretHandle:
        with self._borrow_ptr() as ptr:
            return self._api.set_secret(ptr, provider_uri, plaintext, cache_key)

    def drain_events(self, max_events: int = 16) -> list[tuple[int, int, bytes]]:
        with self._borrow_ptr() as ptr:
            if max_events <= 0:
                return []
            ev_arr = (DaggerEvent * max_events)()
            count = c_size_t(0)
            err = c_void_p()
            st = self._c_lib.dagger_client_drain_events(ptr, ev_arr, max_events, byref(count), byref(err))
            raw_count = int(count.value)
            drained = min(raw_count, max_events)
            freed_up_to = 0
            try:
                if raw_count > max_events:
                    if err:
                        self._c_lib.dagger_error_free(err)
                    raise DaggerAbiError(
                        DAGGER_ERR_INTERNAL,
                        f"dagger_client_drain_events returned count {raw_count} > max_events {max_events}",
                    )
                self._api._raise_if_err(st, err)
                out: list[tuple[int, int, bytes]] = []
                for i in range(drained):
                    freed_up_to = i + 1
                    try:
                        payload = ev_arr[i].payload.to_bytes()
                    finally:
                        self._c_lib.dagger_bytes_free(byref(ev_arr[i].payload))
                        ev_arr[i].payload.data = None
                        ev_arr[i].payload.len = 0
                    out.append((int(ev_arr[i].request_id), int(ev_arr[i].status), payload))
                return out
            finally:
                for j in range(freed_up_to, drained):
                    if ev_arr[j].payload.data:
                        self._c_lib.dagger_bytes_free(byref(ev_arr[j].payload))
                        ev_arr[j].payload.data = None
                        ev_arr[j].payload.len = 0

    def verify_artifact(
        self,
        artifact_digest_ref: str,
        bundle_path: str,
        trusted_root_path: str,
        require_offline: bool = True,
    ) -> None:
        with self._borrow_ptr() as ptr:
            opts = DaggerVerifyOptions(
                struct_size=sizeof(DaggerVerifyOptions),
                flags=0,
                artifact_digest_ref=_encode_c_str(artifact_digest_ref, "artifact_digest_ref"),
                bundle_path=_encode_c_str(bundle_path, "bundle_path"),
                trusted_root_path=_encode_c_str(trusted_root_path, "trusted_root_path"),
                require_offline=require_offline,
            )
            err = c_void_p()
            st = self._c_lib.dagger_verify_artifact(ptr, byref(opts), byref(err))
            self._api._raise_if_err(st, err)


def is_retryable_status(status: int) -> bool:
    """Strictly fail-closed retry predicate: ONLY transient DAGGER_ERR_IO is retryable."""
    return status == DAGGER_ERR_IO


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 3
    base_delay_ms: int = 25
    max_delay_ms: int = 500

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if self.base_delay_ms < 0:
            raise ValueError("base_delay_ms must be >= 0")
        if self.max_delay_ms < self.base_delay_ms:
            raise ValueError("max_delay_ms must be >= base_delay_ms")

    def compute_delay_s(self, attempt: int) -> float:
        if attempt <= 1 or self.base_delay_ms == 0:
            return self.base_delay_ms / 1000.0
        delay_ms = self.base_delay_ms
        for _ in range(attempt - 1):
            if delay_ms >= self.max_delay_ms:
                break
            delay_ms *= 2
        return min(delay_ms, self.max_delay_ms) / 1000.0


class CircuitBreaker:
    """Thread-safe circuit breaker supporting closed, open, and half_open states."""

    def __init__(
        self,
        failure_threshold: int = 5,
        open_duration_s: float = 5.0,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if open_duration_s < 0:
            raise ValueError("open_duration_s must be >= 0")
        self._lock = threading.Lock()
        self._failure_threshold = failure_threshold
        self._open_duration_s = open_duration_s
        self._clock_fn = clock_fn
        self._state = "closed"
        self._consecutive_failures = 0
        self._opened_at = 0.0
        self._half_open_probe_in_flight = False

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    @property
    def consecutive_failures(self) -> int:
        with self._lock:
            return self._consecutive_failures

    def allow_request(self) -> bool:
        with self._lock:
            if self._state == "closed":
                return True
            if self._state == "open":
                if (self._clock_fn() - self._opened_at) >= self._open_duration_s:
                    self._state = "half_open"
                    self._half_open_probe_in_flight = True
                    return True
                return False
            if self._state == "half_open":
                if not self._half_open_probe_in_flight:
                    self._half_open_probe_in_flight = True
                    return True
                return False
            return False

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._state = "closed"
            self._half_open_probe_in_flight = False

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._state == "half_open" or self._consecutive_failures >= self._failure_threshold:
                self._state = "open"
                self._opened_at = self._clock_fn()
                self._half_open_probe_in_flight = False

    def release_probe(self) -> None:
        with self._lock:
            if self._state == "half_open":
                self._half_open_probe_in_flight = False


def execute_graphql_resilient(
    client: DaggerClient,
    query: str,
    retry_policy: RetryPolicy | None = None,
    circuit_breaker: CircuitBreaker | None = None,
    cancel_token: CancelToken | c_void_p | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bytes:
    policy = retry_policy or RetryPolicy()
    attempt = 1
    while True:
        if circuit_breaker is not None and not circuit_breaker.allow_request():
            raise DaggerAbiError(DAGGER_ERR_IO, "circuit breaker is open; request rejected fast")
        try:
            resp = client.execute_graphql(query, cancel_token=cancel_token)
            if circuit_breaker is not None:
                circuit_breaker.record_success()
            return resp
        except DaggerAbiError as exc:
            if not is_retryable_status(exc.status):
                if circuit_breaker is not None:
                    circuit_breaker.release_probe()
                raise
            if circuit_breaker is not None:
                circuit_breaker.record_failure()
            if attempt >= policy.max_attempts:
                raise
            delay_s = policy.compute_delay_s(attempt)
            if delay_s > 0:
                sleep_fn(delay_s)
            attempt += 1
        except BaseException:
            if circuit_breaker is not None:
                circuit_breaker.release_probe()
            raise


_ALL_TOKEN_OWNERS_LOCK = threading.Lock()
_ALL_TOKEN_OWNERS: dict[int, weakref.ReferenceType[LibDagger]] = {}


class LibDagger:
    def __init__(self, shared_lib_path: str | Path) -> None:
        self.lib = ctypes.CDLL(str(shared_lib_path))
        self._tokens: set[int] = set()
        self._tokens_lock = threading.Lock()
        self._bind()

    def _register_token(self, ptr_val: int) -> None:
        with self._tokens_lock:
            self._tokens.add(ptr_val)
        with _ALL_TOKEN_OWNERS_LOCK:
            _ALL_TOKEN_OWNERS[ptr_val] = weakref.ref(self)

    def _unregister_token(self, ptr_val: int) -> None:
        with self._tokens_lock:
            self._tokens.discard(ptr_val)
        with _ALL_TOKEN_OWNERS_LOCK:
            owner_ref = _ALL_TOKEN_OWNERS.get(ptr_val)
            if owner_ref is not None:
                owner = owner_ref()
                if owner is None or owner is self:
                    _ALL_TOKEN_OWNERS.pop(ptr_val, None)

    def _validate_cancel_token(self, cancel_token: c_void_p | None) -> None:
        if cancel_token is None:
            return
        raw_val = cancel_token.value if isinstance(cancel_token, c_void_p) else int(cancel_token)
        if not raw_val:
            return
        with self._tokens_lock:
            if raw_val in self._tokens:
                return
        with _ALL_TOKEN_OWNERS_LOCK:
            owner_ref = _ALL_TOKEN_OWNERS.get(raw_val)
            if owner_ref is not None:
                owner = owner_ref()
                if owner is None:
                    _ALL_TOKEN_OWNERS.pop(raw_val, None)
                elif owner is not self:
                    raise ValueError("cancel_token pointer belongs to a different LibDagger instance")

    def _bind(self) -> None:
        L = self.lib
        L.dagger_abi_version.argtypes = []
        L.dagger_abi_version.restype = c_uint32

        L.dagger_init.argtypes = [POINTER(DaggerInitOptions), POINTER(c_void_p)]
        L.dagger_init.restype = c_int

        L.dagger_fips_status.argtypes = [POINTER(DaggerFipsInfo), POINTER(c_void_p)]
        L.dagger_fips_status.restype = c_int

        L.dagger_client_open.argtypes = [POINTER(DaggerClientOptions), POINTER(c_void_p), POINTER(c_void_p)]
        L.dagger_client_open.restype = c_int

        L.dagger_client_close.argtypes = [c_void_p]
        L.dagger_client_close.restype = None

        L.dagger_client_poll_fd.argtypes = [c_void_p]
        L.dagger_client_poll_fd.restype = c_int

        L.dagger_client_wait_handle.argtypes = [c_void_p]
        L.dagger_client_wait_handle.restype = c_void_p

        L.dagger_client_drain_events.argtypes = [
            c_void_p,
            POINTER(DaggerEvent),
            c_size_t,
            POINTER(c_size_t),
            POINTER(c_void_p),
        ]
        L.dagger_client_drain_events.restype = c_int

        L.dagger_client_set_secret.argtypes = [c_void_p, POINTER(DaggerSecretOptions), POINTER(c_void_p), POINTER(c_void_p)]
        L.dagger_client_set_secret.restype = c_int

        L.dagger_query_builder_new.argtypes = [POINTER(c_void_p), POINTER(c_void_p)]
        L.dagger_query_builder_new.restype = c_int

        L.dagger_query_builder_select.argtypes = [c_void_p, c_char_p, POINTER(c_void_p)]
        L.dagger_query_builder_select.restype = c_int

        L.dagger_query_builder_arg_str.argtypes = [c_void_p, c_char_p, c_char_p, POINTER(c_void_p)]
        L.dagger_query_builder_arg_str.restype = c_int

        L.dagger_query_builder_build.argtypes = [c_void_p, POINTER(DaggerBytes), POINTER(c_void_p)]
        L.dagger_query_builder_build.restype = c_int

        L.dagger_query_builder_free.argtypes = [c_void_p]
        L.dagger_query_builder_free.restype = None

        L.dagger_execute_graphql.argtypes = [
            c_void_p,
            c_char_p,
            c_size_t,
            c_void_p,
            POINTER(DaggerBytes),
            POINTER(c_void_p),
        ]
        L.dagger_execute_graphql.restype = c_int

        L.dagger_eval_async.argtypes = [
            c_void_p,
            c_char_p,
            c_size_t,
            c_void_p,
            EVAL_COMPLETE_CB,
            LOG_CB,
            c_void_p,
            POINTER(c_void_p),
        ]
        L.dagger_eval_async.restype = c_int

        L.dagger_eval_submit.argtypes = [
            c_void_p,
            c_char_p,
            c_size_t,
            c_void_p,
            POINTER(c_uint64),
            POINTER(c_void_p),
        ]
        L.dagger_eval_submit.restype = c_int

        L.dagger_cancel_token_new.argtypes = [POINTER(c_void_p), POINTER(c_void_p)]
        L.dagger_cancel_token_new.restype = c_int

        L.dagger_cancel_token_cancel.argtypes = [c_void_p]
        L.dagger_cancel_token_cancel.restype = None

        L.dagger_cancel_token_free.argtypes = [c_void_p]
        L.dagger_cancel_token_free.restype = None

        L.dagger_verify_artifact.argtypes = [c_void_p, POINTER(DaggerVerifyOptions), POINTER(c_void_p)]
        L.dagger_verify_artifact.restype = c_int

        L.dagger_scope_boot.argtypes = [POINTER(DaggerScopeOptions), POINTER(c_void_p), POINTER(DaggerBytes), POINTER(c_void_p)]
        L.dagger_scope_boot.restype = c_int

        L.dagger_scope_derive.argtypes = [c_void_p, POINTER(DaggerScopeDeriveOptions), POINTER(c_void_p), POINTER(c_void_p)]
        L.dagger_scope_derive.restype = c_int

        L.dagger_scope_cancel.argtypes = [c_void_p, c_int, c_int, c_char_p, POINTER(c_void_p)]
        L.dagger_scope_cancel.restype = c_int

        L.dagger_scope_heartbeat.argtypes = [c_void_p, c_bool, c_bool, POINTER(c_void_p)]
        L.dagger_scope_heartbeat.restype = c_int

        L.dagger_scope_status.argtypes = [c_void_p, POINTER(DaggerScopeStatus), POINTER(c_void_p)]
        L.dagger_scope_status.restype = c_int

        L.dagger_scope_export_observability.argtypes = [c_void_p, POINTER(DaggerBytes), POINTER(c_void_p)]
        L.dagger_scope_export_observability.restype = c_int

        L.dagger_execute_graphql_scoped.argtypes = [
            c_void_p,
            c_void_p,
            c_char_p,
            c_size_t,
            POINTER(DaggerBytes),
            POINTER(DaggerBytes),
            POINTER(c_void_p),
        ]
        L.dagger_execute_graphql_scoped.restype = c_int

        L.dagger_scope_shutdown.argtypes = [c_void_p, POINTER(DaggerScopeShutdownOptions), POINTER(DaggerBytes), POINTER(c_void_p)]
        L.dagger_scope_shutdown.restype = c_int

        L.dagger_scope_free.argtypes = [c_void_p]
        L.dagger_scope_free.restype = None

        L.dagger_handle_release.argtypes = [c_void_p]
        L.dagger_handle_release.restype = None

        L.dagger_bytes_free.argtypes = [POINTER(DaggerBytes)]
        L.dagger_bytes_free.restype = None

        L.dagger_error_message.argtypes = [c_void_p]
        L.dagger_error_message.restype = c_char_p

        L.dagger_error_free.argtypes = [c_void_p]
        L.dagger_error_free.restype = None

    def _raise_if_err(self, status: int, err_ptr: c_void_p, receipt_json: str | None = None) -> None:
        if status == DAGGER_OK:
            if err_ptr:
                self.lib.dagger_error_free(err_ptr)
            return
        msg = ""
        try:
            if err_ptr:
                raw = self.lib.dagger_error_message(err_ptr)
                msg = raw.decode("utf-8", errors="replace") if raw else ""
        finally:
            if err_ptr:
                self.lib.dagger_error_free(err_ptr)
        raise DaggerAbiError(status, msg, receipt_json=receipt_json)

    def abi_version(self) -> int:
        return int(self.lib.dagger_abi_version())

    def init(
        self,
        profile: int = DAGGER_CRYPTO_CNSA2_STRICT,
        simulate_post_failure: bool = False,
        require_fips_post: bool = True,
        trusted_root_path: str | None = None,
    ) -> None:
        opts = DaggerInitOptions(
            struct_size=sizeof(DaggerInitOptions),
            flags=0,
            crypto_profile=profile,
            require_fips_post=require_fips_post,
            simulate_post_failure=simulate_post_failure,
            trusted_root_path=_encode_opt_c_str(trusted_root_path, "trusted_root_path"),
        )
        err = c_void_p()
        st = self.lib.dagger_init(byref(opts), byref(err))
        self._raise_if_err(st, err)

    def fips_status(self) -> DaggerFipsInfo:
        info = DaggerFipsInfo()
        err = c_void_p()
        st = self.lib.dagger_fips_status(byref(info), byref(err))
        self._raise_if_err(st, err)
        return info

    def open_client(self, engine_uri: str) -> c_void_p:
        opts = DaggerClientOptions(
            struct_size=sizeof(DaggerClientOptions),
            flags=0,
            engine_uri=_encode_c_str(engine_uri, "engine_uri"),
            spiffe_socket_path=None,
            ca_pem_path=None,
            oidc_jwks_path=None,
            allow_private_network_issuer=False,
        )
        client = c_void_p()
        err = c_void_p()
        st = self.lib.dagger_client_open(byref(opts), byref(client), byref(err))
        self._raise_if_err(st, err)
        return client

    def client_handle(self, engine_uri: str) -> DaggerClient:
        """Open a managed DaggerClient handle with finalizer and use-after-close guard."""
        return DaggerClient(self, self.open_client(engine_uri))

    def query_builder(self) -> QueryBuilder:
        """Create a managed QueryBuilder handle with finalizer and use-after-close guard."""
        qb = c_void_p()
        err = c_void_p()
        st = self.lib.dagger_query_builder_new(byref(qb), byref(err))
        self._raise_if_err(st, err)
        return QueryBuilder(self, qb)

    def cancel_token(self) -> CancelToken:
        """Create a managed CancelToken handle with finalizer and use-after-close guard."""
        tok = c_void_p()
        err = c_void_p()
        st = self.lib.dagger_cancel_token_new(byref(tok), byref(err))
        self._raise_if_err(st, err)
        if tok.value:
            self._register_token(int(tok.value))
        return CancelToken(self, tok)

    def set_secret(
        self,
        client: c_void_p,
        provider_uri: str,
        plaintext: bytes | bytearray | memoryview,
        cache_key: str | None = None,
    ) -> SecretHandle:
        """Register a secret handle and unconditionally scrub the temporary bytearray buffer."""
        uri_b = _encode_c_str(provider_uri, "provider_uri")
        key_b = _encode_opt_c_str(cache_key, "cache_key")
        is_caller_bytearray = isinstance(plaintext, bytearray)
        buf = plaintext if is_caller_bytearray else bytearray(plaintext)
        c_buf = None
        c_ptr = None
        try:
            if len(buf) > 0:
                c_buf = (c_uint8 * len(buf)).from_buffer(buf)
                c_ptr = ctypes.cast(c_buf, POINTER(c_uint8))
            opts = DaggerSecretOptions(
                struct_size=sizeof(DaggerSecretOptions),
                flags=0,
                provider_uri=uri_b,
                cache_key=key_b,
                plaintext=c_ptr,
                plaintext_len=len(buf),
            )
            sec_h = c_void_p()
            err = c_void_p()
            st = self.lib.dagger_client_set_secret(client, byref(opts), byref(sec_h), byref(err))
            self._raise_if_err(st, err)
            return SecretHandle(self, sec_h)
        finally:
            if c_buf is not None:
                del c_buf
            _scrub_bytearray(buf)

    def close_client(self, client: c_void_p) -> None:
        self.lib.dagger_client_close(client)

    @contextmanager
    def client_session(self, engine_uri: str) -> Iterator[c_void_p]:
        """Context manager that opens a native client handle and always closes it."""
        client = self.open_client(engine_uri)
        try:
            yield client
        finally:
            self.close_client(client)

    def execute_graphql(self, client: c_void_p, query: str, cancel_token: c_void_p | None = None) -> bytes:
        self._validate_cancel_token(cancel_token)
        q_bytes = _encode_c_str(query, "query")
        resp = DaggerBytes()
        err = c_void_p()
        st = self.lib.dagger_execute_graphql(client, q_bytes, len(q_bytes), cancel_token, byref(resp), byref(err))
        try:
            self._raise_if_err(st, err)
            return resp.to_bytes()
        finally:
            self.lib.dagger_bytes_free(byref(resp))

    def wait_handle(self, client: c_void_p) -> int:
        return int(self.lib.dagger_client_wait_handle(client) or 0)

    def eval_submit(self, client: c_void_p, query: str, cancel_token: c_void_p | None = None) -> int:
        self._validate_cancel_token(cancel_token)
        q_bytes = _encode_c_str(query, "query")
        request_id = c_uint64(0)
        err = c_void_p()
        st = self.lib.dagger_eval_submit(
            client, q_bytes, len(q_bytes), cancel_token, byref(request_id), byref(err)
        )
        self._raise_if_err(st, err)
        return int(request_id.value)

    def boot_scope(
        self,
        lease_id: str,
        scope_urn: str,
        deadline_ms: int = 5000,
        evidence_deadline_ms: int = 500,
        budget_steps: int = 10,
        budget_wall_ms: int = 5000,
        budget_output_bytes: int = 4096,
        allowed_pool: int = DAGGER_POOL_ISOLATED_PR_RO,
        last_shutdown_cause: int = DAGGER_CANCEL_CAUSE_NONE,
        reset_evidence_json: str | None = None,
        allow_network: bool = False,
        capability_lock_sha384: str | None = None,
        policy_bundle_sha384: str | None = None,
        heartbeat_interval_ms: int = 500,
        budget_checkpoints: int = 4,
        budget_branches: int = 2,
    ) -> tuple[c_void_p, bytes]:
        opts = DaggerScopeOptions(
            struct_size=sizeof(DaggerScopeOptions),
            flags=0,
            lease_id=_encode_c_str(lease_id, "lease_id"),
            scope_urn=_encode_c_str(scope_urn, "scope_urn"),
            capability_lock_sha384=_encode_opt_c_str(capability_lock_sha384, "capability_lock_sha384"),
            policy_bundle_sha384=_encode_opt_c_str(policy_bundle_sha384, "policy_bundle_sha384"),
            reset_evidence_json=_encode_opt_c_str(reset_evidence_json, "reset_evidence_json"),
            deadline_ms=deadline_ms,
            evidence_deadline_ms=evidence_deadline_ms,
            heartbeat_interval_ms=heartbeat_interval_ms,
            budget_wall_ms=budget_wall_ms,
            budget_output_bytes=budget_output_bytes,
            budget_steps=budget_steps,
            budget_checkpoints=budget_checkpoints,
            budget_branches=budget_branches,
            allowed_pool=allowed_pool,
            last_shutdown_cause=last_shutdown_cause,
            allow_network=allow_network,
        )
        scope = c_void_p()
        rcpt = DaggerBytes()
        err = c_void_p()
        st = self.lib.dagger_scope_boot(byref(opts), byref(scope), byref(rcpt), byref(err))
        try:
            rcpt_bytes = rcpt.to_bytes()
            rcpt_str = rcpt_bytes.decode("utf-8", errors="replace") if rcpt_bytes else None
            self._raise_if_err(st, err, receipt_json=rcpt_str)
            return scope, rcpt_bytes
        finally:
            self.lib.dagger_bytes_free(byref(rcpt))

    def boot_scope_handle(
        self,
        lease_id: str,
        scope_urn: str,
        deadline_ms: int = 5000,
        evidence_deadline_ms: int = 500,
        budget_steps: int = 10,
        budget_wall_ms: int = 5000,
        budget_output_bytes: int = 4096,
        allowed_pool: int = DAGGER_POOL_ISOLATED_PR_RO,
        last_shutdown_cause: int = DAGGER_CANCEL_CAUSE_NONE,
        reset_evidence_json: str | None = None,
        allow_network: bool = False,
        capability_lock_sha384: str | None = None,
        policy_bundle_sha384: str | None = None,
        heartbeat_interval_ms: int = 500,
        budget_checkpoints: int = 4,
        budget_branches: int = 2,
    ) -> tuple[DaggerScope, bytes]:
        """Boot a managed DaggerScope handle with finalizer and use-after-close guard."""
        scope_ptr, rcpt = self.boot_scope(
            lease_id=lease_id,
            scope_urn=scope_urn,
            deadline_ms=deadline_ms,
            evidence_deadline_ms=evidence_deadline_ms,
            budget_steps=budget_steps,
            budget_wall_ms=budget_wall_ms,
            budget_output_bytes=budget_output_bytes,
            allowed_pool=allowed_pool,
            last_shutdown_cause=last_shutdown_cause,
            reset_evidence_json=reset_evidence_json,
            allow_network=allow_network,
            capability_lock_sha384=capability_lock_sha384,
            policy_bundle_sha384=policy_bundle_sha384,
            heartbeat_interval_ms=heartbeat_interval_ms,
            budget_checkpoints=budget_checkpoints,
            budget_branches=budget_branches,
        )
        return DaggerScope(self, scope_ptr), rcpt

    def free_scope(self, scope: c_void_p) -> None:
        self.lib.dagger_scope_free(scope)

    def scope_status(self, scope: c_void_p) -> DaggerScopeStatus:
        st_out = DaggerScopeStatus()
        err = c_void_p()
        rc = self.lib.dagger_scope_status(scope, byref(st_out), byref(err))
        self._raise_if_err(rc, err)
        return st_out

    def execute_graphql_scoped(self, client: c_void_p, scope: c_void_p, query: str) -> bytes:
        q_bytes = _encode_c_str(query, "query")
        resp = DaggerBytes()
        cancel_rcpt = DaggerBytes()
        err = c_void_p()
        rc = self.lib.dagger_execute_graphql_scoped(
            client, scope, q_bytes, len(q_bytes), byref(resp), byref(cancel_rcpt), byref(err)
        )
        try:
            rcpt_bytes = cancel_rcpt.to_bytes()
            rcpt_str = rcpt_bytes.decode("utf-8", errors="replace") if rcpt_bytes else None
            self._raise_if_err(rc, err, receipt_json=rcpt_str)
            return resp.to_bytes()
        finally:
            self.lib.dagger_bytes_free(byref(resp))
            self.lib.dagger_bytes_free(byref(cancel_rcpt))

    def export_scope_observability(self, scope: c_void_p) -> bytes:
        out = DaggerBytes()
        err = c_void_p()
        rc = self.lib.dagger_scope_export_observability(scope, byref(out), byref(err))
        try:
            self._raise_if_err(rc, err)
            return out.to_bytes()
        finally:
            self.lib.dagger_bytes_free(byref(out))

    def shutdown_scope(self, scope: c_void_p) -> bytes:
        opts = DaggerScopeShutdownOptions(
            struct_size=sizeof(DaggerScopeShutdownOptions),
            flags=0,
            shutdown_deadline_ms=1000,
            settle_ms=300,
            cancel_ms=200,
            abort_ms=200,
            finalize_ms=200,
            release_ms=100,
        )
        rcpt = DaggerBytes()
        err = c_void_p()
        rc = self.lib.dagger_scope_shutdown(scope, byref(opts), byref(rcpt), byref(err))
        try:
            rcpt_bytes = rcpt.to_bytes()
            rcpt_str = rcpt_bytes.decode("utf-8", errors="replace") if rcpt_bytes else None
            self._raise_if_err(rc, err, receipt_json=rcpt_str)
            return rcpt_bytes
        finally:
            self.lib.dagger_bytes_free(byref(rcpt))


_FEED_URL = "https://ckodex-labs.github.io/dagger-stack/"


def _detect_platform_dir() -> str:
    machine = platform.machine().lower()
    if machine in ("arm64", "aarch64"):
        arch = "arm64"
    elif machine in ("x86_64", "amd64", "x64"):
        arch = "x64"
    else:
        arch = machine
    if sys.platform == "darwin":
        return f"darwin-{arch}"
    if sys.platform == "win32":
        return f"win-{arch}"
    return f"linux-{arch}"


def _native_lib_candidates(backend: str) -> tuple[str, ...]:
    normalized = backend.strip().lower()
    if normalized in ("rust", "rust-ffi"):
        if sys.platform == "darwin":
            return ("liblibdagger_ffi.dylib",)
        if sys.platform == "win32":
            return ("libdagger_ffi.dll",)
        return ("libdagger.so.1", "liblibdagger_ffi.so")
    if normalized in ("zig", "zig-cabi"):
        if sys.platform == "darwin":
            return ("libdagger_zig.dylib",)
        if sys.platform == "win32":
            return ("dagger_zig.dll",)
        return ("libdagger_zig.so", "libdagger.so.1")
    raise ValueError(f"unsupported backend {backend!r}: expected 'rust' or 'zig'")


def find_bundled_library(backend: str = "rust") -> Path:
    """Resolve the native libdagger shared library path without ambient fallback.

    Search order:
    1. Package-local `_ckodex_native/<lib>`
    2. `DAGGER_LIB_PATH` environment variable
    3. `~/.local/lib/ckodex-dagger/<platform>/<lib>`
    """
    lib_names = _native_lib_candidates(backend)
    plat_dir = _detect_platform_dir()
    base_dir = Path(__file__).resolve().parent

    candidates: list[Path] = [base_dir / "_ckodex_native" / name for name in lib_names]
    env_override = os.environ.get("DAGGER_LIB_PATH", "").strip()
    if env_override:
        candidates.append(Path(env_override))
    home_plat_dir = Path.home() / ".local" / "lib" / "ckodex-dagger" / plat_dir
    candidates.extend(home_plat_dir / name for name in lib_names)

    for candidate in candidates:
        if candidate.is_file():
            return candidate

    searched = ", ".join(str(p) for p in candidates)
    raise FileNotFoundError(
        f"native libdagger library ({', '.join(lib_names)}) not found; searched: {searched}. "
        f"Install a signed native bundle from {_FEED_URL} or set DAGGER_LIB_PATH."
    )


def open_bundled(backend: str = "rust") -> LibDagger:
    """Load and return a `LibDagger` wrapper from `find_bundled_library(backend)`."""
    return LibDagger(find_bundled_library(backend=backend))
