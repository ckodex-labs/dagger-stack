#!/usr/bin/env python3
"""Universal C ABI verification proving Python loads BOTH Rust and Zig shared libraries identically."""

from __future__ import annotations

import argparse
import ctypes
import gc
import select
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import libdagger_client as ld  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


def shared_ext() -> str:
    return "dylib" if sys.platform == "darwin" else "so"


def run_suite_for_lib(name: str, lib_path: Path) -> None:
    if not lib_path.exists():
        raise FileNotFoundError(f"Missing shared library for {name}: {lib_path}")

    api = ld.LibDagger(lib_path)
    assert api.abi_version() == 0x00010100, f"{name}: bad abi_version"

    # 1. Fail-closed FIPS POST test
    try:
        api.init(simulate_post_failure=True)
        raise AssertionError(f"{name}: FIPS POST failure was not rejected")
    except ld.DaggerAbiError as exc:
        assert exc.status == ld.DAGGER_ERR_FIPS_POST_FAILED

    # 2. Strict CNSA 2.0 init & truthful fips_status (debug non-FIPS fails closed when require_fips_post=True)
    try:
        api.init(profile=ld.DAGGER_CRYPTO_CNSA2_STRICT, simulate_post_failure=False, require_fips_post=True)
        raise AssertionError(f"{name}: non-FIPS debug build must reject require_fips_post=True")
    except ld.DaggerAbiError as exc:
        assert exc.status == ld.DAGGER_ERR_FIPS_POST_FAILED

    api.init(profile=ld.DAGGER_CRYPTO_CNSA2_STRICT, simulate_post_failure=False, require_fips_post=False)
    info = api.fips_status()
    assert (not info.post_verified) and info.fips_version == 0

    # 3. Reject plaintext tcp:// transport
    try:
        api.open_client("tcp://10.0.0.1:1234")
        raise AssertionError(f"{name}: plaintext tcp:// was not rejected")
    except ld.DaggerAbiError as exc:
        assert exc.status == ld.DAGGER_ERR_CRYPTO_POLICY_VIOLATION

    # 4. Real loopback HTTP/1.1 GraphQL server + async poll_fd + secret validation
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = b'{"data":{"python_cabi":"ok"}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    try:
        with api.client_session(f"http://127.0.0.1:{port}/query") as client:
            # Query builder + sync execute
            qb = ctypes.c_void_p()
            err = ctypes.c_void_p()
            assert api.lib.dagger_query_builder_new(ctypes.byref(qb), ctypes.byref(err)) == ld.DAGGER_OK
            assert api.lib.dagger_query_builder_select(qb, b"version", ctypes.byref(err)) == ld.DAGGER_OK
            gql = ld.DaggerBytes()
            assert api.lib.dagger_query_builder_build(qb, ctypes.byref(gql), ctypes.byref(err)) == ld.DAGGER_OK
            api.lib.dagger_query_builder_free(qb)
            query_str = gql.to_bytes().decode("utf-8")
            api.lib.dagger_bytes_free(ctypes.byref(gql))

            resp = api.execute_graphql(client, query_str)
            assert b'"python_cabi":"ok"' in resp

            # Async eval + poll_fd + drain_events
            done_flag = {"called": False, "logged": False}

            @ld.EVAL_COMPLETE_CB
            def on_done(_ud, status, _res, _err):
                done_flag["called"] = status == ld.DAGGER_OK

            @ld.LOG_CB
            def on_log(_ud, _line, line_len):
                done_flag["logged"] = line_len > 0

            q_raw = b"{version}"
            assert (
                api.lib.dagger_eval_async(
                    client, q_raw, len(q_raw), None, on_done, on_log, None, ctypes.byref(err)
                )
                == ld.DAGGER_OK
            )
            assert done_flag["called"] and done_flag["logged"]

            pfd = api.lib.dagger_client_poll_fd(client)
            poller = select.poll()
            poller.register(pfd, select.POLLIN)
            ready = poller.poll(500)
            assert ready and (ready[0][1] & select.POLLIN)

            ev_arr = (ld.DaggerEvent * 2)()
            count = ctypes.c_size_t(0)
            assert api.lib.dagger_client_drain_events(client, ev_arr, 2, ctypes.byref(count), ctypes.byref(err)) == ld.DAGGER_OK
            assert count.value == 1
            assert b'"python_cabi":"ok"' in ev_arr[0].payload.to_bytes()
            api.lib.dagger_bytes_free(ctypes.byref(ev_arr[0].payload))

            # Secret 11-scheme parity (llmconfig://)
            sec_h = ctypes.c_void_p()
            sopts = ld.DaggerSecretOptions(
                struct_size=ctypes.sizeof(ld.DaggerSecretOptions),
                flags=0,
                provider_uri=b"llmconfig://default",
                cache_key=None,
                plaintext=None,
                plaintext_len=0,
            )
            assert api.lib.dagger_client_set_secret(client, ctypes.byref(sopts), ctypes.byref(sec_h), ctypes.byref(err)) == ld.DAGGER_OK
            api.lib.dagger_handle_release(sec_h)

            # Offline SLSA verify (real ML-DSA-87 fixture + fail-closed missing file check)
            bundle_fix = str(REPO_ROOT / "specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json").encode("utf-8")
            root_fix = str(REPO_ROOT / "specs/conformance/airgap-fixtures/trusted-root.json").encode("utf-8")
            valid_ref = b"registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6"
            vopts_bad = ld.DaggerVerifyOptions(
                struct_size=ctypes.sizeof(ld.DaggerVerifyOptions),
                flags=0,
                artifact_digest_ref=valid_ref,
                bundle_path=b"/nonexistent/bundle.json",
                trusted_root_path=root_fix,
                require_offline=True,
            )
            assert api.lib.dagger_verify_artifact(client, ctypes.byref(vopts_bad), ctypes.byref(err)) == ld.DAGGER_ERR_SLSA_UNVERIFIED
            api.lib.dagger_error_free(err)
            err = ctypes.c_void_p()

            vopts = ld.DaggerVerifyOptions(
                struct_size=ctypes.sizeof(ld.DaggerVerifyOptions),
                flags=0,
                artifact_digest_ref=valid_ref,
                bundle_path=bundle_fix,
                trusted_root_path=root_fix,
                require_offline=True,
            )
            assert api.lib.dagger_verify_artifact(client, ctypes.byref(vopts), ctypes.byref(err)) == ld.DAGGER_OK

            # LIBDAGGER_1.1: Leased Scope parity
            assert ctypes.sizeof(ld.DaggerScopeOptions) == 120
            assert ctypes.sizeof(ld.DaggerScopeDeriveOptions) == 88
            assert ctypes.sizeof(ld.DaggerScopeShutdownOptions) == 64
            assert ctypes.sizeof(ld.DaggerScopeStatus) == 56
            try:
                api.boot_scope("py-q", "urn:ckx:scope:py", last_shutdown_cause=ld.DAGGER_CANCEL_CAUSE_QUARANTINE)
                raise AssertionError(f"{name}: I9 quarantine boot was not rejected")
            except ld.DaggerAbiError as exc:
                assert exc.status == ld.DAGGER_ERR_SCOPE_QUARANTINED

            scope, boot_rcpt = api.boot_scope("py-root", "urn:ckx:scope:py")
            try:
                assert b"readiness" in boot_rcpt
                s_resp = api.execute_graphql_scoped(client, scope, "{version}")
                assert b'"python_cabi":"ok"' in s_resp
                err_c = ctypes.c_void_p()
                assert api.lib.dagger_scope_cancel(scope, ld.DAGGER_CANCEL_CAUSE_DEADLINE, ld.DAGGER_CANCEL_LEVEL_SOFT, b"t", ctypes.byref(err_c)) == ld.DAGGER_OK
                assert api.lib.dagger_scope_cancel(scope, ld.DAGGER_CANCEL_CAUSE_QUARANTINE, ld.DAGGER_CANCEL_LEVEL_HARD, b"q", ctypes.byref(err_c)) == ld.DAGGER_OK
                st = api.scope_status(scope)
                assert st.first_cause == ld.DAGGER_CANCEL_CAUSE_DEADLINE
                assert st.effective_cause == ld.DAGGER_CANCEL_CAUSE_QUARANTINE
                obs = api.export_scope_observability(scope)
                assert b"telemetry" in obs and b"evidence" in obs
                sd_rcpt = api.shutdown_scope(scope)
                assert b"shutdown" in sd_rcpt
                assert api.scope_status(scope).phase == ld.DAGGER_SCOPE_PHASE_CLOSED
            finally:
                api.free_scope(scope)

        # Verify client_session closes cleanly when body raises
        raised = False
        try:
            with api.client_session(f"http://127.0.0.1:{port}/query") as _c:
                raise RuntimeError("boom")
        except RuntimeError as exc:
            raised = str(exc) == "boom"
        assert raised, f"{name}: client_session did not propagate exception"

        # 5. Managed handles: double-close, use-after-close, gc.collect() finalizer safety
        cli_h = api.client_handle(f"http://127.0.0.1:{port}/query")
        assert b'"python_cabi":"ok"' in cli_h.execute_graphql("{version}")
        cli_h.close()
        cli_h.close()
        assert cli_h.closed
        try:
            cli_h.execute_graphql("{version}")
            raise AssertionError(f"{name}: DaggerClient use-after-close did not raise")
        except RuntimeError:
            pass

        qb_h = api.query_builder()
        assert "version" in qb_h.select("version").build()
        qb_h.close()
        qb_h.close()
        try:
            qb_h.select("version")
            raise AssertionError(f"{name}: QueryBuilder use-after-close did not raise")
        except RuntimeError:
            pass

        tok_h = api.cancel_token()
        tok_h.close()
        tok_h.close()
        try:
            tok_h.cancel()
            raise AssertionError(f"{name}: CancelToken use-after-close did not raise")
        except RuntimeError:
            pass

        with api.client_handle(f"http://127.0.0.1:{port}/query") as cli_sec:
            # Bytearray secret scrubbing
            secret_buf = bytearray(b"super-secret-ckx-value")
            sec_h2 = cli_sec.set_secret("env://CKX_TEST_SECRET", secret_buf)
            assert all(b == 0 for b in secret_buf), f"{name}: bytearray secret buffer was not scrubbed"
            sec_h2.close()
            sec_h2.close()
            assert sec_h2.closed

            # Oversized secret (> DAGGER_SECRET_MAX_BYTES)
            oversized = b"x" * (ld.DAGGER_SECRET_MAX_BYTES + 1)
            try:
                cli_sec.set_secret("env://TOO_BIG", oversized)
                raise AssertionError(f"{name}: oversized secret was not rejected")
            except ld.DaggerAbiError as exc:
                assert exc.status == ld.DAGGER_ERR_SECRET_TOO_LARGE

            # Interior-NUL rejection BEFORE crossing FFI
            for label, fn in [
                ("engine_uri", lambda: api.client_handle(f"http://127.0.0.1:{port}/query\x00evil")),
                ("provider_uri", lambda: cli_sec.set_secret("env://BAD\x00KEY", b"val")),
                ("field_name", lambda: api.query_builder().select("ver\x00sion")),
            ]:
                try:
                    fn()
                    raise AssertionError(f"{name}: interior-NUL in {label} was not rejected")
                except ValueError:
                    pass

        scope_h, _ = api.boot_scope_handle("py-managed-scope", "urn:ckx:scope:py:managed")
        assert scope_h.status().phase == ld.DAGGER_SCOPE_PHASE_SERVING
        scope_h.close()
        scope_h.close()
        try:
            scope_h.status()
            raise AssertionError(f"{name}: DaggerScope use-after-close did not raise")
        except RuntimeError:
            pass

        # Drop managed handles without calling close() and verify gc.collect() finalizes cleanly
        unclosed_cli = api.client_handle(f"http://127.0.0.1:{port}/query")
        unclosed_qb = api.query_builder()
        unclosed_tok = api.cancel_token()
        unclosed_scope, _ = api.boot_scope_handle("py-gc-scope", "urn:ckx:scope:py:gc")
        unclosed_sec = unclosed_cli.set_secret("env://GC_SECRET", b"gc-val")
        del unclosed_sec, unclosed_scope, unclosed_tok, unclosed_qb, unclosed_cli
        gc.collect()

        # 6. Resilience: RetryPolicy, CircuitBreaker, fail-closed security codes
        for code in range(0, 18):
            assert ld.is_retryable_status(code) == (code == ld.DAGGER_ERR_IO)

        rp = ld.RetryPolicy(max_attempts=4, base_delay_ms=10, max_delay_ms=25)
        assert rp.compute_delay_s(1) == 0.01
        assert rp.compute_delay_s(2) == 0.02
        assert rp.compute_delay_s(3) == 0.025

        now = [100.0]
        cb = ld.CircuitBreaker(failure_threshold=2, open_duration_s=5.0, clock_fn=lambda: now[0])
        assert cb.state == "closed" and cb.allow_request()
        cb.record_failure()
        assert cb.state == "closed"
        cb.record_failure()
        assert cb.state == "open" and not cb.allow_request()
        now[0] += 6.0
        assert cb.allow_request() and cb.state == "half_open"
        assert not cb.allow_request()
        cb.record_success()
        assert cb.state == "closed"

        class FlakyClient:
            def __init__(self, statuses: list[int]) -> None:
                self._statuses = list(statuses)
                self.calls = 0

            def execute_graphql(self, _query: str, cancel_token: object = None) -> bytes:
                self.calls += 1
                st = self._statuses.pop(0)
                if st == ld.DAGGER_OK:
                    return b'{"data":{"ok":true}}'
                raise ld.DaggerAbiError(st, f"err {st}")

        flaky_ok = FlakyClient([ld.DAGGER_ERR_IO, ld.DAGGER_ERR_IO, ld.DAGGER_OK])
        res = ld.execute_graphql_resilient(
            flaky_ok,  # type: ignore[arg-type]
            "{version}",
            retry_policy=ld.RetryPolicy(max_attempts=3, base_delay_ms=0, max_delay_ms=0),
            sleep_fn=lambda _s: None,
        )
        assert b'"ok":true' in res and flaky_ok.calls == 3

        for sec_code in (
            ld.DAGGER_ERR_FIPS_POST_FAILED,
            ld.DAGGER_ERR_CRYPTO_POLICY_VIOLATION,
            ld.DAGGER_ERR_SLSA_UNVERIFIED,
            ld.DAGGER_ERR_SCOPE_QUARANTINED,
            ld.DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION,
            ld.DAGGER_ERR_CANCELLED,
        ):
            flaky_sec = FlakyClient([sec_code, ld.DAGGER_OK])
            try:
                ld.execute_graphql_resilient(
                    flaky_sec,  # type: ignore[arg-type]
                    "{version}",
                    retry_policy=ld.RetryPolicy(max_attempts=5, base_delay_ms=0, max_delay_ms=0),
                    sleep_fn=lambda _s: None,
                )
                raise AssertionError(f"{name}: non-retryable status {sec_code} did not fail closed")
            except ld.DaggerAbiError as exc:
                assert exc.status == sec_code
                assert flaky_sec.calls == 1, f"{name}: security status {sec_code} was retried"

        with api.client_handle(f"http://127.0.0.1:{port}/query") as res_cli:
            out = res_cli.execute_graphql_resilient("{version}", retry_policy=ld.RetryPolicy(3, 1, 5))
            assert b'"python_cabi":"ok"' in out
    finally:
        srv.shutdown()

    # Verify _ManagedHandle.close() waits for active _borrow_ptr() before invoking native destructor
    import threading
    import time as _time

    freed_at: list[float] = []
    released_at: list[float] = []

    class _FakeLib:
        def fake_free(self, _ptr: object) -> None:
            freed_at.append(_time.monotonic())

    class _FakeApi:
        lib = _FakeLib()

    h = ld._ManagedHandle(_FakeApi(), ld.c_void_p(0x1234), "fake_free")  # type: ignore[arg-type]
    entered = threading.Event()
    closer_done = threading.Event()

    def _borrower() -> None:
        with h._borrow_ptr():
            entered.set()
            _time.sleep(0.05)
            released_at.append(_time.monotonic())

    def _closer() -> None:
        h.close()
        closer_done.set()

    tb = threading.Thread(target=_borrower)
    tc = threading.Thread(target=_closer)
    tb.start()
    assert entered.wait(timeout=1.0)
    tc.start()
    tb.join(timeout=2.0)
    tc.join(timeout=2.0)
    assert closer_done.is_set()
    assert len(freed_at) == 1 and len(released_at) == 1
    assert freed_at[0] >= released_at[0], "native free ran while _borrow_ptr was still active"

    print(f"PASS: Python universal C ABI suite on {name} ({lib_path.name})")


def run_live(name: str, lib_path: Path) -> None:
    import os

    port = os.environ["DAGGER_SESSION_PORT"]
    api = ld.LibDagger(lib_path)
    api.init(profile=ld.DAGGER_CRYPTO_CNSA2_STRICT, require_fips_post=False)
    with api.client_session(f"http://127.0.0.1:{port}/query") as client:
        v_resp = api.execute_graphql(client, "{version}").decode("utf-8")
        assert "v1.0.0" in v_resp, f"unexpected version response: {v_resp}"
        d_resp = api.execute_graphql(
            client,
            '{directory{withNewFile(path:"py.txt",contents:"py-cabi-live"){file(path:"py.txt"){contents}}}}',
        ).decode("utf-8")
        assert "py-cabi-live" in d_resp, f"unexpected dir response: {d_resp}"
        print(f"LIVE PASS: Python -> {name} -> Dagger engine ({v_resp.strip()})")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", help="Run against live DAGGER_SESSION_PORT")
    args = parser.parse_args()

    ext = shared_ext()
    rust_lib = REPO_ROOT / f"client-core/rust/target-cabi/debug/liblibdagger_ffi.{ext}"
    zig_lib = REPO_ROOT / f"client-core/zig/libdagger-zig/zig-out/lib/libdagger_zig.{ext}"

    if args.live:
        run_live("rust-ffi", rust_lib)
        run_live("zig-cabi", zig_lib)
    else:
        run_suite_for_lib("rust-ffi", rust_lib)
        run_suite_for_lib("zig-cabi", zig_lib)
        print("UNIVERSAL PYTHON C ABI SUITE: 2/2 IMPLEMENTATIONS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
