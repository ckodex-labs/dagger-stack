#!/usr/bin/env python3
"""Universal C ABI verification proving Python loads BOTH Rust and Zig shared libraries identically."""

from __future__ import annotations

import argparse
import ctypes
import gc
import json
import select
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import libdagger_client as ld  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


def shared_ext() -> str:
    if sys.platform == "win32":
        return "dll"
    if sys.platform == "darwin":
        return "dylib"
    return "so"


def wait_client_ready(api: ld.LibDagger, client: ctypes.c_void_p | ld.DaggerClient, timeout_ms: int) -> bool:
    if sys.platform == "win32":
        handle = client.wait_handle() if isinstance(client, ld.DaggerClient) else api.wait_handle(client)
        if not handle:
            return False
        rc = ctypes.windll.kernel32.WaitForSingleObject(ctypes.c_void_p(handle), int(timeout_ms))
        return rc == 0
    pfd = client.poll_fd() if isinstance(client, ld.DaggerClient) else int(api.lib.dagger_client_poll_fd(client))
    poller = select.poll()
    poller.register(pfd, select.POLLIN)
    ready = poller.poll(timeout_ms)
    return bool(ready and (ready[0][1] & select.POLLIN))


def run_suite_for_lib(name: str, lib_path: Path) -> None:
    if not lib_path.exists():
        raise FileNotFoundError(f"Missing shared library for {name}: {lib_path}")

    api = ld.LibDagger(lib_path)
    assert api.abi_version() == 0x00010200, f"{name}: bad abi_version"

    # 1. Fail-closed FIPS POST test + bad struct_size / unknown flags / NULL pointers
    try:
        api.init(simulate_post_failure=True)
        raise AssertionError(f"{name}: FIPS POST failure was not rejected")
    except ld.DaggerAbiError as exc:
        assert exc.status == ld.DAGGER_ERR_FIPS_POST_FAILED

    err_abi = ctypes.c_void_p()
    bad_init = ld.DaggerInitOptions(struct_size=0, flags=0, crypto_profile=ld.DAGGER_CRYPTO_CNSA2_STRICT, require_fips_post=True)
    assert api.lib.dagger_init(ctypes.byref(bad_init), ctypes.byref(err_abi)) == ld.DAGGER_ERR_STRUCT_SIZE
    api.lib.dagger_error_free(err_abi)
    err_abi = ctypes.c_void_p()
    bad_init.struct_size = ctypes.sizeof(ld.DaggerInitOptions)
    bad_init.flags = 0x1
    assert api.lib.dagger_init(ctypes.byref(bad_init), ctypes.byref(err_abi)) == ld.DAGGER_ERR_UNKNOWN_FLAGS
    api.lib.dagger_error_free(err_abi)
    err_abi = ctypes.c_void_p()
    assert api.lib.dagger_init(None, ctypes.byref(err_abi)) == ld.DAGGER_ERR_INVALID_ARG
    api.lib.dagger_error_free(err_abi)
    err_abi = ctypes.c_void_p()
    bad_scope_ptr = ctypes.c_void_p()
    bad_scope_rcpt = ld.DaggerBytes()
    assert api.lib.dagger_scope_boot(None, ctypes.byref(bad_scope_ptr), ctypes.byref(bad_scope_rcpt), ctypes.byref(err_abi)) in (
        ld.DAGGER_ERR_INVALID_ARG,
        ld.DAGGER_ERR_FIPS_POST_FAILED,
    )
    api.lib.dagger_bytes_free(ctypes.byref(bad_scope_rcpt))
    api.lib.dagger_error_free(err_abi)

    # 2. Strict CNSA 2.0 init & truthful fips_status (debug non-FIPS fails closed when require_fips_post=True)
    try:
        api.init(profile=ld.DAGGER_CRYPTO_CNSA2_STRICT, simulate_post_failure=False, require_fips_post=True)
        raise AssertionError(f"{name}: non-FIPS debug build must reject require_fips_post=True")
    except ld.DaggerAbiError as exc:
        assert exc.status == ld.DAGGER_ERR_FIPS_POST_FAILED

    api.init(profile=ld.DAGGER_CRYPTO_CNSA2_STRICT, simulate_post_failure=False, require_fips_post=False)
    info = api.fips_status()
    assert (not info.post_verified) and info.fips_version == 0

    err_abi = ctypes.c_void_p()
    bad_sopts = ld.DaggerScopeOptions(struct_size=16, flags=0)
    assert api.lib.dagger_scope_boot(ctypes.byref(bad_sopts), ctypes.byref(bad_scope_ptr), ctypes.byref(bad_scope_rcpt), ctypes.byref(err_abi)) == ld.DAGGER_ERR_STRUCT_SIZE
    api.lib.dagger_bytes_free(ctypes.byref(bad_scope_rcpt))
    api.lib.dagger_error_free(err_abi)
    err_abi = ctypes.c_void_p()
    bad_sopts.struct_size = ctypes.sizeof(ld.DaggerScopeOptions)
    bad_sopts.flags = 0x42
    assert api.lib.dagger_scope_boot(ctypes.byref(bad_sopts), ctypes.byref(bad_scope_ptr), ctypes.byref(bad_scope_rcpt), ctypes.byref(err_abi)) == ld.DAGGER_ERR_UNKNOWN_FLAGS
    api.lib.dagger_bytes_free(ctypes.byref(bad_scope_rcpt))
    api.lib.dagger_error_free(err_abi)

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

            assert wait_client_ready(api, client, 500)

            ev_arr = (ld.DaggerEvent * 2)()
            count = ctypes.c_size_t(0)
            assert api.lib.dagger_client_drain_events(client, ev_arr, 2, ctypes.byref(count), ctypes.byref(err)) == ld.DAGGER_OK
            assert count.value == 1
            assert b'"python_cabi":"ok"' in ev_arr[0].payload.to_bytes()
            api.lib.dagger_bytes_free(ctypes.byref(ev_arr[0].payload))

            # LIBDAGGER_1.2: wait_handle (0 on POSIX) + non-blocking eval_submit
            if sys.platform != "win32":
                assert api.wait_handle(client) == 0
            sub_req_id = api.eval_submit(client, "{version}")
            assert sub_req_id > 0
            assert wait_client_ready(api, client, 5000)
            sub_ev_arr = (ld.DaggerEvent * 2)()
            sub_count = ctypes.c_size_t(0)
            assert api.lib.dagger_client_drain_events(client, sub_ev_arr, 2, ctypes.byref(sub_count), ctypes.byref(err)) == ld.DAGGER_OK
            assert sub_count.value == 1
            assert int(sub_ev_arr[0].request_id) == sub_req_id
            assert int(sub_ev_arr[0].status) == ld.DAGGER_OK
            assert b'"python_cabi":"ok"' in sub_ev_arr[0].payload.to_bytes()
            api.lib.dagger_bytes_free(ctypes.byref(sub_ev_arr[0].payload))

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

            # Negative SLSA checks: tampered sig, Ed25519 downgrade, unpinned trustedSigners
            with tempfile.TemporaryDirectory(prefix="ckx-py-slsa-") as tmp_dir:
                raw_bundle_text = (REPO_ROOT / "specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json").read_text(encoding="utf-8")
                bundle_obj = json.loads(raw_bundle_text)
                if "signatureHex" in bundle_obj and isinstance(bundle_obj["signatureHex"], str):
                    s = bundle_obj["signatureHex"]
                    bundle_obj["signatureHex"] = ("1" if s[0] == "0" else "0") + s[1:]
                elif "signature_hex" in bundle_obj and isinstance(bundle_obj["signature_hex"], str):
                    s = bundle_obj["signature_hex"]
                    bundle_obj["signature_hex"] = ("1" if s[0] == "0" else "0") + s[1:]
                else:
                    bundle_obj["messageSignature"] = {"signature": "AAAA"}
                tampered_path = Path(tmp_dir) / "tampered.json"
                tampered_path.write_text(json.dumps(bundle_obj), encoding="utf-8")
                vopts_t = ld.DaggerVerifyOptions(
                    struct_size=ctypes.sizeof(ld.DaggerVerifyOptions),
                    flags=0,
                    artifact_digest_ref=valid_ref,
                    bundle_path=str(tampered_path).encode("utf-8"),
                    trusted_root_path=root_fix,
                    require_offline=True,
                )
                rc_t = api.lib.dagger_verify_artifact(client, ctypes.byref(vopts_t), ctypes.byref(err))
                api.lib.dagger_error_free(err)
                err = ctypes.c_void_p()
                assert rc_t in (ld.DAGGER_ERR_SLSA_UNVERIFIED, ld.DAGGER_ERR_CRYPTO_POLICY_VIOLATION)

                downgrade_path = Path(tmp_dir) / "downgrade-ed25519.json"
                downgrade_path.write_text(raw_bundle_text.replace("ML-DSA-87", "Ed25519"), encoding="utf-8")
                vopts_d = ld.DaggerVerifyOptions(
                    struct_size=ctypes.sizeof(ld.DaggerVerifyOptions),
                    flags=0,
                    artifact_digest_ref=valid_ref,
                    bundle_path=str(downgrade_path).encode("utf-8"),
                    trusted_root_path=root_fix,
                    require_offline=True,
                )
                rc_d = api.lib.dagger_verify_artifact(client, ctypes.byref(vopts_d), ctypes.byref(err))
                api.lib.dagger_error_free(err)
                err = ctypes.c_void_p()
                assert rc_d in (ld.DAGGER_ERR_SLSA_UNVERIFIED, ld.DAGGER_ERR_CRYPTO_POLICY_VIOLATION)

                root_obj = json.loads((REPO_ROOT / "specs/conformance/airgap-fixtures/trusted-root.json").read_text(encoding="utf-8"))
                root_obj["trustedSigners"] = []
                unpinned_path = Path(tmp_dir) / "unpinned-root.json"
                unpinned_path.write_text(json.dumps(root_obj), encoding="utf-8")
                vopts_u = ld.DaggerVerifyOptions(
                    struct_size=ctypes.sizeof(ld.DaggerVerifyOptions),
                    flags=0,
                    artifact_digest_ref=valid_ref,
                    bundle_path=bundle_fix,
                    trusted_root_path=str(unpinned_path).encode("utf-8"),
                    require_offline=True,
                )
                rc_u = api.lib.dagger_verify_artifact(client, ctypes.byref(vopts_u), ctypes.byref(err))
                api.lib.dagger_error_free(err)
                err = ctypes.c_void_p()
                assert rc_u in (ld.DAGGER_ERR_SLSA_UNVERIFIED, ld.DAGGER_ERR_CRYPTO_POLICY_VIOLATION)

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
                assert exc.receipt_json and "init_failed" in exc.receipt_json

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
                # Scoped execution on cancelled scope MUST preserve cancel_rcpt on DaggerAbiError
                try:
                    api.execute_graphql_scoped(client, scope, "{version}")
                    raise AssertionError(f"{name}: cancelled scoped execution did not fail")
                except ld.DaggerAbiError as exc:
                    assert exc.status in (ld.DAGGER_ERR_CANCELLED, ld.DAGGER_ERR_SCOPE_DRAINING, ld.DAGGER_ERR_SCOPE_QUARANTINED)
                    assert exc.receipt_json and "cancelled_action" in exc.receipt_json, f"{name}: missing cancelled_action receipt: {exc.receipt_json}"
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

        scope_h, _ = api.boot_scope_handle(
            "py-managed-scope",
            "urn:ckx:scope:py:managed",
            deadline_ms=5000,
            budget_steps=10,
            budget_wall_ms=5000,
            budget_output_bytes=4096,
            capability_lock_sha384="a" * 96,
            policy_bundle_sha384="b" * 96,
        )
        assert scope_h.status().phase == ld.DAGGER_SCOPE_PHASE_SERVING
        # I1: pool & network escalation
        for esc_label, esc_kwargs, expected_st in [
            ("I1 pool", {"allowed_pool": ld.DAGGER_POOL_PROTECTED_RW}, ld.DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION),
            ("I1 net", {"allow_network": True}, ld.DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION),
            ("I2 deadline", {"deadline_ms": 999999}, ld.DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION),
            ("I3 budget", {"budget_steps": 999}, ld.DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED),
        ]:
            try:
                scope_h.derive("py-bad-child", "urn:ckx:scope:py:bad", **esc_kwargs)
                raise AssertionError(f"{name}: {esc_label} was not rejected")
            except ld.DaggerAbiError as exc:
                assert exc.status == expected_st, f"{name}: {esc_label} got {exc.status}"

        # I5: 4 missed heartbeats auto-cancels child; I4 blocks derive after cancel
        child_h = scope_h.derive("py-child-hb", "urn:ckx:scope:py:hb", deadline_ms=2000, budget_steps=2, budget_wall_ms=2000, budget_output_bytes=512)
        for _ in range(3):
            child_h.heartbeat(acked=False)
        assert (not child_h.status().cancelled) and child_h.status().heartbeat_missed == 3
        child_h.heartbeat(acked=False)
        assert child_h.status().cancelled
        try:
            child_h.derive("py-grandchild", "urn:ckx:scope:py:gc2", deadline_ms=100, budget_steps=1, budget_wall_ms=100, budget_output_bytes=64)
            raise AssertionError(f"{name}: I4 derive after cancel was not rejected")
        except ld.DaggerAbiError as exc:
            assert exc.status == ld.DAGGER_ERR_SCOPE_DRAINING
        child_h.close()

        # I5: remote_revoked cancels scope
        rev_h, _ = api.boot_scope_handle("py-rev", "urn:ckx:scope:py:rev")
        rev_h.heartbeat(acked=True, remote_revoked=True)
        assert rev_h.status().cancelled
        rev_h.close()

        scope_h.close()
        scope_h.close()
        try:
            scope_h.status()
            raise AssertionError(f"{name}: DaggerScope use-after-close did not raise")
        except RuntimeError:
            pass

        # drain_events(0) and pre-cancelled CancelToken
        with api.client_handle(f"http://127.0.0.1:{port}/query") as d_cli:
            assert d_cli.drain_events(0) == []
            if sys.platform != "win32":
                assert d_cli.wait_handle() == 0
            m_req_id = d_cli.eval_submit("{version}")
            assert m_req_id > 0
            assert wait_client_ready(api, d_cli, 5000)
            m_evs = d_cli.drain_events(4)
            assert len(m_evs) == 1 and m_evs[0][0] == m_req_id and m_evs[0][1] == ld.DAGGER_OK
            with api.cancel_token() as pre_tok:
                pre_tok.cancel()
                c_req_id = d_cli.eval_submit("{version}", cancel_token=pre_tok)
                assert c_req_id > m_req_id
                assert wait_client_ready(api, d_cli, 5000)
                c_evs = d_cli.drain_events(4)
                assert len(c_evs) == 1 and c_evs[0][0] == c_req_id and c_evs[0][1] == ld.DAGGER_ERR_CANCELLED
                try:
                    d_cli.execute_graphql("{version}", cancel_token=pre_tok)
                    raise AssertionError(f"{name}: pre-cancelled token did not fail")
                except ld.DaggerAbiError as exc:
                    assert exc.status == ld.DAGGER_ERR_CANCELLED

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

        # Invalid resilience constructor arguments
        for bad_ctor in (
            lambda: ld.RetryPolicy(max_attempts=0),
            lambda: ld.RetryPolicy(max_attempts=1, base_delay_ms=-1),
            lambda: ld.RetryPolicy(max_attempts=1, base_delay_ms=10, max_delay_ms=5),
            lambda: ld.CircuitBreaker(failure_threshold=0),
            lambda: ld.CircuitBreaker(failure_threshold=1, open_duration_s=-0.1),
        ):
            try:
                bad_ctor()
                raise AssertionError(f"{name}: invalid resilience ctor arg did not raise ValueError")
            except ValueError:
                pass

        rp = ld.RetryPolicy(max_attempts=4, base_delay_ms=10, max_delay_ms=25)
        assert rp.compute_delay_s(1) == 0.01
        assert rp.compute_delay_s(2) == 0.02
        assert rp.compute_delay_s(3) == 0.025

        now = [100.0]
        cb = ld.CircuitBreaker(failure_threshold=2, open_duration_s=5.0, clock_fn=lambda: now[0])
        assert cb.state == "closed" and cb.allow_request()
        cb.release_probe()  # no-op in closed
        cb.record_failure()
        assert cb.state == "closed"
        cb.record_failure()
        assert cb.state == "open" and not cb.allow_request()
        cb.release_probe()  # no-op in open
        now[0] += 6.0
        assert cb.allow_request() and cb.state == "half_open"
        assert not cb.allow_request()
        cb.release_probe()
        assert cb.state == "half_open"
        assert cb.allow_request()
        assert not cb.allow_request()
        cb.record_failure()
        assert cb.state == "open"
        now[0] += 6.0
        assert cb.allow_request() and cb.state == "half_open"
        cb.record_success()
        assert cb.state == "closed"

        # Concurrent probe race in half_open: exactly 1 of 8 threads wins the probe slot
        race_cb = ld.CircuitBreaker(failure_threshold=1, open_duration_s=0.0, clock_fn=lambda: now[0])
        race_cb.record_failure()
        assert race_cb.state == "open"
        barrier = threading.Barrier(8)
        winners = [0]
        w_lock = threading.Lock()

        def _race() -> None:
            barrier.wait()
            if race_cb.allow_request():
                with w_lock:
                    winners[0] += 1

        threads = [threading.Thread(target=_race) for _ in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=2.0)
        assert winners[0] == 1, f"{name}: expected 1 half_open probe winner, got {winners[0]}"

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
        expected_ver = os.environ.get("EXPECTED_DAGGER_VERSION", "v1.0.")
        assert expected_ver in v_resp, f"unexpected version response: {v_resp} (expected {expected_ver})"
        d_resp = api.execute_graphql(
            client,
            '{directory{withNewFile(path:"py.txt",contents:"py-cabi-live"){file(path:"py.txt"){contents}}}}',
        ).decode("utf-8")
        assert "py-cabi-live" in d_resp, f"unexpected dir response: {d_resp}"
        print(f"LIVE PASS: Python -> {name} -> Dagger engine ({v_resp.strip()})")


def run_cross_library_affinity_test(rust_lib: Path, zig_lib: Path) -> None:
    if not rust_lib.exists() or not zig_lib.exists():
        return
    rust_api = ld.LibDagger(rust_lib)
    zig_api = ld.LibDagger(zig_lib)
    rust_api.init(profile=ld.DAGGER_CRYPTO_CNSA2_STRICT, simulate_post_failure=False, require_fips_post=False)
    zig_api.init(profile=ld.DAGGER_CRYPTO_CNSA2_STRICT, simulate_post_failure=False, require_fips_post=False)
    with rust_api.client_handle("http://127.0.0.1:1/query") as rust_cli, zig_api.cancel_token() as zig_tok:
        for label, fn in (
            ("execute_graphql", lambda: rust_cli.execute_graphql("{version}", cancel_token=zig_tok)),
            ("eval_submit", lambda: rust_cli.eval_submit("{version}", cancel_token=zig_tok)),
        ):
            try:
                fn()
                raise AssertionError(f"cross-lib: {label} accepted foreign CancelToken")
            except ValueError:
                pass
        with zig_tok._borrow_ptr() as foreign_raw_ptr:
            for label, fn in (
                ("raw execute_graphql", lambda: rust_cli.execute_graphql("{version}", cancel_token=foreign_raw_ptr)),
                ("raw eval_submit", lambda: rust_cli.eval_submit("{version}", cancel_token=foreign_raw_ptr)),
            ):
                try:
                    fn()
                    raise AssertionError(f"cross-lib: {label} accepted foreign raw cancel_token pointer")
                except ValueError:
                    pass
    print("PASS: Python cross-library cancel_token affinity rejection (typed + raw pointer)")


def run_pure_unit_tests() -> None:
    """Pure Python unit tests for GraphQL error parsing, session URI, SessionConfig, and cache presets."""
    # parse_session_port_uri: positive + negative
    assert ld.parse_session_port_uri("8080") == "http://127.0.0.1:8080/query"
    assert ld.parse_session_port_uri(" 65535 ") == "http://127.0.0.1:65535/query"
    assert ld.parse_session_port_uri("1") == "http://127.0.0.1:1/query"
    for bad_port in ("", "   ", "0", "65536", "-1", "not-a-port", "8080\x00", "80a0", "8080.0"):
        try:
            ld.parse_session_port_uri(bad_port)
            raise AssertionError(f"parse_session_port_uri accepted bad input {bad_port!r}")
        except ValueError:
            pass

    # SessionConfig: positive + negative
    cfg = ld.SessionConfig(workdir_path="/workspace", load_workspace_modules=True, connect_timeout_s=10.0, execute_timeout_s=60.0)
    assert cfg.workdir_path == "/workspace" and cfg.load_workspace_modules is True
    for bad_cfg in (
        lambda: ld.SessionConfig(connect_timeout_s=0.0),
        lambda: ld.SessionConfig(connect_timeout_s=-1.0),
        lambda: ld.SessionConfig(execute_timeout_s=0.0),
        lambda: ld.SessionConfig(execute_timeout_s=-5.0),
    ):
        try:
            bad_cfg()
            raise AssertionError("SessionConfig accepted invalid timeout")
        except ValueError:
            pass

    # parse_graphql_errors + DaggerGraphQLError: positive + negative
    assert ld.parse_graphql_errors(b'{"data":{"version":"v1.0.1"}}') == []
    assert ld.parse_graphql_errors('{"errors":[]}') == []
    errs = ld.parse_graphql_errors(
        {
            "errors": [
                {
                    "message": "container failed",
                    "locations": [{"line": 2, "column": 5}],
                    "path": ["container", "from", 0],
                    "extensions": {"code": "EXEC_ERROR"},
                }
            ]
        }
    )
    assert len(errs) == 1
    assert errs[0].message == "container failed"
    assert errs[0].locations == (ld.GraphQLErrorLocation(line=2, column=5),)
    assert errs[0].path == ("container", "from", 0)
    assert errs[0].extensions == {"code": "EXEC_ERROR"}
    msg_err = ld.GraphQLErrorMessage(message=errs[0].message, locations=errs[0].locations, path=errs[0].path)
    assert msg_err.message == "container failed"
    gql_exc = ld.DaggerGraphQLError(errs)
    assert "container failed" in str(gql_exc) and len(gql_exc.errors) == 1

    for bad_payload in (
        "{not-json",
        "[]",
        '{"errors":"bad"}',
        '{"errors":[123]}',
        '{"errors":[{"message":""}]}',
        '{"errors":[{"message":"x","locations":[{"line":true,"column":1}]}]}',
        '{"errors":[{"message":"x","path":[{}]}]}',
        '{"errors":[{"message":"x","extensions":"bad"}]}',
    ):
        try:
            ld.parse_graphql_errors(bad_payload)
            raise AssertionError(f"parse_graphql_errors accepted malformed payload: {bad_payload}")
        except ValueError:
            pass

    # CacheSharingMode, build_cache_key, CacheMountSpec, and all 9 standard presets
    assert ld.build_cache_key("cargo-registry") == "ckx-cache:cargo-registry"
    assert ld.build_cache_key("cargo-registry", namespace="ci", version="v1") == "ckx-cache:ci:cargo-registry:v1"
    for bad_key in (
        lambda: ld.build_cache_key(""),
        lambda: ld.build_cache_key("bad:key"),
        lambda: ld.build_cache_key("bad key"),
        lambda: ld.build_cache_key("bad/key"),
        lambda: ld.build_cache_key("bad\x00key"),
        lambda: ld.build_cache_key("ok", namespace=" "),
        lambda: ld.build_cache_key("ok", version="v:1"),
    ):
        try:
            bad_key()
            raise AssertionError("build_cache_key accepted invalid segment")
        except ValueError:
            pass

    for bad_mount in (
        lambda: ld.CacheMountSpec(name="x", path="relative/path"),
        lambda: ld.CacheMountSpec(name="x", path=""),
        lambda: ld.CacheMountSpec(name="x", path="/cache/../escape"),
        lambda: ld.CacheMountSpec(name="x", path="/cache\x00bad"),
        lambda: ld.CacheMountSpec(name="x", path="/cache", sharing="INVALID"),  # type: ignore[arg-type]
    ):
        try:
            bad_mount()
            raise AssertionError("CacheMountSpec accepted invalid mount")
        except ValueError:
            pass

    presets = [
        ld.cargo_registry_cache("ci", "v1"),
        ld.cargo_git_cache("ci", "v1"),
        ld.cargo_target_cache("ci", "v1"),
        ld.go_mod_cache("ci", "v1"),
        ld.go_build_cache("ci", "v1"),
        ld.zig_global_cache("ci", "v1"),
        ld.dotnet_nuget_cache("ci", "v1"),
        ld.swift_pm_cache("ci", "v1"),
        ld.pip_cache("ci", "v1"),
    ]
    assert len(presets) == 9
    for spec in presets:
        assert spec.path.startswith("/")
        assert spec.key().startswith("ckx-cache:ci:")
        assert spec.key().endswith(":v1")
        assert isinstance(spec.sharing, ld.CacheSharingMode)

    assert hasattr(ld.DaggerClient, "eval_submit")
    assert callable(ld.open_bundled)

    # find_bundled_library: positive via DAGGER_LIB_PATH + negative fail-closed
    import os

    old_lib = os.environ.get("DAGGER_LIB_PATH")
    old_home = os.environ.get("HOME")
    try:
        with tempfile.TemporaryDirectory(prefix="ckx-py-bundle-") as tmp_dir:
            fake_lib = Path(tmp_dir) / "liblibdagger_ffi.dylib"
            fake_lib.write_bytes(b"")
            os.environ["DAGGER_LIB_PATH"] = str(fake_lib)
            os.environ["HOME"] = tmp_dir
            assert ld.find_bundled_library("rust") == fake_lib

            os.environ.pop("DAGGER_LIB_PATH", None)
            try:
                ld.find_bundled_library("rust")
                raise AssertionError("find_bundled_library did not fail closed when missing")
            except FileNotFoundError as exc:
                assert "https://ckodex-labs.github.io/dagger-stack/" in str(exc)

            try:
                ld.find_bundled_library("unknown-backend")
                raise AssertionError("find_bundled_library accepted unknown backend")
            except ValueError:
                pass
    finally:
        if old_lib is None:
            os.environ.pop("DAGGER_LIB_PATH", None)
        else:
            os.environ["DAGGER_LIB_PATH"] = old_lib
        if old_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = old_home

    print("PASS: Python pure unit tests (GraphQL errors, session URI, SessionConfig, cache presets, bundled lib)")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", help="Run against live DAGGER_SESSION_PORT")
    parser.add_argument("--rust-lib", type=Path, help="Override path to Rust libdagger_ffi shared library")
    parser.add_argument("--zig-lib", type=Path, help="Override path to Zig libdagger_zig shared library")
    parser.add_argument("--rust-only", action="store_true", help="Run only Rust backend checks")
    parser.add_argument("--unit-only", action="store_true", help="Run only pure Python unit tests without native libs")
    args = parser.parse_args()

    if args.unit_only:
        run_pure_unit_tests()
        return 0

    run_pure_unit_tests()

    ext = shared_ext()
    if sys.platform == "win32":
        default_rust_lib = REPO_ROOT / f"client-core/rust/target-cabi/debug/libdagger_ffi.{ext}"
        default_zig_lib = REPO_ROOT / f"client-core/zig/libdagger-zig/zig-out/bin/dagger_zig.{ext}"
    else:
        default_rust_lib = REPO_ROOT / f"client-core/rust/target-cabi/debug/liblibdagger_ffi.{ext}"
        default_zig_lib = REPO_ROOT / f"client-core/zig/libdagger-zig/zig-out/lib/libdagger_zig.{ext}"

    rust_lib = args.rust_lib if args.rust_lib else default_rust_lib
    zig_lib = args.zig_lib if args.zig_lib else default_zig_lib

    if args.live:
        run_live("rust-ffi", rust_lib)
        if not args.rust_only:
            run_live("zig-cabi", zig_lib)
    else:
        run_suite_for_lib("rust-ffi", rust_lib)
        if not args.rust_only:
            run_suite_for_lib("zig-cabi", zig_lib)
            run_cross_library_affinity_test(rust_lib, zig_lib)
            print("UNIVERSAL PYTHON C ABI SUITE: 2/2 IMPLEMENTATIONS PASSED")
        else:
            print("RUST-ONLY PYTHON C ABI SUITE: PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
