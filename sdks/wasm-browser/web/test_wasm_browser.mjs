#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  CircuitBreaker,
  DaggerWasmKernel,
  MAX_WASM_INPUT_BYTES,
  RetryPolicy,
  executeWithResilience,
  isRetryableHttpStatus,
} from "./dagger-wasm.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "../../..");
const WASM_PATH = resolve(
  HERE,
  "../kernel/target-wasm/wasm32-unknown-unknown/release/dagger_browser_kernel.wasm"
);

async function loadKernel() {
  const bytes = readFileSync(WASM_PATH);
  return DaggerWasmKernel.loadFromBytes(bytes);
}

async function runOfflineTests() {
  const kernel = await loadKernel();

  const info = kernel.info();
  assert.equal(info.ok, true);
  assert.equal(info.target, "wasm32-unknown-unknown");
  assert.equal(info.crypto_profile, "CNSA-2.0-STRICT");
  assert.equal(info.upstream_dagger_tag, "v1.0.0-beta.32");

  // 1. Embedded Microsoft regorus evaluation inside V8 WASM
  const goodCrypto = {
    zone: "Z3-sdks-services",
    tls_version: "TLSv1.3",
    tls_ciphers: ["TLS_AES_256_GCM_SHA384"],
    kex_groups: ["MLKEM1024"],
    signature_entries: [{ algorithm: "ML-DSA-87", usage: "receipt" }],
    hash_algorithms: ["SHA-384"],
    dependencies: ["ml-dsa", "regorus"],
    fips_post_verified: true,
    fips_version: 30000,
  };
  const rOk = kernel.evalRego("crypto", goodCrypto);
  assert.equal(rOk.admitted, true);
  assert.equal(rOk.state_vector.coherence, "Coherent");

  const rTls12 = kernel.evalRego("crypto", { ...goodCrypto, tls_version: "TLSv1.2" });
  assert.equal(rTls12.admitted, false);
  assert.equal(rTls12.state_vector.coherence, "Decoherent");

  const rCdx17 = kernel.evalRego("supply_chain", {
    build: { offline: true },
    sbom: { formats: ["spdx-2.3", "cyclonedx-1.7"], components: [] },
    dagger_lock: { references: [] },
    anti_violations: [],
  });
  assert.equal(rCdx17.admitted, true);

  const rCdx15 = kernel.evalRego("supply_chain", {
    build: { offline: true },
    sbom: { formats: ["spdx-2.3", "cyclonedx-1.5"], components: [] },
    dagger_lock: { references: [] },
    anti_violations: [],
  });
  assert.equal(rCdx15.admitted, false);

  // 2. GraphQL DAG query builders + mutable tag block
  const qVer = kernel.buildJobQuery({ job: "version" });
  assert.equal(qVer.ok, true);
  assert.equal(qVer.graphql, "{version}");

  const qMut = kernel.buildJobQuery({
    job: "hardened_container_plan",
    image: "node:22-alpine",
    cmd: ["id"],
    cache_key: "bad",
  });
  assert.equal(qMut.ok, false);

  const qPinned = kernel.buildJobQuery({
    job: "hardened_container_plan",
    image:
      "registry.internal.corp/toolchains/rust-hardened@sha256:0000000000000000000000000000000000000000000000000000000000000000",
    cmd: ["cargo", "test", "--offline"],
    cache_key: "rust-locked-v1",
  });
  assert.equal(qPinned.ok, true);
  assert.match(qPinned.graphql, /disableDaggerInDagger:true/);

  // 3. Policy URI checks (secret:// + reject tcp://)
  assert.equal(
    kernel.validatePolicyUri({ kind: "secret", uri: "vault://secret/ci.token", byte_len: 32 }).valid,
    true
  );
  assert.equal(
    kernel.validatePolicyUri({ kind: "secret", uri: "RAW_SECRET", byte_len: 32 }).valid,
    false
  );
  assert.equal(
    kernel.validatePolicyUri({ kind: "engine", uri: "tcp://10.0.0.5:1234" }).valid,
    false
  );
  assert.equal(
    kernel.validatePolicyUri({ kind: "engine", uri: "tls://engine.internal:1234" }).valid,
    true
  );

  // 4. Sovereign Trace & Cache-Diff Studio inside V8 WASM
  const h = (c) => c.repeat(96);
  const baseRun = {
    run_id: "wasm-base",
    trace_id: "trace-wasm-1",
    workspace: "dagger-stack",
    policy_epoch: "epoch-2026-04",
    trust_epoch: "trust-2026-04",
    spans: [
      {
        span_id: "s1", parent_span_id: null, operation: "fetch-src",
        vertex_digest_sha384: h("a"), input_digest_sha384: h("1"),
        policy_epoch: "epoch-2026-04", trust_epoch: "trust-2026-04",
        trust_tier: "protected-rw", cached: true, start_ms: 0, end_ms: 100, status_ok: true,
      },
      {
        span_id: "s2", parent_span_id: "s1", operation: "cargo-build",
        vertex_digest_sha384: h("b"), input_digest_sha384: h("2"),
        policy_epoch: "epoch-2026-04", trust_epoch: "trust-2026-04",
        trust_tier: "protected-rw", cached: true, start_ms: 100, end_ms: 500, status_ok: true,
      },
    ],
  };
  const ana = kernel.analyzeTrace(baseRun);
  assert.equal(ana.ok, true);
  assert.equal(ana.summary.critical_path_ms, 500);
  assert.equal(ana.summary.cache_hit_ratio_bps, 10000);

  const candRun = {
    ...baseRun,
    run_id: "wasm-cand",
    policy_epoch: "epoch-2026-05",
    spans: baseRun.spans.map((s) => ({ ...s, policy_epoch: "epoch-2026-05", cached: false })),
  };
  const diff = kernel.diffTraces(baseRun, candRun);
  assert.equal(diff.ok, true);
  assert.equal(diff.report.root_cause_misses.length, 1);
  assert.equal(diff.report.root_cause_misses[0].cause, "POLICY_EPOCH_CHANGED");

  const badRun = { ...baseRun, spans: [{ ...baseRun.spans[0], start_ms: 50, end_ms: 10 }] };
  assert.equal(kernel.analyzeTrace(badRun).ok, false);

  // 5. Leased Scope Rego (I1-I12) + Four Truth Channels trace inspection in V8 WASM
  const scopeBad = kernel.evalRego("leased_scope", {
    boot: {
      scope_urn: "urn:ckx:scope:wasm-v8",
      last_shutdown_effective_cause: "quarantine",
    },
    evidence_lease: {
      effects: ["emit_receipt", "mutate_state"],
    },
  });
  assert.equal(scopeBad.admitted, false);
  assert.ok(scopeBad.denies.length >= 2);

  const scopeTrace = kernel.inspectLeasedScopeTrace({
    run_id: "wasm-scope-1",
    quarantined: true,
    evidence_merkle_root_sha384: h("f"),
    spans: [
      { operation: "scope.heartbeat", status_ok: true, leased_scope: { channel: "telemetry", invariant: "I5" } },
      { operation: "scope.cancel", status_ok: false, leased_scope: { channel: "decision", invariant: "I6", quarantined: true } },
      { operation: "scope.receipt.shutdown", status_ok: true, merkle_leaf_index: 2, leased_scope: { channel: "evidence", invariant: "I8" } },
    ],
  });
  assert.equal(scopeTrace.ok, true);
  assert.equal(scopeTrace.quarantined, true);
  assert.equal(scopeTrace.channels.telemetry, 1);
  assert.equal(scopeTrace.channels.decision, 1);
  assert.equal(scopeTrace.channels.evidence, 1);
  assert.equal(scopeTrace.merkle_anchored_spans, 1);
  assert.equal(scopeTrace.state_vector.coherence, "Decoherent");

  // 6. DoS bounds: oversized input & deeply nested JSON rejection
  const oversized = JSON.stringify({ pad: "x".repeat(MAX_WASM_INPUT_BYTES) });
  const rOversized = kernel.call("kernel_info", oversized);
  assert.equal(rOversized.ok, false);
  assert.match(rOversized.error, /MAX_WASM_INPUT_BYTES/);

  const deepArr = "[".repeat(65) + "1" + "]".repeat(65);
  const rDeep = kernel.call("eval_rego", deepArr);
  assert.equal(rDeep.ok, false);
  assert.match(rDeep.error, /MAX_JSON_DEPTH/);

  const bracesInStr = JSON.stringify({ s: "{".repeat(80) + "}".repeat(80) });
  assert.equal(kernel.call("kernel_info", bracesInStr).ok, true);

  // 7. Resilience: RetryPolicy, CircuitBreaker, AbortSignal, fail-closed HTTP codes
  assert.equal(isRetryableHttpStatus(503), true);
  assert.equal(isRetryableHttpStatus(502), true);
  assert.equal(isRetryableHttpStatus(429), true);
  assert.equal(isRetryableHttpStatus(400), false);
  assert.equal(isRetryableHttpStatus(401), false);
  assert.equal(isRetryableHttpStatus(403), false);
  assert.equal(isRetryableHttpStatus(404), false);

  const rp = new RetryPolicy({ maxAttempts: 4, baseDelayMs: 10, maxDelayMs: 25 });
  assert.equal(rp.computeDelayMs(1), 10);
  assert.equal(rp.computeDelayMs(2), 20);
  assert.equal(rp.computeDelayMs(3), 25);

  let nowMs = 1000;
  const cb = new CircuitBreaker({ failureThreshold: 2, openDurationMs: 500, clockMs: () => nowMs });
  assert.equal(cb.state, "closed");
  assert.equal(cb.allowRequest(), true);
  cb.recordFailure();
  assert.equal(cb.state, "closed");
  cb.recordFailure();
  assert.equal(cb.state, "open");
  assert.equal(cb.allowRequest(), false);
  nowMs += 600;
  assert.equal(cb.allowRequest(), true);
  assert.equal(cb.state, "half_open");
  assert.equal(cb.allowRequest(), false);
  cb.recordSuccess();
  assert.equal(cb.state, "closed");

  let transientAttempts = 0;
  const recovered = await executeWithResilience(
    async () => {
      transientAttempts += 1;
      if (transientAttempts < 3) {
        const err = new Error("service unavailable");
        err.status = 503;
        throw err;
      }
      return "ok";
    },
    { retryPolicy: new RetryPolicy({ maxAttempts: 3, baseDelayMs: 0, maxDelayMs: 0 }), sleepFn: async () => {} }
  );
  assert.equal(recovered, "ok");
  assert.equal(transientAttempts, 3);

  for (const status of [400, 401, 403]) {
    let secAttempts = 0;
    await assert.rejects(
      executeWithResilience(
        async () => {
          secAttempts += 1;
          const err = new Error(`HTTP ${status}`);
          err.status = status;
          throw err;
        },
        { retryPolicy: new RetryPolicy({ maxAttempts: 5, baseDelayMs: 0, maxDelayMs: 0 }), sleepFn: async () => {} }
      )
    );
    assert.equal(secAttempts, 1, `HTTP ${status} must fail closed without retrying`);
  }

  const ac = new AbortController();
  ac.abort();
  let abortAttempts = 0;
  await assert.rejects(
    executeWithResilience(
      async () => {
        abortAttempts += 1;
        return "should-not-run";
      },
      { signal: ac.signal, retryPolicy: new RetryPolicy({ maxAttempts: 3, baseDelayMs: 0, maxDelayMs: 0 }) }
    ),
    (err) => err.name === "AbortError"
  );
  assert.equal(abortAttempts, 0);

  console.log("WASM BROWSER OFFLINE KERNEL SUITE PASSED (regorus + query + policy + uri + trace-diff + leased-scope + dos-bounds + resilience)");
}

async function runVerifyRelease() {
  const dir = process.env.CKX_RELEASE_BUNDLE_DIR;
  if (!dir) {
    throw new Error("CKX_RELEASE_BUNDLE_DIR must be set for --verify-release");
  }
  const kernel = await loadKernel();
  const manifest = JSON.parse(readFileSync(resolve(dir, "release-manifest.json"), "utf8"));
  const bundle = JSON.parse(readFileSync(resolve(dir, "bundle.mldsa87.json"), "utf8"));
  const trustedRoot = JSON.parse(readFileSync(resolve(dir, "trusted-root.json"), "utf8"));

  // Verify real ML-DSA-87 release bundle inside V8 WASM
  const res = kernel.verifyMlDsa87Bundle({
    expectedDigestRef: manifest.artifact_digest_ref,
    bundle,
    trustedRoot,
  });
  assert.equal(res.verified, true, `V8 WASM ML-DSA-87 verify failed: ${res.error}`);

  // Tamper signature hex -> must fail closed inside WASM
  const flipped = bundle.signature_hex[0] === "0" ? "1" : "0";
  const badSigBundle = {
    ...bundle,
    signature_hex: flipped + bundle.signature_hex.slice(1),
  };
  const resTamper = kernel.verifyMlDsa87Bundle({
    expectedDigestRef: manifest.artifact_digest_ref,
    bundle: badSigBundle,
    trustedRoot,
  });
  assert.equal(resTamper.verified, false);

  // Unpinned trusted_root (empty trustedSigners) -> must fail closed inside WASM
  const resUnpinned = kernel.verifyMlDsa87Bundle({
    expectedDigestRef: manifest.artifact_digest_ref,
    bundle,
    trustedRoot: { ...trustedRoot, trustedSigners: [] },
  });
  assert.equal(resUnpinned.verified, false);

  // Verify RFC 9162 Merkle inclusion proofs for ALL 7 stages inside WASM
  assert.equal(manifest.stage_receipts.length, 7);
  for (const r of manifest.stage_receipts) {
    const leafText = `stage=${r.stage_id}|summary=${r.summary}`;
    const mr = kernel.verifyMerkleProof({ leafText, proof: r });
    assert.equal(mr.verified, true, `Merkle proof failed for ${r.stage_id}: ${mr.error}`);
  }

  console.log(
    `WASM BROWSER RELEASE VERIFY PASSED: ML-DSA-87 + ${manifest.stage_receipts.length}/7 RFC9162 Merkle proofs verified in V8 (${manifest.artifact_digest_ref})`
  );
}

async function runLive() {
  if (!process.env.DAGGER_SESSION_PORT) {
    throw new Error("DAGGER_SESSION_PORT not set; run via `dagger api with-session node test_wasm_browser.mjs --live`");
  }
  const kernel = await loadKernel();

  const ckxDaggerBin = process.env.CKX_DAGGER_BIN || "cargo";
  const ckxDaggerArgs = process.env.CKX_DAGGER_BIN
    ? ["studio", "--port", "0", "--print-port", "--web-dir", HERE, "--wasm-path", WASM_PATH]
    : [
        "run",
        "--offline",
        "--locked",
        "--quiet",
        "--manifest-path",
        resolve(HERE, "../../../services/ckx-dagger/Cargo.toml"),
        "--",
        "studio",
        "--port",
        "0",
        "--print-port",
        "--web-dir",
        HERE,
        "--wasm-path",
        WASM_PATH,
      ];
  const bridgeProc = spawn(ckxDaggerBin, ckxDaggerArgs, {
    stdio: ["ignore", "pipe", "pipe"],
  });

  const bridgePort = await new Promise((resolvePort, rejectPort) => {
    let out = "";
    const timer = setTimeout(() => rejectPort(new Error("bridge startup timeout")), 10000);
    bridgeProc.stdout.on("data", (chunk) => {
      out += chunk.toString("utf8");
      const m = out.match(/BRIDGE_PORT=(\d+)/);
      if (m) {
        clearTimeout(timer);
        resolvePort(m[1]);
      }
    });
    bridgeProc.stderr.on("data", (chunk) => {
      // Capture stderr on early failure
      out += chunk.toString("utf8");
    });
    bridgeProc.on("exit", (code) => {
      clearTimeout(timer);
      rejectPort(new Error(`bridge exited early (${code}): ${out}`));
    });
  });

  try {
    const bridgeGraphqlUrl = `http://127.0.0.1:${bridgePort}/graphql`;
    const bridgeWasmUrl = `http://127.0.0.1:${bridgePort}/dagger_browser_kernel.wasm`;

    // Also prove streaming WebAssembly fetch from bridge HTTP server works end-to-end
    const httpKernel = await DaggerWasmKernel.loadFromUrl(bridgeWasmUrl);
    assert.equal(httpKernel.info().target, "wasm32-unknown-unknown");

    const verJob = await kernel.runLiveJob(bridgeGraphqlUrl, { job: "version" });
    assert.match(verJob.response.data.version, /^v1\.0\.0-beta\.32/);

    const dirJob = await kernel.runLiveJob(bridgeGraphqlUrl, {
      job: "directory_write_read",
      path: "wasm-browser.txt",
      contents: "wasm-v8-live",
    });
    assert.equal(dirJob.response.data.directory.withNewFile.file.contents, "wasm-v8-live");

    console.log(
      `LIVE PASS: Browser V8 WASM -> local bridge -> Dagger engine (${verJob.response.data.version})`
    );
  } finally {
    bridgeProc.kill("SIGTERM");
  }
}

const args = new Set(process.argv.slice(2));
if (args.has("--verify-release")) {
  await runVerifyRelease();
} else if (args.has("--live")) {
  await runLive();
} else {
  await runOfflineTests();
}
