import { DaggerWasmKernel } from "./dagger-wasm.mjs";

const PRESETS = {
  "crypto-ok": {
    policy: "crypto",
    input: {
      zone: "Z3-sdks-services",
      tls_version: "TLSv1.3",
      tls_ciphers: ["TLS_AES_256_GCM_SHA384"],
      kex_groups: ["MLKEM1024"],
      signature_entries: [{ algorithm: "ML-DSA-87", usage: "receipt" }],
      hash_algorithms: ["SHA-384"],
      dependencies: ["ml-dsa", "regorus"],
      fips_post_verified: true,
      fips_version: 30000,
    },
  },
  "crypto-tls12": {
    policy: "crypto",
    input: {
      zone: "Z3-sdks-services",
      tls_version: "TLSv1.2",
      tls_ciphers: ["TLS_AES_256_GCM_SHA384"],
      kex_groups: ["MLKEM1024"],
      signature_entries: [{ algorithm: "ML-DSA-87", usage: "receipt" }],
      hash_algorithms: ["SHA-384"],
      dependencies: ["ml-dsa"],
      fips_post_verified: true,
      fips_version: 30000,
    },
  },
  "cdx-17-ok": {
    policy: "supply_chain",
    input: {
      build: { offline: true },
      sbom: { formats: ["spdx-2.3", "cyclonedx-1.7"], components: [] },
      dagger_lock: { references: [] },
      anti_violations: [],
    },
  },
  "cdx-15": {
    policy: "supply_chain",
    input: {
      build: { offline: true },
      sbom: { formats: ["spdx-2.3", "cyclonedx-1.5"], components: [] },
      dagger_lock: { references: [] },
      anti_violations: [],
    },
  },
  "zone-bad": {
    policy: "zones",
    input: {
      build_graph: {
        edges: [{ source_zone: "Z2-client-core", target_zone: "Z3-sdks-services" }],
      },
      signing_claims: [
        { zone: "Z3-sdks-services", spiffe_id: "spiffe://ckodex.internal/ci/pr/runner" },
      ],
    },
  },
  "scope-ok": {
    policy: "leased_scope",
    input: {
      derive: {
        parent_phase: "serving",
        parent_cancelled: false,
        parent_pool_rank: 1,
        child_pool_rank: 0,
        parent_allow_network: false,
        child_allow_network: false,
        parent_deadline_remaining_ms: 5000,
        child_deadline_ms: 2000,
        parent_budget_steps_remaining: 10,
        child_budget_steps: 4,
        parent_budget_wall_ms_remaining: 5000,
        child_budget_wall_ms: 2000,
      },
      evidence_lease: {
        effects: ["emit_receipt"],
        cancelled: true,
        evidence_deadline_ms: 500,
        receipt_emitted: true,
        receipt_elapsed_ms: 40,
      },
    },
  },
  "scope-quarantine-i9": {
    policy: "leased_scope",
    input: {
      boot: {
        scope_urn: "urn:ckx:scope:demo",
        last_shutdown_effective_cause: "quarantine",
      },
    },
  },
  "scope-derive-i1-i4": {
    policy: "leased_scope",
    input: {
      derive: {
        parent_phase: "draining",
        parent_cancelled: false,
        parent_pool_rank: 0,
        child_pool_rank: 1,
        parent_allow_network: false,
        child_allow_network: true,
        parent_deadline_remaining_ms: 1000,
        child_deadline_ms: 5000,
        parent_budget_steps_remaining: 2,
        child_budget_steps: 10,
        parent_budget_wall_ms_remaining: 1000,
        child_budget_wall_ms: 2000,
      },
    },
  },
};

function renderError(el, err) {
  const message = err instanceof Error ? err.message : String(err);
  el.textContent = `ERROR: ${message}`;
  el.className = "status-bad";
}

function renderOk(el, value) {
  el.textContent = JSON.stringify(value, null, 2);
  const isOk =
    value !== null &&
    typeof value === "object" &&
    value.ok !== false &&
    value.verified !== false &&
    value.admitted !== false;
  el.className = isOk ? "status-ok" : "status-bad";
}

async function init() {
  const badge = document.getElementById("kernel-badge");
  let kernel;
  try {
    kernel = await DaggerWasmKernel.loadFromUrl("./dagger_browser_kernel.wasm");
    const info = kernel.info();
    badge.textContent = `${info.name} | ${info.target} | ${info.crypto_profile} | ${info.rego_engine}`;
  } catch (err) {
    badge.textContent = "Kernel failed to load";
    badge.className = "badge status-bad";
    renderError(document.getElementById("live-out"), err);
    return;
  }

  const regoPreset = document.getElementById("rego-preset");
  const regoInput = document.getElementById("rego-input");
  const loadPreset = () => {
    regoInput.value = JSON.stringify(PRESETS[regoPreset.value], null, 2);
  };
  regoPreset.addEventListener("change", loadPreset);
  loadPreset();

  document.getElementById("btn-eval-rego").addEventListener("click", () => {
    const outEl = document.getElementById("rego-out");
    try {
      const payload = JSON.parse(regoInput.value);
      const res = kernel.evalRego(payload.policy, payload.input);
      renderOk(outEl, res);
    } catch (err) {
      renderError(outEl, err);
    }
  });

  document.getElementById("btn-live-version").addEventListener("click", async () => {
    const outEl = document.getElementById("live-out");
    try {
      const out = await kernel.runLiveJob("/graphql", { job: "version" });
      renderOk(outEl, out);
    } catch (err) {
      renderError(outEl, err);
    }
  });

  document.getElementById("btn-live-dir").addEventListener("click", async () => {
    const outEl = document.getElementById("live-out");
    try {
      const out = await kernel.runLiveJob("/graphql", {
        job: "directory_write_read",
        path: document.getElementById("live-path").value,
        contents: document.getElementById("live-contents").value,
      });
      renderOk(outEl, out);
    } catch (err) {
      renderError(outEl, err);
    }
  });

  document.getElementById("bundle-file").addEventListener("change", async (ev) => {
    const outEl = document.getElementById("verify-out");
    try {
      const file = ev.target.files?.[0];
      if (file) {
        document.getElementById("bundle-json").value = await file.text();
      }
    } catch (err) {
      renderError(outEl, err);
    }
  });

  document.getElementById("btn-verify-bundle").addEventListener("click", () => {
    const outEl = document.getElementById("verify-out");
    try {
      const raw = JSON.parse(document.getElementById("bundle-json").value);
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        throw new Error("bundle JSON must be an object");
      }
      if (raw.bundle !== undefined && (!raw.bundle || typeof raw.bundle !== "object" || Array.isArray(raw.bundle))) {
        throw new Error("bundle property must be an object");
      }
      const rootEl = document.getElementById("trusted-root-json");
      const rootText = rootEl ? rootEl.value.trim() : "";
      let trustedRoot = raw.trusted_root ?? null;
      if (rootText) {
        const parsedRoot = JSON.parse(rootText);
        if (!parsedRoot || typeof parsedRoot !== "object" || Array.isArray(parsedRoot)) {
          throw new Error("trusted_root JSON must be an object");
        }
        trustedRoot = parsedRoot;
      }
      const req = raw.bundle
        ? { ...raw, trusted_root: trustedRoot }
        : {
            expected_digest_ref: raw.artifact_digest_ref,
            bundle: raw,
            trusted_root: trustedRoot,
          };
      const res = kernel.call("verify_mldsa87_bundle", req);
      renderOk(outEl, res);
    } catch (err) {
      renderError(outEl, err);
    }
  });

  const zeroHash = (ch) => ch.repeat(96);
  const TRACE_PRESETS = {
    "input-cascade": {
      baseline: {
        run_id: "run-base-01",
        trace_id: "trace-01",
        workspace: "dagger-stack",
        policy_epoch: "epoch-2026-04",
        trust_epoch: "trust-2026-04",
        spans: [
          {
            span_id: "s1", parent_span_id: null, operation: "fetch-src",
            vertex_digest_sha384: zeroHash("a"), input_digest_sha384: zeroHash("1"),
            policy_epoch: "epoch-2026-04", trust_epoch: "trust-2026-04",
            trust_tier: "protected-rw", cached: true, start_ms: 0, end_ms: 100, status_ok: true,
          },
          {
            span_id: "s2", parent_span_id: "s1", operation: "cargo-build",
            vertex_digest_sha384: zeroHash("b"), input_digest_sha384: zeroHash("2"),
            policy_epoch: "epoch-2026-04", trust_epoch: "trust-2026-04",
            trust_tier: "protected-rw", cached: true, start_ms: 100, end_ms: 600, status_ok: true,
          },
          {
            span_id: "s3", parent_span_id: "s2", operation: "cargo-test",
            vertex_digest_sha384: zeroHash("c"), input_digest_sha384: zeroHash("3"),
            policy_epoch: "epoch-2026-04", trust_epoch: "trust-2026-04",
            trust_tier: "protected-rw", cached: true, start_ms: 600, end_ms: 900, status_ok: true,
          },
        ],
      },
      candidate: {
        run_id: "run-cand-02",
        trace_id: "trace-02",
        workspace: "dagger-stack",
        policy_epoch: "epoch-2026-04",
        trust_epoch: "trust-2026-04",
        spans: [
          {
            span_id: "c1", parent_span_id: null, operation: "fetch-src",
            vertex_digest_sha384: zeroHash("a"), input_digest_sha384: zeroHash("1"),
            policy_epoch: "epoch-2026-04", trust_epoch: "trust-2026-04",
            trust_tier: "protected-rw", cached: true, start_ms: 0, end_ms: 100, status_ok: true,
          },
          {
            span_id: "c2", parent_span_id: "c1", operation: "cargo-build",
            vertex_digest_sha384: zeroHash("d"), input_digest_sha384: zeroHash("9"),
            policy_epoch: "epoch-2026-04", trust_epoch: "trust-2026-04",
            trust_tier: "protected-rw", cached: false, start_ms: 100, end_ms: 1400, status_ok: true,
          },
          {
            span_id: "c3", parent_span_id: "c2", operation: "cargo-test",
            vertex_digest_sha384: zeroHash("e"), input_digest_sha384: zeroHash("3"),
            policy_epoch: "epoch-2026-04", trust_epoch: "trust-2026-04",
            trust_tier: "protected-rw", cached: false, start_ms: 1400, end_ms: 1900, status_ok: true,
          },
        ],
      },
    },
    "policy-epoch-rotation": {
      baseline: {
        run_id: "run-base-ep",
        trace_id: "trace-ep-1",
        workspace: "dagger-stack",
        policy_epoch: "epoch-2026-04",
        trust_epoch: "trust-2026-04",
        spans: [
          {
            span_id: "s1", parent_span_id: null, operation: "cargo-build",
            vertex_digest_sha384: zeroHash("b"), input_digest_sha384: zeroHash("2"),
            policy_epoch: "epoch-2026-04", trust_epoch: "trust-2026-04",
            trust_tier: "protected-rw", cached: true, start_ms: 0, end_ms: 300, status_ok: true,
          },
        ],
      },
      candidate: {
        run_id: "run-cand-ep",
        trace_id: "trace-ep-2",
        workspace: "dagger-stack",
        policy_epoch: "epoch-2026-05",
        trust_epoch: "trust-2026-04",
        spans: [
          {
            span_id: "c1", parent_span_id: null, operation: "cargo-build",
            vertex_digest_sha384: zeroHash("b"), input_digest_sha384: zeroHash("2"),
            policy_epoch: "epoch-2026-05", trust_epoch: "trust-2026-04",
            trust_tier: "protected-rw", cached: false, start_ms: 0, end_ms: 1100, status_ok: true,
          },
        ],
      },
    },
    "leased-scope-quarantine": {
      candidate: {
        run_id: "scope-quarantine-demo",
        trace_id: "trace-scope-q",
        workspace: "dagger-stack",
        policy_epoch: "epoch-2026-12",
        trust_epoch: "trust-2026-12",
        evidence_merkle_root_sha384: zeroHash("f"),
        cancelled_span_count: 2,
        quarantined: true,
        spans: [
          {
            span_id: "ls-1", parent_span_id: null, operation: "scope.heartbeat",
            vertex_digest_sha384: zeroHash("1"), input_digest_sha384: zeroHash("2"),
            policy_epoch: "epoch-2026-12", trust_epoch: "trust-2026-12",
            trust_tier: "isolated-pr-ro", cached: false, start_ms: 0, end_ms: 10, status_ok: true,
            leased_scope: { channel: "telemetry", invariant: "I5", phase: "serving" },
          },
          {
            span_id: "ls-2", parent_span_id: "ls-1", operation: "scope.cancel",
            vertex_digest_sha384: zeroHash("3"), input_digest_sha384: zeroHash("4"),
            policy_epoch: "epoch-2026-12", trust_epoch: "trust-2026-12",
            trust_tier: "isolated-pr-ro", cached: false, start_ms: 10, end_ms: 12, status_ok: false,
            leased_scope: { channel: "decision", invariant: "I6", effective_cause: "quarantine", quarantined: true },
          },
          {
            span_id: "ls-3", parent_span_id: "ls-2", operation: "scope.receipt.shutdown",
            vertex_digest_sha384: zeroHash("5"), input_digest_sha384: zeroHash("6"),
            policy_epoch: "epoch-2026-12", trust_epoch: "trust-2026-12",
            trust_tier: "isolated-pr-ro", cached: false, start_ms: 12, end_ms: 20, status_ok: true,
            merkle_leaf_index: 4,
            leased_scope: { channel: "evidence", invariant: "I8", phase: "closed" },
          },
        ],
      },
    },
  };

  const tracePreset = document.getElementById("trace-preset");
  const traceInput = document.getElementById("trace-input");
  const loadTracePreset = () => {
    traceInput.value = JSON.stringify(TRACE_PRESETS[tracePreset.value], null, 2);
  };
  tracePreset.addEventListener("change", loadTracePreset);
  loadTracePreset();

  document.getElementById("btn-load-traces").addEventListener("click", async () => {
    const outEl = document.getElementById("trace-out");
    try {
      const listResp = await fetch("/v1/traces");
      if (!listResp.ok) {
        throw new Error(`GET /v1/traces failed: HTTP ${listResp.status}`);
      }
      const list = await listResp.json();
      if (!list || typeof list !== "object" || !Array.isArray(list.traces) || list.traces.length === 0) {
        renderOk(outEl, { message: "No traces ingested yet via POST /v1/traces", count: 0 });
        return;
      }
      const last = list.traces[list.traces.length - 1];
      if (!last || typeof last.run_id !== "string" || !last.run_id) {
        throw new Error("Latest trace entry missing valid run_id");
      }
      const runResp = await fetch(`/v1/traces/${encodeURIComponent(last.run_id)}`);
      if (!runResp.ok) {
        throw new Error(`GET /v1/traces/${last.run_id} failed: HTTP ${runResp.status}`);
      }
      const run = await runResp.json();
      if (!run || typeof run !== "object" || !Array.isArray(run.spans)) {
        throw new Error("Loaded trace run missing valid spans array");
      }
      traceInput.value = JSON.stringify({ candidate: run, baseline: run }, null, 2);
      renderOk(outEl, {
        loaded_run_id: run.run_id,
        span_count: run.spans.length,
        quarantined: Boolean(run.quarantined),
        cancelled_span_count: run.cancelled_span_count || 0,
        evidence_merkle_root_sha384: run.evidence_merkle_root_sha384 || null,
      });
    } catch (err) {
      renderError(outEl, err);
    }
  });

  document.getElementById("btn-analyze-trace").addEventListener("click", () => {
    const outEl = document.getElementById("trace-out");
    try {
      const payload = JSON.parse(traceInput.value);
      const run = payload.candidate || payload;
      renderOk(outEl, kernel.analyzeTrace(run));
    } catch (err) {
      renderError(outEl, err);
    }
  });

  document.getElementById("btn-diff-traces").addEventListener("click", () => {
    const outEl = document.getElementById("trace-out");
    try {
      const payload = JSON.parse(traceInput.value);
      renderOk(outEl, kernel.diffTraces(payload.baseline, payload.candidate));
    } catch (err) {
      renderError(outEl, err);
    }
  });

  document.getElementById("btn-inspect-scope").addEventListener("click", () => {
    const outEl = document.getElementById("trace-out");
    try {
      const payload = JSON.parse(traceInput.value);
      renderOk(outEl, kernel.inspectLeasedScopeTrace(payload.candidate || payload));
    } catch (err) {
      renderError(outEl, err);
    }
  });
}

init();
