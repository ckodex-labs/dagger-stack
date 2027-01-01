const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const MAX_WASM_INPUT_BYTES = 2 * 1024 * 1024;
export const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

export const CacheSharingMode = Object.freeze({
  SHARED: "SHARED",
  PRIVATE: "PRIVATE",
  LOCKED: "LOCKED",
});

const VALID_CACHE_SHARING_MODES = new Set(Object.values(CacheSharingMode));

function validateCacheSegment(value, field) {
  if (typeof value !== "string" || value.includes("\0")) {
    throw new TypeError(`cache ${field} must be a string without NUL bytes`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new RangeError(`cache ${field} must not be empty`);
  }
  if (/[\s:/\\]/.test(trimmed)) {
    throw new RangeError(
      `cache ${field} must not contain whitespace, ':', '/', or '\\': ${JSON.stringify(trimmed)}`
    );
  }
  return trimmed;
}

/**
 * Parse a `DAGGER_SESSION_PORT` value (1..=65535) into a loopback HTTP session URI.
 */
export function parseSessionPortUri(raw) {
  if (typeof raw !== "string" || raw.includes("\0")) {
    throw new RangeError("invalid DAGGER_SESSION_PORT: expected integer 1..=65535");
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new RangeError(
      `invalid DAGGER_SESSION_PORT '${trimmed}': expected integer 1..=65535`
    );
  }
  const port = Number(trimmed);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new RangeError(
      `invalid DAGGER_SESSION_PORT '${trimmed}': port must be in 1..=65535`
    );
  }
  return `http://127.0.0.1:${port}/query`;
}

/**
 * Parse GraphQL `errors` entries from a JSON string or decoded response object.
 */
export function parseGraphQlErrors(payload) {
  let decoded;
  if (typeof payload === "string") {
    try {
      decoded = JSON.parse(payload);
    } catch (err) {
      throw new SyntaxError(`invalid GraphQL JSON payload: ${err.message}`);
    }
  } else if (payload && typeof payload === "object" && !Array.isArray(payload)) {
    decoded = payload;
  } else {
    throw new TypeError("GraphQL payload must be a JSON string or object");
  }

  if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) {
    throw new TypeError("GraphQL payload must be a JSON object");
  }
  if (decoded.errors === undefined || decoded.errors === null) {
    return [];
  }
  if (!Array.isArray(decoded.errors)) {
    throw new TypeError("GraphQL 'errors' field must be an array");
  }

  const out = [];
  for (const entry of decoded.errors) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new TypeError("GraphQL error entry must be an object");
    }
    if (typeof entry.message !== "string" || entry.message.length === 0) {
      throw new TypeError("GraphQL error entry must contain a non-empty string 'message'");
    }

    const locations = [];
    if (entry.locations !== undefined && entry.locations !== null) {
      if (!Array.isArray(entry.locations)) {
        throw new TypeError("GraphQL error 'locations' must be an array");
      }
      for (const loc of entry.locations) {
        if (
          !loc ||
          typeof loc !== "object" ||
          !Number.isInteger(loc.line) ||
          !Number.isInteger(loc.column)
        ) {
          throw new TypeError("GraphQL error location must contain integer 'line' and 'column'");
        }
        locations.push({ line: loc.line, column: loc.column });
      }
    }

    const path = [];
    if (entry.path !== undefined && entry.path !== null) {
      if (!Array.isArray(entry.path)) {
        throw new TypeError("GraphQL error 'path' must be an array");
      }
      for (const seg of entry.path) {
        if (typeof seg === "string" || Number.isInteger(seg)) {
          path.push(seg);
        } else {
          throw new TypeError("GraphQL error 'path' entries must be strings or integers");
        }
      }
    }

    let extensions = null;
    if (entry.extensions !== undefined && entry.extensions !== null) {
      if (typeof entry.extensions !== "object" || Array.isArray(entry.extensions)) {
        throw new TypeError("GraphQL error 'extensions' must be an object");
      }
      extensions = { ...entry.extensions };
    }

    out.push({
      message: entry.message,
      locations,
      path,
      extensions,
    });
  }
  return out;
}

/**
 * Build a deterministic cache volume key with strict segment validation (zero crypto).
 */
export function buildCacheKey(name, { namespace = null, version = null } = {}) {
  const cleanName = validateCacheSegment(name, "name");
  const parts = ["ckx-cache"];
  if (namespace !== null && namespace !== undefined) {
    parts.push(validateCacheSegment(namespace, "namespace"));
  }
  parts.push(cleanName);
  if (version !== null && version !== undefined) {
    parts.push(validateCacheSegment(version, "version"));
  }
  return parts.join(":");
}

/**
 * Validate a cache mount specification without mutating it.
 */
export function validateCacheMountSpec(spec) {
  if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
    return { ok: false, error: "cache mount spec must be an object" };
  }
  try {
    buildCacheKey(spec.name, {
      namespace: spec.namespace ?? null,
      version: spec.version ?? null,
    });
  } catch (err) {
    return { ok: false, error: err.message };
  }
  if (typeof spec.path !== "string" || spec.path.includes("\0")) {
    return { ok: false, error: "cache mount path must be a string without NUL bytes" };
  }
  if (spec.path.length === 0 || !spec.path.startsWith("/")) {
    return { ok: false, error: `cache mount path must be absolute: ${JSON.stringify(spec.path)}` };
  }
  if (spec.path.split("/").includes("..")) {
    return {
      ok: false,
      error: `cache mount path must not contain '..' traversal: ${JSON.stringify(spec.path)}`,
    };
  }
  if (!VALID_CACHE_SHARING_MODES.has(spec.sharing)) {
    return { ok: false, error: `invalid cache sharing mode: ${JSON.stringify(spec.sharing)}` };
  }
  return { ok: true };
}

function makePreset(name, path, sharing) {
  return ({ namespace = null, version = null } = {}) => ({
    name,
    path,
    sharing,
    namespace,
    version,
    key: buildCacheKey(name, { namespace, version }),
  });
}

export const cachePresets = Object.freeze({
  cargoRegistry: makePreset("cargo-registry", "/root/.cargo/registry", CacheSharingMode.LOCKED),
  cargoGit: makePreset("cargo-git", "/root/.cargo/git", CacheSharingMode.LOCKED),
  cargoTarget: makePreset("cargo-target", "/workspace/target", CacheSharingMode.LOCKED),
  goMod: makePreset("go-mod", "/go/pkg/mod", CacheSharingMode.SHARED),
  goBuild: makePreset("go-build", "/root/.cache/go-build", CacheSharingMode.LOCKED),
  zigGlobal: makePreset("zig-global", "/root/.cache/zig", CacheSharingMode.LOCKED),
  dotnetNuget: makePreset("dotnet-nuget", "/root/.nuget/packages", CacheSharingMode.SHARED),
  swiftPm: makePreset("swift-pm", "/root/.cache/org.swift.swiftpm", CacheSharingMode.LOCKED),
  pip: makePreset("pip", "/root/.cache/pip", CacheSharingMode.SHARED),
});

/**
 * Strictly fail-closed HTTP retry predicate.
 * Retries are permitted ONLY on transient overload/gateway status codes.
 * Security denials, auth failures (401/403), and client errors (400/404/422) never retry.
 */
export function isRetryableHttpStatus(status) {
  return status === 429 || status === 502 || status === 503 || status === 504;
}

export class RetryPolicy {
  constructor({ maxAttempts = 3, baseDelayMs = 25, maxDelayMs = 500 } = {}) {
    if (maxAttempts < 1) {
      throw new RangeError("maxAttempts must be >= 1");
    }
    if (baseDelayMs < 0) {
      throw new RangeError("baseDelayMs must be >= 0");
    }
    if (maxDelayMs < baseDelayMs) {
      throw new RangeError("maxDelayMs must be >= baseDelayMs");
    }
    this.maxAttempts = maxAttempts;
    this.baseDelayMs = baseDelayMs;
    this.maxDelayMs = maxDelayMs;
  }

  computeDelayMs(attempt) {
    if (attempt <= 1 || this.baseDelayMs === 0) {
      return this.baseDelayMs;
    }
    let delay = this.baseDelayMs;
    for (let i = 1; i < attempt && delay < this.maxDelayMs; i++) {
      delay *= 2;
    }
    return Math.min(delay, this.maxDelayMs);
  }
}

export class CircuitBreaker {
  constructor({
    failureThreshold = 5,
    openDurationMs = 5000,
    clockMs = () => Date.now(),
  } = {}) {
    if (failureThreshold < 1) {
      throw new RangeError("failureThreshold must be >= 1");
    }
    if (openDurationMs < 0) {
      throw new RangeError("openDurationMs must be >= 0");
    }
    this.failureThreshold = failureThreshold;
    this.openDurationMs = openDurationMs;
    this.clockMs = clockMs;
    this.state = "closed";
    this.consecutiveFailures = 0;
    this.openedAtMs = 0;
    this.halfOpenProbeInFlight = false;
  }

  allowRequest() {
    if (this.state === "closed") {
      return true;
    }
    if (this.state === "open") {
      if (this.clockMs() - this.openedAtMs >= this.openDurationMs) {
        this.state = "half_open";
        this.halfOpenProbeInFlight = true;
        return true;
      }
      return false;
    }
    if (this.state === "half_open") {
      if (!this.halfOpenProbeInFlight) {
        this.halfOpenProbeInFlight = true;
        return true;
      }
      return false;
    }
    return false;
  }

  recordSuccess() {
    this.consecutiveFailures = 0;
    this.state = "closed";
    this.halfOpenProbeInFlight = false;
  }

  recordFailure() {
    this.consecutiveFailures += 1;
    if (this.state === "half_open" || this.consecutiveFailures >= this.failureThreshold) {
      this.state = "open";
      this.openedAtMs = this.clockMs();
      this.halfOpenProbeInFlight = false;
    }
  }

  releaseProbe() {
    if (this.state === "half_open") {
      this.halfOpenProbeInFlight = false;
    }
  }
}

function defaultSleep(ms, signal) {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      const err = new Error("aborted");
      err.name = "AbortError";
      reject(err);
    };
    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

function isAbortError(err) {
  return Boolean(err && (err.name === "AbortError" || err.name === "TimeoutError"));
}

function isNonRetryableError(err) {
  if (!err) {
    return true;
  }
  if (isAbortError(err) || err.nonRetryable === true) {
    return true;
  }
  if (typeof err.status === "number") {
    return !isRetryableHttpStatus(err.status);
  }
  return false;
}

export async function executeWithResilience(
  fn,
  {
    retryPolicy = new RetryPolicy(),
    circuitBreaker = null,
    signal = null,
    timeoutMs = 0,
    idempotent = false,
    sleepFn = defaultSleep,
  } = {}
) {
  for (let attempt = 1; ; attempt++) {
    if (signal && signal.aborted) {
      const abortErr = new Error("operation aborted");
      abortErr.name = "AbortError";
      throw abortErr;
    }
    if (circuitBreaker && !circuitBreaker.allowRequest()) {
      const openErr = new Error("circuit breaker is open; request rejected fast");
      openErr.nonRetryable = true;
      throw openErr;
    }

    let timeoutController = null;
    let timerId = null;
    let onOuterAbort = null;
    let attemptSignal = signal;
    if (timeoutMs > 0) {
      timeoutController = new AbortController();
      timerId = setTimeout(() => timeoutController.abort(), timeoutMs);
      if (signal) {
        if (signal.aborted) {
          timeoutController.abort();
        } else {
          onOuterAbort = () => timeoutController.abort();
          signal.addEventListener("abort", onOuterAbort, { once: true });
        }
      }
      attemptSignal = timeoutController.signal;
    }

    try {
      const result = await fn({ signal: attemptSignal, attempt });
      if (circuitBreaker) {
        circuitBreaker.recordSuccess();
      }
      return result;
    } catch (err) {
      if (isNonRetryableError(err)) {
        if (circuitBreaker) {
          circuitBreaker.releaseProbe();
        }
        throw err;
      }
      if (circuitBreaker) {
        circuitBreaker.recordFailure();
      }
      if (!idempotent || attempt >= retryPolicy.maxAttempts) {
        throw err;
      }
      const delayMs = retryPolicy.computeDelayMs(attempt);
      await sleepFn(delayMs, signal);
    } finally {
      if (timerId !== null) {
        clearTimeout(timerId);
      }
      if (signal && onOuterAbort) {
        signal.removeEventListener("abort", onOuterAbort);
      }
    }
  }
}

async function readResponseBytesBounded(resp, maxResponseBytes) {
  const lenHeader = resp.headers && typeof resp.headers.get === "function"
    ? resp.headers.get("content-length")
    : null;
  if (lenHeader) {
    const declared = Number(lenHeader);
    if (Number.isFinite(declared) && declared > maxResponseBytes) {
      const err = new Error(
        `bridge response Content-Length exceeds MAX_RESPONSE_BYTES (${declared} > ${maxResponseBytes})`
      );
      err.nonRetryable = true;
      throw err;
    }
  }
  if (resp.body && typeof resp.body.getReader === "function") {
    const reader = resp.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        total += value.byteLength;
        if (total > maxResponseBytes) {
          await reader.cancel().catch(() => {});
          const err = new Error(
            `bridge response exceeds MAX_RESPONSE_BYTES (${total} > ${maxResponseBytes})`
          );
          err.nonRetryable = true;
          throw err;
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return out;
  }
  const rawBuf = await resp.arrayBuffer();
  if (rawBuf.byteLength > maxResponseBytes) {
    const err = new Error(
      `bridge response exceeds MAX_RESPONSE_BYTES (${rawBuf.byteLength} > ${maxResponseBytes})`
    );
    err.nonRetryable = true;
    throw err;
  }
  return new Uint8Array(rawBuf);
}

/**
 * Zero-dependency ES Module SDK wrapping the compiled `wasm32-unknown-unknown`
 * Dagger CNSA 2.0 + Microsoft `regorus` + FIPS 204 `ML-DSA-87` Browser Kernel.
 */
export class DaggerWasmKernel {
  constructor(instance) {
    this.instance = instance;
    this.memory = instance.exports.memory;
    this.wasmAlloc = instance.exports.wasm_alloc;
    this.wasmDealloc = instance.exports.wasm_dealloc;
    this.wasmCall = instance.exports.wasm_call;
  }

  static async loadFromBytes(bytes) {
    const { instance } = await WebAssembly.instantiate(bytes, {});
    return new DaggerWasmKernel(instance);
  }

  static async loadFromUrl(url) {
    const resp = await fetch(url);
    if (!resp.ok) {
      throw new Error(`failed loading WASM from ${url}: HTTP ${resp.status}`);
    }
    const contentType =
      resp.headers && typeof resp.headers.get === "function"
        ? resp.headers.get("content-type") || ""
        : "";
    if (
      typeof WebAssembly.instantiateStreaming === "function" &&
      /\bapplication\/wasm\b/i.test(contentType)
    ) {
      try {
        const { instance } = await WebAssembly.instantiateStreaming(resp, {});
        return new DaggerWasmKernel(instance);
      } catch (err) {
        const isMimeOrStreaming =
          err instanceof TypeError ||
          (err instanceof Error && /mime|streaming|application\/wasm/i.test(err.message));
        if (!isMimeOrStreaming || resp.bodyUsed) {
          throw err;
        }
      }
    }
    const buf = await resp.arrayBuffer();
    return DaggerWasmKernel.loadFromBytes(buf);
  }

  static async loadBundled(wasmUrl = new URL("./dagger_browser_kernel.wasm", import.meta.url)) {
    const target =
      wasmUrl instanceof URL ? wasmUrl : new URL(String(wasmUrl), import.meta.url);
    if (target.protocol === "file:") {
      const { readFile } = await import("node:fs/promises");
      const bytes = await readFile(target);
      return DaggerWasmKernel.loadFromBytes(bytes);
    }
    if (target.protocol === "http:" || target.protocol === "https:") {
      return DaggerWasmKernel.loadFromUrl(target.href);
    }
    throw new Error(
      `unsupported WASM URL protocol '${target.protocol}' for ${target.href}; expected file:, http:, or https:. ` +
        `Provide a local or mirrored dagger_browser_kernel.wasm from the signed ckodex-dagger-platform release feed.`
    );
  }

  call(op, payload = {}) {
    if (typeof op !== "string") {
      return {
        ok: false,
        verified: false,
        valid: false,
        admitted: false,
        error: "WASM op must be a string",
      };
    }
    const opBytes = encoder.encode(op);
    if (opBytes.length === 0 || opBytes.length > 128) {
      return {
        ok: false,
        verified: false,
        valid: false,
        admitted: false,
        error: `WASM op byte length must be in 1..=128 (got ${opBytes.length})`,
      };
    }
    const inStr = typeof payload === "string" ? payload : JSON.stringify(payload);
    const inBytes = encoder.encode(inStr);
    if (inBytes.length > MAX_WASM_INPUT_BYTES) {
      return {
        ok: false,
        verified: false,
        valid: false,
        admitted: false,
        error: `WASM input exceeds MAX_WASM_INPUT_BYTES (${inBytes.length} > ${MAX_WASM_INPUT_BYTES})`,
      };
    }

    const opPtr = this.wasmAlloc(opBytes.length);
    if (opPtr === 0) {
      throw new Error(`wasm_alloc failed for op (${opBytes.length} bytes)`);
    }
    let inPtr = 0;
    try {
      if (inBytes.length > 0) {
        inPtr = this.wasmAlloc(inBytes.length);
        if (inPtr === 0) {
          throw new Error(`wasm_alloc failed for input (${inBytes.length} bytes)`);
        }
      }
      // Refresh memory view after each allocation in case WASM grew linear memory.
      new Uint8Array(this.memory.buffer, opPtr, opBytes.length).set(opBytes);
      if (inBytes.length > 0) {
        new Uint8Array(this.memory.buffer, inPtr, inBytes.length).set(inBytes);
      }

      const packed = BigInt.asUintN(
        64,
        this.wasmCall(opPtr, opBytes.length, inPtr, inBytes.length)
      );
      if (packed === 0n) {
        throw new Error("wasm_call returned null/overflowed response handle");
      }
      const outPtr = Number((packed >> 32n) & 0xffffffffn);
      const outLen = Number(packed & 0xffffffffn);
      try {
        const outView = new Uint8Array(this.memory.buffer, outPtr, outLen);
        const text = decoder.decode(outView.slice());
        return JSON.parse(text);
      } finally {
        this.wasmDealloc(outPtr, outLen);
      }
    } finally {
      if (inPtr !== 0) {
        this.wasmDealloc(inPtr, inBytes.length);
      }
      this.wasmDealloc(opPtr, opBytes.length);
    }
  }

  info() {
    return this.call("kernel_info", {});
  }

  evalRego(policy, input) {
    return this.call("eval_rego", { policy, input });
  }

  verifyMlDsa87Bundle({ expectedDigestRef, bundle, trustedRoot = null }) {
    return this.call("verify_mldsa87_bundle", {
      expected_digest_ref: expectedDigestRef,
      bundle,
      trusted_root: trustedRoot,
    });
  }

  verifyMerkleProof({ leafText, proof }) {
    return this.call("verify_merkle_proof", {
      leaf_text: leafText,
      proof,
    });
  }

  buildJobQuery(spec) {
    return this.call("build_dagger_query", spec);
  }

  validatePolicyUri(spec) {
    return this.call("validate_policy_uri", spec);
  }

  analyzeTrace(run) {
    return this.call("analyze_trace", run);
  }

  diffTraces(baseline, candidate) {
    return this.call("diff_traces", { baseline, candidate });
  }

  inspectLeasedScopeTrace(run) {
    return this.call("inspect_leased_scope_trace", run);
  }

  async runLiveJob(
    bridgeGraphqlUrl,
    spec,
    {
      retryPolicy = new RetryPolicy(),
      circuitBreaker = null,
      signal = null,
      timeoutMs = 15000,
      idempotent = false,
      maxResponseBytes = MAX_RESPONSE_BYTES,
    } = {}
  ) {
    const built = this.buildJobQuery(spec);
    if (!built.ok) {
      const err = new Error(`WASM query policy rejected job: ${built.error}`);
      err.nonRetryable = true;
      throw err;
    }
    const json = await executeWithResilience(
      async ({ signal: attemptSignal }) => {
        const resp = await fetch(bridgeGraphqlUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Ckodex-Studio": "1",
          },
          body: JSON.stringify({ query: built.graphql }),
          signal: attemptSignal || undefined,
        });
        if (!resp.ok) {
          let body = "";
          try {
            const errBytes = await readResponseBytesBounded(
              resp,
              Math.min(maxResponseBytes, 16384)
            );
            body = decoder.decode(errBytes);
          } catch {
            body = "<error body omitted or exceeds cap>";
          }
          const err = new Error(`bridge HTTP ${resp.status}: ${body}`);
          err.status = resp.status;
          err.nonRetryable = !isRetryableHttpStatus(resp.status);
          throw err;
        }
        const rawBytes = await readResponseBytesBounded(resp, maxResponseBytes);
        return JSON.parse(decoder.decode(rawBytes));
      },
      { retryPolicy, circuitBreaker, signal, timeoutMs, idempotent }
    );
    return {
      graphql: built.graphql,
      query_sha384: built.query_sha384,
      response: json,
    };
  }
}
