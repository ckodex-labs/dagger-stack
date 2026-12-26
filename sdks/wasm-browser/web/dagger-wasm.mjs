const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const MAX_WASM_INPUT_BYTES = 2 * 1024 * 1024;
export const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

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
    let attemptSignal = signal;
    if (timeoutMs > 0) {
      timeoutController = new AbortController();
      timerId = setTimeout(() => timeoutController.abort(), timeoutMs);
      if (signal) {
        signal.addEventListener("abort", () => timeoutController.abort(), { once: true });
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
      if (attempt >= retryPolicy.maxAttempts) {
        throw err;
      }
      const delayMs = retryPolicy.computeDelayMs(attempt);
      await sleepFn(delayMs, signal);
    } finally {
      if (timerId !== null) {
        clearTimeout(timerId);
      }
    }
  }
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
    if (typeof WebAssembly.instantiateStreaming === "function") {
      try {
        const resp = await fetch(url);
        if (!resp.ok) {
          throw new Error(`failed loading WASM from ${url}: HTTP ${resp.status}`);
        }
        const { instance } = await WebAssembly.instantiateStreaming(resp, {});
        return new DaggerWasmKernel(instance);
      } catch {
        // Fallback if server MIME type or local test host lacks application/wasm
      }
    }
    const resp = await fetch(url);
    if (!resp.ok) {
      throw new Error(`failed loading WASM from ${url}: HTTP ${resp.status}`);
    }
    const buf = await resp.arrayBuffer();
    return DaggerWasmKernel.loadFromBytes(buf);
  }

  call(op, payload = {}) {
    const opBytes = encoder.encode(op);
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
    const inPtr = this.wasmAlloc(inBytes.length);
    try {
      // Refresh memory view after each allocation in case WASM grew linear memory.
      new Uint8Array(this.memory.buffer, opPtr, opBytes.length).set(opBytes);
      new Uint8Array(this.memory.buffer, inPtr, inBytes.length).set(inBytes);

      const packed = BigInt.asUintN(
        64,
        this.wasmCall(opPtr, opBytes.length, inPtr, inBytes.length)
      );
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
      this.wasmDealloc(opPtr, opBytes.length);
      this.wasmDealloc(inPtr, inBytes.length);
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
          const body = await resp.text();
          const err = new Error(`bridge HTTP ${resp.status}: ${body}`);
          err.status = resp.status;
          err.nonRetryable = !isRetryableHttpStatus(resp.status);
          throw err;
        }
        const rawBuf = await resp.arrayBuffer();
        if (rawBuf.byteLength > maxResponseBytes) {
          const err = new Error(
            `bridge response exceeds MAX_RESPONSE_BYTES (${rawBuf.byteLength} > ${maxResponseBytes})`
          );
          err.nonRetryable = true;
          throw err;
        }
        return JSON.parse(decoder.decode(rawBuf));
      },
      { retryPolicy, circuitBreaker, signal, timeoutMs }
    );
    return {
      graphql: built.graphql,
      query_sha384: built.query_sha384,
      response: json,
    };
  }
}
