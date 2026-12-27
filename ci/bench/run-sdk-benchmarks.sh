#!/bin/sh
set -eu

if [ -z "${AIRGAP_OFFLINE:-}" ]; then
  if [ "${CARGO_NET_OFFLINE:-}" = "true" ] || [ "${CARGO_NET_OFFLINE:-}" = "1" ]; then
    AIRGAP_OFFLINE=1
  else
    AIRGAP_OFFLINE=0
  fi
fi
if [ "${AIRGAP_OFFLINE}" = "1" ]; then
  export CARGO_NET_OFFLINE=true
  CARGO_OFFLINE_FLAG="--offline"
  export GOPROXY=off
else
  CARGO_OFFLINE_FLAG=""
fi
export CARGO_NET_GIT_FETCH_WITH_CLI=false
export DO_NOT_TRACK=1
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
export GOWORK=off

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
OUT_DIR="${REPO_ROOT}/ci/bench/results"
OUT_JSON="${OUT_DIR}/sdk-benchmarks.json"
WARMUP="${WARMUP:-100}"
SAMPLES="${SAMPLES:-1000}"
BUILD_PROFILE="${BUILD_PROFILE:-debug}"

mkdir -p "${OUT_DIR}"

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if [ "${OS_NAME}" = "Darwin" ]; then
  LIB_EXT="dylib"
  CPU_NAME="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo unknown)"
else
  LIB_EXT="so"
  CPU_NAME="$(awk -F: '/model name/ {gsub(/^[ \t]+/, "", $2); print $2; exit}' /proc/cpuinfo 2>/dev/null || echo unknown)"
fi

GIT_SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"
RUST_LIB="${REPO_ROOT}/client-core/rust/target-cabi/${BUILD_PROFILE}/liblibdagger_ffi.${LIB_EXT}"
ZIG_LIB="${REPO_ROOT}/client-core/zig/libdagger-zig/zig-out/lib/libdagger_zig.${LIB_EXT}"
WASM_BIN="${REPO_ROOT}/sdks/wasm-browser/kernel/target-wasm/wasm32-unknown-unknown/release/dagger_browser_kernel.wasm"

RUSTC_VER="$(rustc --version 2>/dev/null || echo unavailable)"
ZIG_VER="$(zig version 2>/dev/null || echo unavailable)"
GO_VER="$(go version 2>/dev/null || echo unavailable)"
NODE_VER="$(node --version 2>/dev/null || echo unavailable)"
SWIFT_VER="$(swift --version 2>/dev/null | head -n 1 || echo unavailable)"
DOTNET_VER="$(dotnet --version 2>/dev/null || echo unavailable)"
PY_VER="$(python3 --version 2>/dev/null || echo unavailable)"
CC_VER="$(cc --version 2>/dev/null | head -n 1 || echo unavailable)"

file_size() {
  if [ -f "$1" ]; then
    wc -c < "$1" | tr -d '[:space:]'
  else
    echo "0"
  fi
}

RUST_LIB_SIZE="$(file_size "${RUST_LIB}")"
ZIG_LIB_SIZE="$(file_size "${ZIG_LIB}")"
WASM_SIZE="$(file_size "${WASM_BIN}")"

TMP_DIR="$(mktemp -d -t ckx-sdk-bench.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

CABI_BIN="${TMP_DIR}/cabi_bench"
CABI_RUST_JSON="${TMP_DIR}/cabi_rust.json"
CABI_ZIG_JSON="${TMP_DIR}/cabi_zig.json"
RUST_SDK_JSON="${TMP_DIR}/rust_sdk.json"
GO_RUST_JSON="${TMP_DIR}/go_rust.json"
GO_ZIG_JSON="${TMP_DIR}/go_zig.json"
CS_RUST_JSON="${TMP_DIR}/cs_rust.json"
CS_ZIG_JSON="${TMP_DIR}/cs_zig.json"
PY_RUST_JSON="${TMP_DIR}/py_rust.json"
PY_ZIG_JSON="${TMP_DIR}/py_zig.json"
WASM_JSON="${TMP_DIR}/wasm.json"

echo "[]" > "${CABI_RUST_JSON}"
echo "[]" > "${CABI_ZIG_JSON}"
echo "[]" > "${RUST_SDK_JSON}"
echo "[]" > "${GO_RUST_JSON}"
echo "[]" > "${GO_ZIG_JSON}"
echo "[]" > "${CS_RUST_JSON}"
echo "[]" > "${CS_ZIG_JSON}"
echo "[]" > "${PY_RUST_JSON}"
echo "[]" > "${PY_ZIG_JSON}"
echo '{"status":"skipped","reason":"not executed","results":[]}' > "${WASM_JSON}"

if command -v cc >/dev/null 2>&1; then
  cc -std=c11 -O2 -Wall -Wextra "${REPO_ROOT}/ci/bench/cabi_bench.c" -ldl -o "${CABI_BIN}"
  if [ -f "${RUST_LIB}" ]; then
    "${CABI_BIN}" --lib "${RUST_LIB}" --backend rust-ffi --warmup "${WARMUP}" --samples "${SAMPLES}" > "${CABI_RUST_JSON}"
  fi
  if [ -f "${ZIG_LIB}" ]; then
    "${CABI_BIN}" --lib "${ZIG_LIB}" --backend zig-cabi --warmup "${WARMUP}" --samples "${SAMPLES}" > "${CABI_ZIG_JSON}"
  fi
fi

if command -v cargo >/dev/null 2>&1; then
  if [ -n "${CARGO_OFFLINE_FLAG}" ]; then
    (cd "${REPO_ROOT}/sdks/rust/dagger-client" && cargo run "${CARGO_OFFLINE_FLAG}" --locked --quiet --example bench -- --warmup "${WARMUP}" --samples "${SAMPLES}") > "${RUST_SDK_JSON}" || echo "[]" > "${RUST_SDK_JSON}"
  else
    (cd "${REPO_ROOT}/sdks/rust/dagger-client" && cargo run --locked --quiet --example bench -- --warmup "${WARMUP}" --samples "${SAMPLES}") > "${RUST_SDK_JSON}" || echo "[]" > "${RUST_SDK_JSON}"
  fi
fi

if command -v go >/dev/null 2>&1 && [ -f "${REPO_ROOT}/sdks/go-purego/go.mod" ]; then
  GO_STAGE="${TMP_DIR}/go-bench"
  mkdir -p "${GO_STAGE}"
  cp "${REPO_ROOT}/ci/bench/bench_go.go" "${GO_STAGE}/main.go"
  cat > "${GO_STAGE}/go.mod" <<EOF
module ckx-bench-runner

go 1.27.0

require github.com/ckodex-labs/dagger-stack/sdks/go-purego v0.0.0

replace github.com/ckodex-labs/dagger-stack/sdks/go-purego => ${REPO_ROOT}/sdks/go-purego
EOF
  cp "${REPO_ROOT}/sdks/go-purego/go.sum" "${GO_STAGE}/go.sum"
  if [ -f "${RUST_LIB}" ]; then
    (cd "${GO_STAGE}" && CGO_ENABLED=0 GOWORK=off go run main.go --lib "${RUST_LIB}" --backend rust-ffi --warmup "${WARMUP}" --samples "${SAMPLES}") > "${GO_RUST_JSON}" || echo "[]" > "${GO_RUST_JSON}"
  fi
  if [ -f "${ZIG_LIB}" ]; then
    (cd "${GO_STAGE}" && CGO_ENABLED=0 GOWORK=off go run main.go --lib "${ZIG_LIB}" --backend zig-cabi --warmup "${WARMUP}" --samples "${SAMPLES}") > "${GO_ZIG_JSON}" || echo "[]" > "${GO_ZIG_JSON}"
  fi
fi

if command -v dotnet >/dev/null 2>&1 && [ -f "${REPO_ROOT}/sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj" ]; then
  dotnet build "${REPO_ROOT}/sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj" -c Release --verbosity quiet >/dev/null || true
  if [ -f "${RUST_LIB}" ]; then
    dotnet run --no-build --project "${REPO_ROOT}/sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj" -c Release -- --bench --backend rust-ffi --rust-lib "${RUST_LIB}" --warmup "${WARMUP}" --samples "${SAMPLES}" > "${CS_RUST_JSON}" || echo "[]" > "${CS_RUST_JSON}"
  fi
  if [ -f "${ZIG_LIB}" ]; then
    dotnet run --no-build --project "${REPO_ROOT}/sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj" -c Release -- --bench --backend zig-cabi --warmup "${WARMUP}" --samples "${SAMPLES}" > "${CS_ZIG_JSON}" || echo "[]" > "${CS_ZIG_JSON}"
  fi
fi

if command -v python3 >/dev/null 2>&1 && [ -f "${REPO_ROOT}/sdks/python-cffi/libdagger_client.py" ]; then
  py_bench() {
    lib_p="$1"
    backend="$2"
    PYTHONPATH="${REPO_ROOT}/sdks/python-cffi" python3 -c '
import json, sys, time
import libdagger_client as ld
lib_p, backend, warmup, samples = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
api = ld.LibDagger(lib_p)
api.init(ld.DAGGER_CRYPTO_CNSA2_STRICT, require_fips_post=False)
def measure(op, fn):
    for _ in range(warmup): fn()
    ts = []
    for _ in range(samples):
        t0 = time.perf_counter_ns()
        fn()
        ts.append((time.perf_counter_ns() - t0) / 1000.0)
    ts.sort()
    n = len(ts)
    mean = sum(ts) / n if n else 0.0
    ops = (1_000_000.0 / mean) if mean > 0 else 0.0
    return {"backend": backend, "sdk": "python-cffi", "operation": op, "samples": n,
            "p50_us": round(ts[((n-1)*50)//100], 3), "p95_us": round(ts[((n-1)*95)//100], 3),
            "p99_us": round(ts[((n-1)*99)//100], 3), "min_us": round(ts[0], 3),
            "max_us": round(ts[-1], 3), "mean_us": round(mean, 3), "ops_per_sec": round(ops, 1)}
def op_qb():
    qb = api.query_builder()
    try:
        qb.select("version")
        _ = qb.build()
    finally:
        qb.close()
def op_ct():
    tok = api.cancel_token()
    try:
        tok.cancel()
    finally:
        tok.close()
rows = [
    measure("abi_version", api.abi_version),
    measure("fips_status", api.fips_status),
    measure("query_builder_roundtrip", op_qb),
    measure("cancel_token_lifecycle", op_ct),
]
print(json.dumps(rows))
' "$lib_p" "$backend" "${WARMUP}" "${SAMPLES}"
  }
  if [ -f "${RUST_LIB}" ]; then
    py_bench "${RUST_LIB}" "rust-ffi" > "${PY_RUST_JSON}" || echo "[]" > "${PY_RUST_JSON}"
  fi
  if [ -f "${ZIG_LIB}" ]; then
    py_bench "${ZIG_LIB}" "zig-cabi" > "${PY_ZIG_JSON}" || echo "[]" > "${PY_ZIG_JSON}"
  fi
fi

if command -v node >/dev/null 2>&1; then
  node "${REPO_ROOT}/ci/bench/bench_wasm.mjs" --wasm "${WASM_BIN}" --warmup "${WARMUP}" --samples "${SAMPLES}" > "${WASM_JSON}" || echo '{"status":"error","results":[]}' > "${WASM_JSON}"
fi

# Assemble consolidated JSON using Node.js (zero internal Python).
if command -v node >/dev/null 2>&1; then
  export GIT_SHA BUILD_PROFILE WARMUP SAMPLES OS_NAME ARCH_NAME CPU_NAME
  export CC_VER RUSTC_VER ZIG_VER GO_VER SWIFT_VER DOTNET_VER NODE_VER PY_VER
  export RUST_LIB_SIZE ZIG_LIB_SIZE WASM_SIZE
  export CABI_RUST_JSON CABI_ZIG_JSON RUST_SDK_JSON GO_RUST_JSON GO_ZIG_JSON CS_RUST_JSON CS_ZIG_JSON PY_RUST_JSON PY_ZIG_JSON WASM_JSON OUT_JSON
  node -e '
const fs = require("node:fs");
const readJson = (p, fb) => { try { return JSON.parse(fs.readFileSync(p, "utf8")); } catch { return fb; } };
const doc = {
  schema: "ckodex.dagger.sdk-benchmarks.v1",
  git_sha: process.env.GIT_SHA,
  build_profile: process.env.BUILD_PROFILE,
  methodology: { warmup: Number(process.env.WARMUP), samples: Number(process.env.SAMPLES), order: ["cabi-rust","cabi-zig","rust-sdk","go-purego-rust","go-purego-zig","csharp-rust","csharp-zig","python-rust","python-zig","wasm-browser"] },
  host: { os: process.env.OS_NAME, arch: process.env.ARCH_NAME, cpu: process.env.CPU_NAME },
  compilers: {
    cc: process.env.CC_VER,
    rustc: process.env.RUSTC_VER,
    zig: process.env.ZIG_VER,
    go: process.env.GO_VER,
    swift: process.env.SWIFT_VER,
    dotnet: process.env.DOTNET_VER,
    node: process.env.NODE_VER,
    python3_sdk_only: process.env.PY_VER
  },
  artifact_sizes_bytes: {
    rust_libdagger_ffi: Number(process.env.RUST_LIB_SIZE),
    zig_libdagger_zig: Number(process.env.ZIG_LIB_SIZE),
    wasm_browser_kernel: Number(process.env.WASM_SIZE)
  },
  benchmarks: {
    cabi_rust: readJson(process.env.CABI_RUST_JSON, []),
    cabi_zig: readJson(process.env.CABI_ZIG_JSON, []),
    rust_sdk: readJson(process.env.RUST_SDK_JSON, []),
    go_purego_rust: readJson(process.env.GO_RUST_JSON, []),
    go_purego_zig: readJson(process.env.GO_ZIG_JSON, []),
    csharp_rust: readJson(process.env.CS_RUST_JSON, []),
    csharp_zig: readJson(process.env.CS_ZIG_JSON, []),
    python_rust: readJson(process.env.PY_RUST_JSON, []),
    python_zig: readJson(process.env.PY_ZIG_JSON, []),
    wasm_browser: readJson(process.env.WASM_JSON, { status: "skipped", results: [] })
  }
};
fs.writeFileSync(process.env.OUT_JSON, JSON.stringify(doc, null, 2) + "\n");
'
else
  printf '{\n  "schema": "ckodex.dagger.sdk-benchmarks.v1",\n  "git_sha": "%s",\n  "build_profile": "%s",\n  "methodology": {"warmup": %s, "samples": %s}\n}\n' \
    "${GIT_SHA}" "${BUILD_PROFILE}" "${WARMUP}" "${SAMPLES}" > "${OUT_JSON}"
fi

echo "SDK BENCHMARKS WRITTEN -> ${OUT_JSON}"
