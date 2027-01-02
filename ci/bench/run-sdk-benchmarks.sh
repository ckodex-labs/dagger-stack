#!/bin/sh
set -eu

NON_FIPS_DEV=0
FIPS="${FIPS:-0}"
RUST_ONLY="${RUST_ONLY:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --non-fips-dev)
      NON_FIPS_DEV=1
      shift
      ;;
    --rust-only)
      RUST_ONLY=1
      shift
      ;;
    *)
      echo "usage: run-sdk-benchmarks.sh [--non-fips-dev] [--rust-only] (or set FIPS=1 RUST_ONLY=1)" >&2
      exit 2
      ;;
  esac
done

case "${FIPS}" in
  0|1) ;;
  *)
    echo "error: FIPS must be 0 or 1, got '${FIPS}'" >&2
    exit 2
    ;;
esac

case "${RUST_ONLY}" in
  0|1) ;;
  *)
    echo "error: RUST_ONLY must be 0 or 1, got '${RUST_ONLY}'" >&2
    exit 2
    ;;
esac

if [ "${FIPS}" != "1" ] && [ "${NON_FIPS_DEV}" != "1" ]; then
  echo "error: refusing non-FIPS benchmark without explicit --non-fips-dev (or FIPS=1)" >&2
  exit 2
fi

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
export DAGGER_SESSION_TOKEN="${DAGGER_SESSION_TOKEN:-loopback-fixture}"

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
OUT_DIR="${REPO_ROOT}/ci/bench/results"
OUT_JSON="${OUT_JSON:-${OUT_DIR}/sdk-benchmarks.json}"
case "${OUT_JSON}" in
  /*) ;;
  *) OUT_JSON="${REPO_ROOT}/${OUT_JSON}" ;;
esac
WARMUP="${WARMUP:-100}"
SAMPLES="${SAMPLES:-1000}"
if [ -z "${BUILD_PROFILE:-}" ]; then
  if [ "${FIPS}" = "1" ]; then
    BUILD_PROFILE="release"
  else
    BUILD_PROFILE="debug"
  fi
fi

if [ "${BUILD_PROFILE}" = "release" ] && [ "${FIPS}" != "1" ]; then
  echo "error: BUILD_PROFILE=release requires FIPS=1 (non-debug Zone Z2 builds enforce live FIPS POST by design)" >&2
  exit 2
fi

case "${BUILD_PROFILE}" in
  debug)
    CARGO_PROFILE_FLAG=""
    DOTNET_CONFIG="Debug"
    ZIG_OPTIMIZE="Debug"
    ;;
  release)
    CARGO_PROFILE_FLAG="--release"
    DOTNET_CONFIG="Release"
    ZIG_OPTIMIZE="ReleaseSafe"
    ;;
  *)
    echo "error: BUILD_PROFILE must be debug or release, got '${BUILD_PROFILE}'" >&2
    exit 2
    ;;
esac

if [ "${FIPS}" = "1" ]; then
  RUST_TARGET_SUBDIR="target-cabi-fips"
  ZIG_FIPS="true"
  FIPS_CARGO_FLAG="--features fips"
else
  RUST_TARGET_SUBDIR="target-cabi"
  ZIG_FIPS="false"
  FIPS_CARGO_FLAG=""
fi

mkdir -p "${OUT_DIR}" "$(dirname -- "${OUT_JSON}")"

# Build matching native & WASM libraries before sampling so artifacts match HEAD & BUILD_PROFILE.
if command -v cargo >/dev/null 2>&1; then
  (cd "${REPO_ROOT}/client-core/rust" && cargo build ${CARGO_OFFLINE_FLAG} --locked ${CARGO_PROFILE_FLAG} ${FIPS_CARGO_FLAG} -p libdagger-ffi --target-dir "${RUST_TARGET_SUBDIR}") >&2
  (cd "${REPO_ROOT}/sdks/wasm-browser/kernel" && cargo build ${CARGO_OFFLINE_FLAG} --locked --target wasm32-unknown-unknown --release --target-dir target-wasm) >&2
fi
if [ "${RUST_ONLY}" != "1" ] && command -v zig >/dev/null 2>&1; then
  (cd "${REPO_ROOT}/client-core/zig/libdagger-zig" && zig build -Doptimize="${ZIG_OPTIMIZE}" -Dfips="${ZIG_FIPS}") >&2
fi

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
RUST_LIB="${REPO_ROOT}/client-core/rust/${RUST_TARGET_SUBDIR}/${BUILD_PROFILE}/liblibdagger_ffi.${LIB_EXT}"
ZIG_LIB=""
if [ "${RUST_ONLY}" != "1" ]; then
  ZIG_LIB="${REPO_ROOT}/client-core/zig/libdagger-zig/zig-out/lib/libdagger_zig.${LIB_EXT}"
fi
WASM_BIN="${REPO_ROOT}/sdks/wasm-browser/kernel/target-wasm/wasm32-unknown-unknown/release/dagger_browser_kernel.wasm"

if [ "${FIPS}" = "1" ]; then
  FIPS_DEP="$(find "${REPO_ROOT}/client-core/rust/${RUST_TARGET_SUBDIR}/${BUILD_PROFILE}" -path '*/build/aws-lc-fips-sys/*' -name 'libaws_lc_fips_*_crypto.*' | head -n 1)"
  test -n "${FIPS_DEP}" || { echo "error: AWS-LC FIPS crypto library not found under client-core/rust/${RUST_TARGET_SUBDIR}/${BUILD_PROFILE}" >&2; exit 1; }
  FIPS_DEP_DIR="$(dirname -- "${FIPS_DEP}")"
  if [ "${OS_NAME}" = "Darwin" ]; then
    cp "${FIPS_DEP}" "${REPO_ROOT}/client-core/rust/${RUST_TARGET_SUBDIR}/${BUILD_PROFILE}/"
    if ! rpath_err="$(install_name_tool -add_rpath @loader_path "${RUST_LIB}" 2>&1)"; then
      case "${rpath_err}" in
        *"would duplicate path"*) ;;
        *) echo "error: install_name_tool failed: ${rpath_err}" >&2; exit 1 ;;
      esac
    fi
    export DYLD_LIBRARY_PATH="${FIPS_DEP_DIR}${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}"
  else
    export LD_LIBRARY_PATH="${FIPS_DEP_DIR}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
  fi
fi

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
ZIG_SDK_JSON="${TMP_DIR}/zig_sdk.json"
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
echo "[]" > "${ZIG_SDK_JSON}"
echo "[]" > "${GO_RUST_JSON}"
echo "[]" > "${GO_ZIG_JSON}"
echo "[]" > "${CS_RUST_JSON}"
echo "[]" > "${CS_ZIG_JSON}"
echo "[]" > "${PY_RUST_JSON}"
echo "[]" > "${PY_ZIG_JSON}"
echo '{"status":"skipped","reason":"not executed","results":[]}' > "${WASM_JSON}"

if [ "${FIPS}" = "1" ]; then
  CABI_FIPS_FLAG="-DCKX_BENCH_FIPS=1"
  CABI_RUN_MODE_FLAG=""
else
  echo "WARNING: running non-FIPS dev benchmark (not production eligible)" >&2
  CABI_FIPS_FLAG=""
  CABI_RUN_MODE_FLAG="--non-fips-dev"
fi

if command -v cc >/dev/null 2>&1; then
  if [ -n "${CABI_FIPS_FLAG}" ]; then
    cc -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Wshadow "${CABI_FIPS_FLAG}" "${REPO_ROOT}/ci/bench/cabi_bench.c" -lpthread -ldl -o "${CABI_BIN}"
  else
    cc -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Wshadow "${REPO_ROOT}/ci/bench/cabi_bench.c" -lpthread -ldl -o "${CABI_BIN}"
  fi
  if [ -f "${RUST_LIB}" ]; then
    if [ -n "${CABI_RUN_MODE_FLAG}" ]; then
      "${CABI_BIN}" --lib "${RUST_LIB}" --backend rust-ffi --warmup "${WARMUP}" --samples "${SAMPLES}" "${CABI_RUN_MODE_FLAG}" > "${CABI_RUST_JSON}"
    else
      "${CABI_BIN}" --lib "${RUST_LIB}" --backend rust-ffi --warmup "${WARMUP}" --samples "${SAMPLES}" > "${CABI_RUST_JSON}"
    fi
  fi
  if [ -f "${ZIG_LIB}" ]; then
    if [ -n "${CABI_RUN_MODE_FLAG}" ]; then
      "${CABI_BIN}" --lib "${ZIG_LIB}" --backend zig-cabi --warmup "${WARMUP}" --samples "${SAMPLES}" "${CABI_RUN_MODE_FLAG}" > "${CABI_ZIG_JSON}"
    else
      "${CABI_BIN}" --lib "${ZIG_LIB}" --backend zig-cabi --warmup "${WARMUP}" --samples "${SAMPLES}" > "${CABI_ZIG_JSON}"
    fi
  fi
fi

if command -v cargo >/dev/null 2>&1; then
  set -- cargo run --locked --quiet
  if [ -n "${CARGO_OFFLINE_FLAG}" ]; then
    set -- "$@" "${CARGO_OFFLINE_FLAG}"
  fi
  if [ -n "${CARGO_PROFILE_FLAG}" ]; then
    set -- "$@" "${CARGO_PROFILE_FLAG}"
  fi
  if [ "${FIPS}" = "1" ]; then
    set -- "$@" --features fips
  fi
  set -- "$@" --example bench -- --warmup "${WARMUP}" --samples "${SAMPLES}"
  if [ "${FIPS}" = "1" ]; then
    set -- "$@" --require-fips
  fi
  (cd "${REPO_ROOT}/sdks/rust/dagger-client" && "$@") > "${RUST_SDK_JSON}"
fi

if [ "${RUST_ONLY}" != "1" ] && command -v zig >/dev/null 2>&1 && [ -f "${REPO_ROOT}/sdks/zig/src/bench.zig" ]; then
  (cd "${REPO_ROOT}/sdks/zig" && zig build bench -Doptimize="${ZIG_OPTIMIZE}" -Dfips="${ZIG_FIPS}" -Dbench-warmup="${WARMUP}" -Dbench-samples="${SAMPLES}") > "${ZIG_SDK_JSON}"
fi

if command -v go >/dev/null 2>&1 && [ -f "${REPO_ROOT}/sdks/go-purego/go.mod" ]; then
  GO_STAGE="${TMP_DIR}/go-bench"
  mkdir -p "${GO_STAGE}"
  cp "${REPO_ROOT}/ci/bench/bench_go.go" "${GO_STAGE}/main.go"
  cat > "${GO_STAGE}/go.mod" <<EOF
module ckx-bench-runner

go 1.27.0

require github.com/ckodex-labs/dagger-stack/sdks/go-purego v0.0.0

require github.com/ebitengine/purego v0.11.2 // indirect

replace github.com/ckodex-labs/dagger-stack/sdks/go-purego => ${REPO_ROOT}/sdks/go-purego
EOF
  if [ -f "${REPO_ROOT}/sdks/go-purego/go.sum" ]; then
    cp "${REPO_ROOT}/sdks/go-purego/go.sum" "${GO_STAGE}/go.sum"
  fi
  if [ -f "${RUST_LIB}" ]; then
    (cd "${GO_STAGE}" && CKX_BENCH_FIPS="${FIPS}" CGO_ENABLED=0 GOWORK=off go run main.go --lib "${RUST_LIB}" --backend rust-ffi --warmup "${WARMUP}" --samples "${SAMPLES}") > "${GO_RUST_JSON}"
  fi
  if [ -f "${ZIG_LIB}" ]; then
    (cd "${GO_STAGE}" && CKX_BENCH_FIPS="${FIPS}" CGO_ENABLED=0 GOWORK=off go run main.go --lib "${ZIG_LIB}" --backend zig-cabi --warmup "${WARMUP}" --samples "${SAMPLES}") > "${GO_ZIG_JSON}"
  fi
fi

if command -v dotnet >/dev/null 2>&1 && [ -f "${REPO_ROOT}/sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj" ]; then
  dotnet build "${REPO_ROOT}/sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj" -c "${DOTNET_CONFIG}" --verbosity quiet >/dev/null
  CS_FIPS_FLAG=""
  if [ "${FIPS}" = "1" ]; then
    CS_FIPS_FLAG="--require-live-fips"
  fi
  if [ -f "${RUST_LIB}" ]; then
    if [ -n "${CS_FIPS_FLAG}" ]; then
      dotnet run --no-build --project "${REPO_ROOT}/sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj" -c "${DOTNET_CONFIG}" -- --bench --backend rust-ffi --rust-lib "${RUST_LIB}" --warmup "${WARMUP}" --samples "${SAMPLES}" "${CS_FIPS_FLAG}" > "${CS_RUST_JSON}"
    else
      dotnet run --no-build --project "${REPO_ROOT}/sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj" -c "${DOTNET_CONFIG}" -- --bench --backend rust-ffi --rust-lib "${RUST_LIB}" --warmup "${WARMUP}" --samples "${SAMPLES}" > "${CS_RUST_JSON}"
    fi
  fi
  if [ -f "${ZIG_LIB}" ]; then
    if [ -n "${CS_FIPS_FLAG}" ]; then
      dotnet run --no-build --project "${REPO_ROOT}/sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj" -c "${DOTNET_CONFIG}" -- --bench --backend zig-cabi --zig-lib "${ZIG_LIB}" --warmup "${WARMUP}" --samples "${SAMPLES}" "${CS_FIPS_FLAG}" > "${CS_ZIG_JSON}"
    else
      dotnet run --no-build --project "${REPO_ROOT}/sdks/csharp/tests/Ckodex.Dagger.Tests/Ckodex.Dagger.Tests.csproj" -c "${DOTNET_CONFIG}" -- --bench --backend zig-cabi --zig-lib "${ZIG_LIB}" --warmup "${WARMUP}" --samples "${SAMPLES}" > "${CS_ZIG_JSON}"
    fi
  fi
fi

if command -v python3 >/dev/null 2>&1 && [ -f "${REPO_ROOT}/sdks/python-cffi/libdagger_client.py" ]; then
  py_bench() {
    lib_p="$1"
    backend="$2"
    PYTHONPATH="${REPO_ROOT}/sdks/python-cffi" python3 -c '
import json, sys, time
import libdagger_client as ld
lib_p, backend, warmup, samples, require_fips = (
    sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5] == "1"
)
api = ld.LibDagger(lib_p)
api.init(ld.DAGGER_CRYPTO_CNSA2_STRICT, require_fips_post=require_fips)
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
def op_abi():
    if api.abi_version() == 0:
        raise RuntimeError("abi_version returned 0")
def op_fips():
    info = api.fips_status()
    if not info:
        raise RuntimeError("fips_status returned empty")
def op_qb():
    qb = api.query_builder()
    try:
        qb.select("container")
        qb.arg_str("platform", "linux/arm64")
        built = qb.build()
        if not built:
            raise RuntimeError("query_builder.build returned empty")
    finally:
        qb.close()
def op_ct():
    tok = api.cancel_token()
    try:
        tok.cancel()
    finally:
        tok.close()
def op_scope():
    sc, _ = api.boot_scope_handle(
        "bench-lease-001",
        "urn:ckodex:bench:root",
        60000,
        65000,
        100,
        60000,
        1048576,
        ld.DAGGER_POOL_ISOLATED_PR_RO,
        ld.DAGGER_CANCEL_CAUSE_NONE,
        None,
        False,
    )
    try:
        _ = sc.status()
        _ = sc.shutdown()
    finally:
        sc.close()
rows = [
    measure("abi_version", op_abi),
    measure("fips_status", op_fips),
    measure("query_builder_roundtrip", op_qb),
    measure("cancel_token_lifecycle", op_ct),
    measure("scope_boot_status_shutdown", op_scope),
]
client = api.client_handle("tls://bench.internal:1234")
try:
    secret_payload = b"benchmark-secret-payload-32bytes"
    def op_secret():
        h = client.set_secret("vault://secret/bench", secret_payload, "bench-sec-1")
        h.close()
    rows.append(measure("secret_set_release", op_secret))
finally:
    client.close()
print(json.dumps(rows))
' "$lib_p" "$backend" "${WARMUP}" "${SAMPLES}" "${FIPS}"
  }
  if [ -f "${RUST_LIB}" ]; then
    py_bench "${RUST_LIB}" "rust-ffi" > "${PY_RUST_JSON}"
  fi
  if [ -f "${ZIG_LIB}" ]; then
    py_bench "${ZIG_LIB}" "zig-cabi" > "${PY_ZIG_JSON}"
  fi
fi

if command -v node >/dev/null 2>&1; then
  node "${REPO_ROOT}/ci/bench/bench_wasm.mjs" --wasm "${WASM_BIN}" --warmup "${WARMUP}" --samples "${SAMPLES}" > "${WASM_JSON}"
fi

# Assemble consolidated JSON using Node.js (zero internal Python).
if command -v node >/dev/null 2>&1; then
  export GIT_SHA BUILD_PROFILE FIPS NON_FIPS_DEV RUST_ONLY WARMUP SAMPLES OS_NAME ARCH_NAME CPU_NAME
  export CC_VER RUSTC_VER ZIG_VER GO_VER SWIFT_VER DOTNET_VER NODE_VER PY_VER
  export RUST_LIB_SIZE ZIG_LIB_SIZE WASM_SIZE
  export CABI_RUST_JSON CABI_ZIG_JSON RUST_SDK_JSON ZIG_SDK_JSON GO_RUST_JSON GO_ZIG_JSON CS_RUST_JSON CS_ZIG_JSON PY_RUST_JSON PY_ZIG_JSON WASM_JSON OUT_JSON
  node -e '
const fs = require("node:fs");
const readJson = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const doc = {
  schema: "ckodex.dagger.sdk-benchmarks.v1",
  git_sha: process.env.GIT_SHA,
  build_profile: process.env.BUILD_PROFILE,
  fips_mode: process.env.FIPS === "1",
  non_fips_dev: process.env.NON_FIPS_DEV === "1",
  rust_only: process.env.RUST_ONLY === "1",
  methodology: { warmup: Number(process.env.WARMUP), samples: Number(process.env.SAMPLES), order: ["cabi-rust","cabi-zig","rust-sdk","zig-sdk","go-purego-rust","go-purego-zig","csharp-rust","csharp-zig","python-rust","python-zig","wasm-browser"] },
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
    cabi_rust: readJson(process.env.CABI_RUST_JSON),
    cabi_zig: readJson(process.env.CABI_ZIG_JSON),
    rust_sdk: readJson(process.env.RUST_SDK_JSON),
    zig_sdk: readJson(process.env.ZIG_SDK_JSON),
    go_purego_rust: readJson(process.env.GO_RUST_JSON),
    go_purego_zig: readJson(process.env.GO_ZIG_JSON),
    csharp_rust: readJson(process.env.CS_RUST_JSON),
    csharp_zig: readJson(process.env.CS_ZIG_JSON),
    python_rust: readJson(process.env.PY_RUST_JSON),
    python_zig: readJson(process.env.PY_ZIG_JSON),
    wasm_browser: readJson(process.env.WASM_JSON)
  }
};
fs.writeFileSync(process.env.OUT_JSON, JSON.stringify(doc, null, 2) + "\n");
'
else
  printf '{\n  "schema": "ckodex.dagger.sdk-benchmarks.v1",\n  "git_sha": "%s",\n  "build_profile": "%s",\n  "fips_mode": %s,\n  "non_fips_dev": %s,\n  "methodology": {"warmup": %s, "samples": %s}\n}\n' \
    "${GIT_SHA}" "${BUILD_PROFILE}" \
    "$( [ "${FIPS}" = "1" ] && echo true || echo false )" \
    "$( [ "${NON_FIPS_DEV}" = "1" ] && echo true || echo false )" \
    "${WARMUP}" "${SAMPLES}" > "${OUT_JSON}"
fi

echo "SDK BENCHMARKS WRITTEN -> ${OUT_JSON}"
