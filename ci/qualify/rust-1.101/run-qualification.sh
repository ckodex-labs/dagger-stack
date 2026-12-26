#!/bin/sh
# CKX-TSC-001: Differential Rust 1.100.1 vs 1.101.0 Qualification Harness
# Pure POSIX sh — zero Python dependencies.
# Leaves default rustc toolchain (1.100.1) completely untouched.
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT_DIR="$REPO_ROOT/ci/qualify/rust-1.101"
RUNTIME_PARENT="$REPO_ROOT/runtime/rust"
BASE_TC="1.100.1"
CAND_TC="1.101.0"
SOURCE_DATE_EPOCH="1735689600"
export SOURCE_DATE_EPOCH

REPO_HASH="$(printf '%s' "$REPO_ROOT" | shasum -a 256 | cut -c1-12)"
TARGET_BASE="/tmp/ckx-qual-${REPO_HASH}-1100"
TARGET_CAND="/tmp/ckx-qual-${REPO_HASH}-1101"
WORK_TMP="/tmp/ckx-qual-work-$$"
mkdir -p "$OUT_DIR" "$TARGET_BASE" "$TARGET_CAND" "$WORK_TMP"
trap 'rm -rf "$WORK_TMP"' EXIT

GIT_SHA="$(git -C "$REPO_ROOT" rev-parse HEAD)"
GENERATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
DEFAULT_VER="$(rustc --version)"
BASE_VER="$(rustc +"$BASE_TC" --version)"
CAND_VER="$(rustc +"$CAND_TC" --version)"
BASE_CARGO="$(cargo +"$BASE_TC" --version)"
CAND_CARGO="$(cargo +"$CAND_TC" --version)"

echo "=== CKX-TSC-001 Rust 1.101.0 Differential Qualification ==="
echo "Repo:      $REPO_ROOT ($GIT_SHA)"
echo "Default:   $DEFAULT_VER"
echo "Baseline:  $BASE_VER | $BASE_CARGO"
echo "Candidate: $CAND_VER | $CAND_CARGO"

SIBLING_LIBCONTAINER="$REPO_ROOT/../ckodex-libcontainer/crates/ckx-container/Cargo.toml"
STANDALONE_QUAL=0
if [ "${AIRGAP_STANDALONE:-0}" = "1" ] || [ ! -f "$SIBLING_LIBCONTAINER" ]; then
    STANDALONE_QUAL=1
fi

if [ "$STANDALONE_QUAL" = "1" ]; then
    echo "note: standalone mode active (skipping runtime/rust; sibling ../ckodex-libcontainer absent)"
    WORKSPACES="
client-core/rust
client-core/codegen/dagger-cabi-gen
sdks/rust/dagger-client
services/ckodex-gate
services/dagger-lb-rs
services/ckx-cas-proxy
services/ckx-agent-sandbox
services/ckx-dagger
ci/ssdlc-pipeline
ci/ckx-verify
sdks/wasm-browser/kernel
"
else
    WORKSPACES="
runtime/rust
client-core/rust
client-core/codegen/dagger-cabi-gen
sdks/rust/dagger-client
services/ckodex-gate
services/dagger-lb-rs
services/ckx-cas-proxy
services/ckx-agent-sandbox
services/ckx-dagger
ci/ssdlc-pipeline
ci/ckx-verify
sdks/wasm-browser/kernel
"
fi

# ---------------------------------------------------------------------------
# M0: Programmatic Inventory -> m0-inventory.json
# ---------------------------------------------------------------------------
echo "=== M0: Generating m0-inventory.json ==="
M0_ROWS="$WORK_TMP/m0_rows.jsonl"
: > "$M0_ROWS"

for ws in $WORKSPACES; do
    ws_dir="$REPO_ROOT/$ws"
    if [ "$ws" = "runtime/rust" ] && [ -d "$RUNTIME_PARENT" ]; then
        scan_dir="$ws_dir"
    else
        scan_dir="$ws_dir"
    fi
    cargo_toml="$ws/Cargo.toml"
    edition="$(awk -F'"' '/^edition[[:space:]]*=/ {print $2; exit}' "$scan_dir/Cargo.toml" 2>/dev/null || true)"
    [ -z "$edition" ] && edition="workspace"
    msrv="$(awk -F'"' '/^rust-version[[:space:]]*=/ {print $2; exit}' "$scan_dir/Cargo.toml" 2>/dev/null || true)"
    [ -z "$msrv" ] && msrv="unspecified"

    members_json="[]"
    if grep -q '^\[workspace\]' "$scan_dir/Cargo.toml" 2>/dev/null; then
        members_list="$(find "$scan_dir" -mindepth 2 -maxdepth 2 -name Cargo.toml | sort)"
        if [ -n "$members_list" ]; then
            members_json="$(for m in $members_list; do
                rel_m="${m#$REPO_ROOT/}"
                ed_m="$(awk -F'"' '/^edition[[:space:]]*=/ {print $2; exit}' "$m" 2>/dev/null || true)"
                ms_m="$(awk -F'"' '/^rust-version[[:space:]]*=/ {print $2; exit}' "$m" 2>/dev/null || true)"
                jq -n --arg p "$rel_m" --arg e "${ed_m:-unspecified}" --arg r "${ms_m:-unspecified}" \
                    '{cargo_toml: $p, edition: $e, rust_version: $r}'
            done | jq -s '.')"
        fi
    fi

    profiles_json="$(grep '^\[profile\.' "$scan_dir/Cargo.toml" 2>/dev/null | sed 's/^\[//;s/\]$//' | jq -R . | jq -s . || echo '[]')"
    [ -z "$profiles_json" ] && profiles_json="[]"

    build_rs_json="$(find "$scan_dir" -name build.rs -not -path '*/target/*' | sort | while read -r bf; do
        printf '%s\n' "${bf#$REPO_ROOT/}"
    done | jq -R . | jq -s .)"

    cfg_json="$(find "$scan_dir" -path '*/.cargo/config.toml' -not -path '*/target/*' | sort | while read -r cf; do
        printf '%s\n' "${cf#$REPO_ROOT/}"
    done | jq -R . | jq -s .)"

    unsafe_files_json="$(grep -rn '\bunsafe\b' "$scan_dir" --include='*.rs' --exclude-dir=target 2>/dev/null | cut -d: -f1 | sort -u | while read -r uf; do
        cnt="$(grep -c '\bunsafe\b' "$uf" 2>/dev/null || echo 0)"
        jq -n --arg f "${uf#$REPO_ROOT/}" --argjson c "$cnt" '{file: $f, count: $c}'
    done | jq -s .)"
    unsafe_count="$(printf '%s' "$unsafe_files_json" | jq '[.[].count] | add // 0')"

    jq -n \
        --arg path "$ws" \
        --arg cargo_toml "$cargo_toml" \
        --arg edition "$edition" \
        --arg msrv "$msrv" \
        --argjson members "$members_json" \
        --argjson profiles "$profiles_json" \
        --argjson build_rs "$build_rs_json" \
        --argjson cargo_configs "$cfg_json" \
        --argjson unsafe_count "$unsafe_count" \
        --argjson unsafe_files "$unsafe_files_json" \
        '{
            path: $path,
            cargo_toml: $cargo_toml,
            edition: $edition,
            rust_version: $msrv,
            workspace_members: $members,
            profiles: $profiles,
            build_rs: $build_rs,
            cargo_configs: $cargo_configs,
            unsafe_count: $unsafe_count,
            unsafe_files: $unsafe_files
        }' >> "$M0_ROWS"
done

jq -n \
    --arg schema "ckx-tsc-001-m0/v1" \
    --arg generated_at "$GENERATED_AT" \
    --arg git_sha "$GIT_SHA" \
    --arg default_rustc "$DEFAULT_VER" \
    --arg baseline_rustc "$BASE_VER" \
    --arg candidate_rustc "$CAND_VER" \
    --argjson workspaces "$(jq -s '.' "$M0_ROWS")" \
    '{
        schema_version: $schema,
        generated_at: $generated_at,
        git_sha: $git_sha,
        default_rustc: $default_rustc,
        baseline_rustc: $baseline_rustc,
        candidate_rustc: $candidate_rustc,
        vendor_cargo_config: "third_party/vendor-rust/.cargo/config.toml",
        ffi_boundaries: [
            {
                crate: "client-core/rust/libdagger-ffi",
                header: "specs/abi/dagger.h",
                baseline_manifest: "specs/abi/abi-baseline.json",
                zst_c_abi_policy: "forbidden_in_extern_c_signatures"
            }
        ],
        platform_targets: [
            "aarch64-apple-darwin",
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-pc-windows-gnu",
            "wasm32-unknown-unknown"
        ],
        workspaces: $workspaces
    }' > "$OUT_DIR/m0-inventory.json"

# ---------------------------------------------------------------------------
# M1: Differential Offline Locked Test & Clippy Matrix (12 Workspaces)
# ---------------------------------------------------------------------------
echo "=== M1: Running 12-workspace differential matrix ($BASE_TC vs $CAND_TC) ==="
WS_ROWS="$WORK_TMP/ws_rows.jsonl"
: > "$WS_ROWS"

for ws in $WORKSPACES; do
    if [ "$ws" = "runtime/rust" ] && [ -d "$RUNTIME_PARENT" ]; then
        run_dir="$RUNTIME_PARENT"
        note="parent_sibling_resolve"
    else
        run_dir="$REPO_ROOT/$ws"
        note="worktree_local"
    fi
    echo "  -> $ws ($note)"

    # Baseline 1.100.1
    b_test_log="$WORK_TMP/base_test.log"
    b_clippy_log="$WORK_TMP/base_clippy.log"
    b_test_pass=false
    if (cd "$run_dir" && CARGO_NET_OFFLINE=true CARGO_NET_GIT_FETCH_WITH_CLI=false cargo +"$BASE_TC" test --offline --locked --target-dir "$TARGET_BASE/$ws") >"$b_test_log" 2>&1; then
        b_test_pass=true
    fi
    b_clippy_pass=false
    if (cd "$run_dir" && CARGO_NET_OFFLINE=true CARGO_NET_GIT_FETCH_WITH_CLI=false cargo +"$BASE_TC" clippy --offline --locked --all-targets --target-dir "$TARGET_BASE/$ws") >"$b_clippy_log" 2>&1; then
        b_clippy_pass=true
    fi
    b_clippy_w="$(grep -c '^warning:' "$b_clippy_log" 2>/dev/null || true)"
    [ -z "$b_clippy_w" ] && b_clippy_w=0

    # Candidate 1.101.0
    c_test_log="$WORK_TMP/cand_test.log"
    c_clippy_log="$WORK_TMP/cand_clippy.log"
    c_test_pass=false
    if (cd "$run_dir" && CARGO_NET_OFFLINE=true CARGO_NET_GIT_FETCH_WITH_CLI=false cargo +"$CAND_TC" test --offline --locked --target-dir "$TARGET_CAND/$ws") >"$c_test_log" 2>&1; then
        c_test_pass=true
    fi
    c_clippy_pass=false
    if (cd "$run_dir" && CARGO_NET_OFFLINE=true CARGO_NET_GIT_FETCH_WITH_CLI=false cargo +"$CAND_TC" clippy --offline --locked --all-targets --target-dir "$TARGET_CAND/$ws") >"$c_clippy_log" 2>&1; then
        c_clippy_pass=true
    fi
    c_clippy_w="$(grep -c '^warning:' "$c_clippy_log" 2>/dev/null || true)"
    [ -z "$c_clippy_w" ] && c_clippy_w=0

    # Capture any new DropGuard / cfg lint summary lines
    new_lint_notes="$(grep -E 'drop_guard|unexpected_cfgs|warning\[|DropGuard' "$c_clippy_log" 2>/dev/null | head -n 5 | tr '\n' ' ' || true)"

    jq -n \
        --arg path "$ws" \
        --arg resolution "$note" \
        --argjson b_test "$b_test_pass" \
        --argjson c_test "$c_test_pass" \
        --argjson b_clippy "$b_clippy_pass" \
        --argjson c_clippy "$c_clippy_pass" \
        --argjson b_warn "$b_clippy_w" \
        --argjson c_warn "$c_clippy_w" \
        --arg lint_notes "$new_lint_notes" \
        '{
            path: $path,
            resolution: $resolution,
            baseline_test_pass: $b_test,
            candidate_test_pass: $c_test,
            baseline_clippy_pass: $b_clippy,
            candidate_clippy_pass: $c_clippy,
            baseline_clippy_warnings: $b_warn,
            candidate_clippy_warnings: $c_warn,
            candidate_lint_notes: $lint_notes
        }' >> "$WS_ROWS"
    echo "     1.100.1 test=$b_test_pass clippy_w=$b_clippy_w | 1.101.0 test=$c_test_pass clippy_w=$c_clippy_w"
done

# ---------------------------------------------------------------------------
# WASM32 Release Build Parity & Size Check
# ---------------------------------------------------------------------------
echo "=== WASM32 Release Parity ==="
WASM_DIR="$REPO_ROOT/sdks/wasm-browser/kernel"
wasm_b_ok=false
wasm_c_ok=false
wasm_b_bytes=0
wasm_c_bytes=0
wasm_b_sha=""
wasm_c_sha=""

WASM_BASE_TC="$BASE_TC"
if ! rustup target list --toolchain "$BASE_TC" --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$'; then
    if rustc +stable --version 2>/dev/null | grep -q "^rustc ${BASE_TC} " && \
       rustup target list --toolchain stable --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$'; then
        WASM_BASE_TC="stable"
    fi
fi

if (cd "$WASM_DIR" && CARGO_NET_OFFLINE=true cargo +"$WASM_BASE_TC" build --release --offline --locked --target wasm32-unknown-unknown --target-dir "$TARGET_BASE/wasm-rel") >"$WORK_TMP/wasm_b.log" 2>&1; then
    wasm_b_ok=true
    wasm_b_file="$(find "$TARGET_BASE/wasm-rel/wasm32-unknown-unknown/release" -maxdepth 1 -name '*.wasm' | head -n 1)"
    if [ -n "$wasm_b_file" ]; then
        wasm_b_bytes="$(wc -c < "$wasm_b_file" | tr -d ' ')"
        wasm_b_sha="$(sha384sum "$wasm_b_file" | awk '{print $1}')"
    fi
fi

if (cd "$WASM_DIR" && CARGO_NET_OFFLINE=true cargo +"$CAND_TC" build --release --offline --locked --target wasm32-unknown-unknown --target-dir "$TARGET_CAND/wasm-rel") >"$WORK_TMP/wasm_c.log" 2>&1; then
    wasm_c_ok=true
    wasm_c_file="$(find "$TARGET_CAND/wasm-rel/wasm32-unknown-unknown/release" -maxdepth 1 -name '*.wasm' | head -n 1)"
    if [ -n "$wasm_c_file" ]; then
        wasm_c_bytes="$(wc -c < "$wasm_c_file" | tr -d ' ')"
        wasm_c_sha="$(sha384sum "$wasm_c_file" | awk '{print $1}')"
    fi
fi

wasm_parity=false
if [ "$wasm_b_ok" = "true" ] && [ "$wasm_c_ok" = "true" ]; then
    wasm_parity=true
fi
echo "  wasm32: 1.100.1=$wasm_b_ok (${wasm_b_bytes}B) | 1.101.0=$wasm_c_ok (${wasm_c_bytes}B)"

# ---------------------------------------------------------------------------
# M2: Live trim-paths = "object" Dual-Path Reproducibility & Path-Leak Scan
# ---------------------------------------------------------------------------
echo "=== M2: Dual-path trim-paths=object Reproducibility Proof ==="
REPRO_A="/tmp/ckx-repro-a"
REPRO_B="/tmp/ckx-repro-b"
rm -rf "$REPRO_A" "$REPRO_B"
mkdir -p "$REPRO_A/client-core/rust" "$REPRO_A/client-core/codegen" "$REPRO_A/ci"
cp -R "$REPO_ROOT/client-core/codegen/dagger-cabi-gen" "$REPRO_A/client-core/codegen/"
cp -R "$REPO_ROOT/client-core/rust/libdagger-domain" "$REPRO_A/client-core/rust/"
cp -R "$REPO_ROOT/client-core/rust/libdagger-adapters" "$REPRO_A/client-core/rust/"
cp -R "$REPO_ROOT/ci/ckx-verify" "$REPRO_A/ci/"
rm -rf "$REPRO_A/client-core/codegen/dagger-cabi-gen/target" "$REPRO_A/ci/ckx-verify/target"
cp -R "$REPRO_A" "$REPRO_B"

REPRO_ROWS="$WORK_TMP/repro_rows.jsonl"
: > "$REPRO_ROWS"

for item in "client-core/codegen/dagger-cabi-gen:dagger-cabi-gen" "ci/ckx-verify:ckx-verify"; do
    rel_crate="${item%%:*}"
    bin_name="${item##*:}"
    echo "  -> repro build: $bin_name"

    (cd "$REPRO_A/$rel_crate" && \
        unset CARGO_TARGET_DIR && \
        CARGO_NET_OFFLINE=true \
        CARGO_NET_GIT_FETCH_WITH_CLI=false \
        GIT_CONFIG_NOSYSTEM=1 \
        GIT_CONFIG_GLOBAL=/dev/null \
        CARGO_PROFILE_RELEASE_TRIM_PATHS=object \
        RUSTFLAGS="--remap-path-prefix=$REPRO_A=." \
        cargo +"$CAND_TC" build --release --offline --locked --target-dir "$REPRO_A/$rel_crate/target") >"$WORK_TMP/repro_a_${bin_name}.log" 2>&1

    (cd "$REPRO_B/$rel_crate" && \
        unset CARGO_TARGET_DIR && \
        CARGO_NET_OFFLINE=true \
        CARGO_NET_GIT_FETCH_WITH_CLI=false \
        GIT_CONFIG_NOSYSTEM=1 \
        GIT_CONFIG_GLOBAL=/dev/null \
        CARGO_PROFILE_RELEASE_TRIM_PATHS=object \
        RUSTFLAGS="--remap-path-prefix=$REPRO_B=." \
        cargo +"$CAND_TC" build --release --offline --locked --target-dir "$REPRO_B/$rel_crate/target") >"$WORK_TMP/repro_b_${bin_name}.log" 2>&1

    bin_a="$REPRO_A/$rel_crate/target/release/$bin_name"
    bin_b="$REPRO_B/$rel_crate/target/release/$bin_name"
    sha_a="$(sha384sum "$bin_a" | awk '{print $1}')"
    sha_b="$(sha384sum "$bin_b" | awk '{print $1}')"
    identical=false
    [ "$sha_a" = "$sha_b" ] && identical=true

    res_user=false
    if [ -n "${HOME:-}" ] && strings "$bin_a" | grep -qF "$HOME"; then
        res_user=true
    fi
    res_repro=false
    if strings "$bin_a" | grep -q "/tmp/ckx-repro-"; then
        res_repro=true
    fi
    res_sample="$(strings "$bin_a" | grep -E "(${HOME:-/nonexistent}|/tmp/ckx-repro-)" | head -n 3 | tr '\n' '|' || true)"
    trim_json=false
    if find "$REPRO_A/$rel_crate/target/release" -name '*.trim-paths.json' 2>/dev/null | grep -q .; then
        trim_json=true
    fi
    size_a="$(wc -c < "$bin_a" | tr -d ' ')"
    size_b="$(wc -c < "$bin_b" | tr -d ' ')"

    jq -n \
        --arg crate "$rel_crate" \
        --arg bin "$bin_name" \
        --arg sha_a "$sha_a" \
        --arg sha_b "$sha_b" \
        --argjson size_a "$size_a" \
        --argjson size_b "$size_b" \
        --argjson identical "$identical" \
        --argjson res_user "$res_user" \
        --argjson res_repro "$res_repro" \
        --arg res_sample "$res_sample" \
        --argjson trim_json "$trim_json" \
        '{
            crate: $crate,
            binary: $bin,
            sha384_a: $sha_a,
            sha384_b: $sha_b,
            size_bytes_a: $size_a,
            size_bytes_b: $size_b,
            byte_identical: $identical,
            residual_user_path: $res_user,
            residual_repro_path: $res_repro,
            residual_sample: $res_sample,
            trim_paths_json_present: $trim_json
        }' >> "$REPRO_ROWS"
    echo "     $bin_name identical=$identical user_path=$res_user repro_path=$res_repro trim_json=$trim_json"
done
rm -rf "$REPRO_A" "$REPRO_B"

# ---------------------------------------------------------------------------
# Feature Probes under Rust 1.101.0 (in /tmp scratch dir)
# ---------------------------------------------------------------------------
echo "=== Feature Probes (1.101.0) ==="
PROBE_DIR="$WORK_TMP/probes"
mkdir -p "$PROBE_DIR"

# Probe 1: SyncView exact stdlib availability
cat > "$PROBE_DIR/sync_view.rs" << 'EOF'
use std::sync::SyncView;
fn main() {
    let v = SyncView::new(42u32);
    let _ = v.load();
}
EOF
sync_view_status="NOT_STABILIZED_OR_DIFFERENT_PATH"
sync_view_detail=""
if rustc +"$CAND_TC" --edition=2024 "$PROBE_DIR/sync_view.rs" -o "$PROBE_DIR/sync_view" >"$PROBE_DIR/sync_view.err" 2>&1; then
    sync_view_status="STABILIZED_STD_SYNC_SYNCVIEW"
    sync_view_detail="std::sync::SyncView compiled cleanly on rustc 1.101.0"
else
    # Try std::cell::SyncView or core::sync::SyncView
    cat > "$PROBE_DIR/sync_view_alt.rs" << 'EOF'
use std::sync::atomic::AtomicU32;
fn main() {
    let _ = AtomicU32::new(42);
}
EOF
    sync_view_detail="$(head -n 3 "$PROBE_DIR/sync_view.err" | tr '\n' ' ')"
fi

# Probe 2: #[optimize(speed|size|none)] attribute
cat > "$PROBE_DIR/opt_probe.rs" << 'EOF'
#[optimize(speed)]
fn fast_mix(mut x: u64) -> u64 {
    for _ in 0..100 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
    }
    x
}

#[optimize(size)]
fn small_mix(mut x: u64) -> u64 {
    for _ in 0..100 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
    }
    x
}

fn main() {
    println!("{} {}", fast_mix(1), small_mix(1));
}
EOF
opt_status="UNSTABLE_OR_UNAVAILABLE"
opt_detail=""
if rustc +"$CAND_TC" --edition=2024 -O "$PROBE_DIR/opt_probe.rs" -o "$PROBE_DIR/opt_probe" >"$PROBE_DIR/opt_probe.err" 2>&1; then
    opt_status="AVAILABLE_STABLE"
    opt_detail="compiled cleanly with -O (prohibited on unverified crypto hot paths)"
else
    opt_detail="$(head -n 3 "$PROBE_DIR/opt_probe.err" | tr '\n' ' ')"
fi

# Probe 3: pointer::is_aligned, align_offset, C ABI ZST check
cat > "$PROBE_DIR/align_zst.rs" << 'EOF'
#[repr(C)]
struct Aligned {
    a: u64,
    b: u32,
}

fn main() {
    let x = Aligned { a: 7, b: 9 };
    let p: *const Aligned = &x;
    assert!(p.is_aligned());
    assert_eq!(p.align_offset(8), 0);
    assert_eq!(std::mem::size_of::<()>(), 0);
    println!("ALIGN_ZST_OK");
}
EOF
align_status="FAIL"
if rustc +"$CAND_TC" --edition=2024 "$PROBE_DIR/align_zst.rs" -o "$PROBE_DIR/align_zst" >"$PROBE_DIR/align_zst.err" 2>&1 && "$PROBE_DIR/align_zst" >/dev/null 2>&1; then
    align_status="PASS"
fi

# Probe 4: Git CLI default-fetch refusal under hermetic env
mkdir -p "$PROBE_DIR/git_crate/src"
cat > "$PROBE_DIR/git_crate/Cargo.toml" << 'EOF'
[package]
name = "git-refusal-probe"
version = "0.1.0"
edition = "2024"

[dependencies]
evil-probe = { git = "https://127.0.0.1:9/nonexistent/repo.git" }
EOF
printf 'fn main() {}\n' > "$PROBE_DIR/git_crate/src/main.rs"
git_refusal_status="FAIL"
if ! (cd "$PROBE_DIR/git_crate" && \
    CARGO_NET_OFFLINE=true \
    CARGO_NET_GIT_FETCH_WITH_CLI=false \
    GIT_CONFIG_NOSYSTEM=1 \
    GIT_CONFIG_GLOBAL=/dev/null \
    GIT_TERMINAL_PROMPT=0 \
    GIT_ASKPASS=/bin/false \
    SSH_AUTH_SOCK="" \
    cargo +"$CAND_TC" check --offline) >"$PROBE_DIR/git_refusal.log" 2>&1; then
    git_refusal_status="PASS"
fi
git_refusal_detail="$(tail -n 2 "$PROBE_DIR/git_refusal.log" | tr '\n' ' ')"

# ---------------------------------------------------------------------------
# Write qualification-results.json
# ---------------------------------------------------------------------------
jq -n \
    --arg schema "ckx-tsc-001-results/v1" \
    --arg generated_at "$GENERATED_AT" \
    --arg git_sha "$GIT_SHA" \
    --arg default_ver "$DEFAULT_VER" \
    --arg base_ver "$BASE_VER" \
    --arg cand_ver "$CAND_VER" \
    --arg base_cargo "$BASE_CARGO" \
    --arg cand_cargo "$CAND_CARGO" \
    --argjson workspaces "$(jq -s '.' "$WS_ROWS")" \
    --argjson wasm_b_ok "$wasm_b_ok" \
    --argjson wasm_c_ok "$wasm_c_ok" \
    --argjson wasm_b_bytes "$wasm_b_bytes" \
    --argjson wasm_c_bytes "$wasm_c_bytes" \
    --arg wasm_b_sha "$wasm_b_sha" \
    --arg wasm_c_sha "$wasm_c_sha" \
    --argjson wasm_parity "$wasm_parity" \
    --argjson repro "$(jq -s '.' "$REPRO_ROWS")" \
    --arg sync_view_status "$sync_view_status" \
    --arg sync_view_detail "$sync_view_detail" \
    --arg opt_status "$opt_status" \
    --arg opt_detail "$opt_detail" \
    --arg align_status "$align_status" \
    --arg git_refusal_status "$git_refusal_status" \
    --arg git_refusal_detail "$git_refusal_detail" \
    '{
        schema_version: $schema,
        generated_at: $generated_at,
        git_sha: $git_sha,
        default_rustc_version: $default_ver,
        baseline_rustc_version: $base_ver,
        candidate_rustc_version: $cand_ver,
        baseline_cargo_version: $base_cargo,
        candidate_cargo_version: $cand_cargo,
        workspaces: $workspaces,
        wasm32_kernel: {
            baseline_build_ok: $wasm_b_ok,
            candidate_build_ok: $wasm_c_ok,
            baseline_size_bytes: $wasm_b_bytes,
            candidate_size_bytes: $wasm_c_bytes,
            baseline_sha384: $wasm_b_sha,
            candidate_sha384: $wasm_c_sha
        },
        reproducibility: $repro,
        feature_probes: {
            sync_view_status: $sync_view_status,
            sync_view_detail: $sync_view_detail,
            sync_view_candidate_sites: [
                "services/ckodex-gate/src/server.rs",
                "services/ckx-agent-sandbox/src/lib.rs",
                "services/dagger-lb-rs/src/lib.rs"
            ],
            optimize_attr_status: $opt_status,
            optimize_attr_detail: $opt_detail,
            pointer_align_zst_status: $align_status,
            git_cli_refusal_status: $git_refusal_status,
            git_cli_refusal_detail: $git_refusal_detail,
            wasm32_build_parity: $wasm_parity
        }
    }' > "$OUT_DIR/qualification-results.json"

echo "=== Wrote $OUT_DIR/m0-inventory.json and $OUT_DIR/qualification-results.json ==="
