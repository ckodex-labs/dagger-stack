#!/bin/sh
# Link a versioned Linux ELF libdagger.so.1 from a static archive using specs/abi/libdagger.map.
#
# Why not cargo:rustc-cdylib-link-arg?
# rustc passes its own version script when linking a cdylib; passing a second --version-script
# silently succeeds with warnings ("attempt to reassign symbol ... of VER_NDX_GLOBAL") while
# leaving all 32 symbols unversioned. Relinking from the static archive gives exact SONAME and
# LIBDAGGER_1.0 (23) + LIBDAGGER_1.1 (9) + LIBDAGGER_1.2 (2) symbol versions.

set -eu

ARCHIVE=""
MAP=""
OUT=""
CC_BIN="${CC:-cc}"
ZIG_TARGET=""
EXTRA_LDFLAGS="-lpthread -lm -ldl"
NM_BIN=""
READELF_BIN=""

usage() {
  echo "usage: $0 --archive <path.a> --map <libdagger.map> --out <dir/libdagger.so.1> [--cc <cc>] [--target <zig-target>] [--extra-ldflags \"<flags>\"] [--nm <nm>] [--readelf <readelf>]" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --archive) ARCHIVE="${2:-}"; shift 2 ;;
    --map) MAP="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --cc) CC_BIN="${2:-}"; shift 2 ;;
    --target) ZIG_TARGET="${2:-}"; shift 2 ;;
    --extra-ldflags) EXTRA_LDFLAGS="${2:-}"; shift 2 ;;
    --nm) NM_BIN="${2:-}"; shift 2 ;;
    --readelf) READELF_BIN="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "error: unknown option: $1" >&2; usage ;;
  esac
done

[ -n "$ARCHIVE" ] && [ -n "$MAP" ] && [ -n "$OUT" ] || usage
[ -f "$ARCHIVE" ] || { echo "error: archive not found: $ARCHIVE" >&2; exit 1; }
[ -f "$MAP" ] || { echo "error: version script not found: $MAP" >&2; exit 1; }

if [ -z "$NM_BIN" ]; then
  if command -v llvm-nm >/dev/null 2>&1; then
    NM_BIN="llvm-nm"
  elif [ -x /opt/homebrew/opt/llvm/bin/llvm-nm ]; then
    NM_BIN="/opt/homebrew/opt/llvm/bin/llvm-nm"
  elif command -v nm >/dev/null 2>&1; then
    NM_BIN="nm"
  else
    echo "error: neither llvm-nm nor nm found on PATH" >&2
    exit 1
  fi
fi

if [ -z "$READELF_BIN" ]; then
  if command -v llvm-readelf >/dev/null 2>&1; then
    READELF_BIN="llvm-readelf"
  elif [ -x /opt/homebrew/opt/llvm/bin/llvm-readelf ]; then
    READELF_BIN="/opt/homebrew/opt/llvm/bin/llvm-readelf"
  elif command -v readelf >/dev/null 2>&1; then
    READELF_BIN="readelf"
  else
    echo "error: neither llvm-readelf nor readelf found on PATH" >&2
    exit 1
  fi
fi

mkdir -p "$(dirname "$OUT")"

UNDEF_FLAGS=""
for sym in $(grep -oE '^[[:space:]]+dagger_[a-z0-9_]+' "$MAP" | tr -d ' \t'); do
  UNDEF_FLAGS="$UNDEF_FLAGS -Wl,-u,$sym"
done

if [ -z "$UNDEF_FLAGS" ]; then
  echo "error: extracted zero dagger_* symbols from $MAP" >&2
  exit 1
fi

# shellcheck disable=SC2086
if [ -n "$ZIG_TARGET" ]; then
  "$CC_BIN" cc -target "$ZIG_TARGET" -shared -o "$OUT" \
    $UNDEF_FLAGS "$ARCHIVE" \
    -Wl,-soname,libdagger.so.1 \
    -Wl,--version-script="$MAP" \
    -Wl,-z,noexecstack \
    -Wl,-z,relro,-z,now \
    -Wl,--no-undefined \
    $EXTRA_LDFLAGS
else
  "$CC_BIN" -shared -o "$OUT" \
    $UNDEF_FLAGS "$ARCHIVE" \
    -Wl,-soname,libdagger.so.1 \
    -Wl,--version-script="$MAP" \
    -Wl,-z,noexecstack \
    -Wl,-z,relro,-z,now \
    -Wl,--no-undefined \
    $EXTRA_LDFLAGS
fi

SONAME_LINE="$("$READELF_BIN" -d "$OUT" | grep -E '\(SONAME\).*\[libdagger\.so\.1\]' || true)"
if [ -z "$SONAME_LINE" ]; then
  echo "error: $OUT is missing expected SONAME [libdagger.so.1]" >&2
  "$READELF_BIN" -d "$OUT" >&2 || true
  exit 1
fi

EXPECTED_FILE="$(mktemp)"
ACTUAL_FILE="$(mktemp)"
cleanup_tmp() {
  rm -f "$EXPECTED_FILE" "$ACTUAL_FILE"
}
trap cleanup_tmp EXIT

awk '
  /^[[:space:]]*LIBDAGGER_[0-9._]+[[:space:]]*\{/ {
    ver = $1
    sub(/\{$/, "", ver)
    in_global = 0
    next
  }
  /^[[:space:]]*global:/ { in_global = 1; next }
  /^[[:space:]]*local:/ { in_global = 0; next }
  /^[[:space:]]*\}/ { in_global = 0; ver = ""; next }
  in_global && ver != "" {
    sym = $1
    sub(/;.*$/, "", sym)
    if (sym ~ /^[A-Za-z_][A-Za-z0-9_]*$/) {
      print sym "@@" ver
    }
  }
' "$MAP" | LC_ALL=C sort > "$EXPECTED_FILE"

# Exclude GNU binutils absolute version-definition pseudo-symbols (type A, e.g. A LIBDAGGER_1.0)
# so GNU nm and llvm-nm produce the exact same exported symbol set.
"$NM_BIN" -D --defined-only "$OUT" | awk 'NF >= 3 && $2 != "A" { print $3 }' | LC_ALL=C sort > "$ACTUAL_FILE"

TOTAL_SYMS="$(wc -l < "$ACTUAL_FILE" | tr -d ' ')"
V10_SYMS="$(grep -c '@@LIBDAGGER_1\.0$' "$ACTUAL_FILE" || true)"
V11_SYMS="$(grep -c '@@LIBDAGGER_1\.1$' "$ACTUAL_FILE" || true)"
V12_SYMS="$(grep -c '@@LIBDAGGER_1\.2$' "$ACTUAL_FILE" || true)"

echo "ELF verification ($OUT): SONAME=libdagger.so.1 total=$TOTAL_SYMS LIBDAGGER_1.0=$V10_SYMS LIBDAGGER_1.1=$V11_SYMS LIBDAGGER_1.2=$V12_SYMS"

if [ ! -s "$EXPECTED_FILE" ]; then
  echo "error: parsed zero expected <symbol>@@<version> entries from $MAP" >&2
  exit 1
fi

if ! diff -u "$EXPECTED_FILE" "$ACTUAL_FILE" >&2; then
  echo "error: exported <symbol>@@<version> set in $OUT does not match $MAP" >&2
  exit 1
fi
