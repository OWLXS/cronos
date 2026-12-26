#!/usr/bin/env bash
# dump-from-tar.sh — extract blobs from a Samsung .tar/.tar.md5 or generic tar firmware archive
# Usage: ./flows/dump-from-tar.sh <firmware.tar|tar.md5> [out-dir] [partitions-csv]
set -euo pipefail
cd "$(dirname "$0")/.."

TAR="${1:?usage: dump-from-tar.sh <firmware.tar|tar.md5> [out-dir] [partitions-csv]}"
OUT="${2:-out/stock}"
PARTS="${3:-}"
BIN=out/cronos

if [[ ! -x "$BIN" ]]; then
    if ! command -v go >/dev/null 2>&1 && [[ -d "$HOME/tools/go/bin" ]]; then
        export PATH="$HOME/tools/go/bin:$PATH"
    fi
    go build -o "$BIN" ./cmd/cronos
fi

ARGS=(dump --tar "$TAR" --out "$OUT")
[[ -n "$PARTS" ]] && ARGS+=(--partitions "$PARTS")

"$BIN" "${ARGS[@]}"
"$BIN" report --dir "$OUT"
echo
echo "== dump complete: $OUT (README.txt generated)"
