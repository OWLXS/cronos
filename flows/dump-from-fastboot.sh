#!/usr/bin/env bash
# dump-from-fastboot.sh — extract blobs from a fastboot firmware directory (*.img, super.img / sparsechunks)
# Usage: ./flows/dump-from-fastboot.sh <images-dir> [out-dir] [partitions-csv]
set -euo pipefail
cd "$(dirname "$0")/.."

IMGS="${1:?usage: dump-from-fastboot.sh <images-dir> [out-dir] [partitions-csv]}"
OUT="${2:-out/stock}"
PARTS="${3:-}"
BIN=out/cronos

if [[ ! -x "$BIN" ]]; then
    if ! command -v go >/dev/null 2>&1 && [[ -d "$HOME/tools/go/bin" ]]; then
        export PATH="$HOME/tools/go/bin:$PATH"
    fi
    go build -o "$BIN" ./cmd/cronos
fi

ARGS=(dump --dir "$IMGS" --out "$OUT")
[[ -n "$PARTS" ]] && ARGS+=(--partitions "$PARTS")

"$BIN" "${ARGS[@]}"
"$BIN" report --dir "$OUT"
echo
echo "== dump complete: $OUT (README.txt generated)"
