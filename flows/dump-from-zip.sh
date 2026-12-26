#!/usr/bin/env bash
# dump-from-zip.sh — extract blobs from a stock full OTA zip (payload.bin)
# Usage: ./flows/dump-from-zip.sh <ota.zip> [out-dir] [partitions-csv]
set -euo pipefail
cd "$(dirname "$0")/.."

ZIP="${1:?usage: dump-from-zip.sh <ota.zip> [out-dir] [partitions-csv]}"
OUT="${2:-out/stock}"
PARTS="${3:-}"
BIN=out/cronos

if [[ ! -x "$BIN" ]]; then
    if ! command -v go >/dev/null 2>&1 && [[ -d "$HOME/tools/go/bin" ]]; then
        export PATH="$HOME/tools/go/bin:$PATH"
    fi
    go build -o "$BIN" ./cmd/cronos
fi

ARGS=(dump --zip "$ZIP" --out "$OUT")
[[ -n "$PARTS" ]] && ARGS+=(--partitions "$PARTS")

"$BIN" "${ARGS[@]}"
"$BIN" report --dir "$OUT"
echo
echo "== dump complete: $OUT (README.txt generated)"
