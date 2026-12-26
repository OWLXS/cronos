#!/usr/bin/env bash
# full-verify.sh — verify ELF dependency graph, .rc/VINTF refs, and optional proprietary-files.txt diff
# Usage: ./flows/full-verify.sh [dump-dir] [proprietary-files.txt]
set -euo pipefail
cd "$(dirname "$0")/.."

DIR="${1:-out/stock}"
PROPLIST="${2:-}"
BIN=out/cronos

if [[ ! -x "$BIN" ]]; then
    if ! command -v go >/dev/null 2>&1 && [[ -d "$HOME/tools/go/bin" ]]; then
        export PATH="$HOME/tools/go/bin:$PATH"
    fi
    go build -o "$BIN" ./cmd/cronos
fi

ARGS=(verify --dir "$DIR")
if [[ -n "$PROPLIST" ]]; then
    [[ -f "$PROPLIST" ]] || { echo "error: proprietary-files list not found: $PROPLIST" >&2; exit 1; }
    ARGS+=(--proprietary-list "$PROPLIST")
fi

"$BIN" "${ARGS[@]}"
