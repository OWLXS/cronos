#!/usr/bin/env bash
# boot-diff.sh — compare stock vs root-patched boot/init_boot/vendor_boot image
# Auto-detects active slot (ro.boot.slot_suffix) and target partition if omitted.
# Usage: ./flows/boot-diff.sh [stock-image] [partition-name] [serial]
set -euo pipefail
cd "$(dirname "$0")/.."

STOCK="${1:-}"
PART="${2:-}"
SERIAL="${3:-}"
BIN=out/cronos

ADB=(adb)
[[ -n "$SERIAL" ]] && ADB+=(-s "$SERIAL")

SLOT="$("${ADB[@]}" shell getprop ro.boot.slot_suffix 2>/dev/null | tr -d '\r\n' || true)"

# Auto-detect partition if not specified: prefer init_boot if present on device, else boot.
if [[ -z "$PART" ]]; then
    if "${ADB[@]}" shell "su -c 'test -e /dev/block/by-name/init_boot${SLOT}'" 2>/dev/null; then
        PART="init_boot"
    else
        PART="boot"
    fi
fi

if [[ -z "$STOCK" ]]; then
    STOCK="out/stock/partitions/${PART}.img"
fi
[[ -f "$STOCK" ]] || { echo "error: stock image not found at $STOCK" >&2; exit 1; }

if [[ ! -x "$BIN" ]]; then
    if ! command -v go >/dev/null 2>&1 && [[ -d "$HOME/tools/go/bin" ]]; then
        export PATH="$HOME/tools/go/bin:$PATH"
    fi
    go build -o "$BIN" ./cmd/cronos
fi

mkdir -p out
PATCHED="out/${PART}-patched.img"
BLK="/dev/block/by-name/${PART}${SLOT}"

echo "== pulling patched ${PART} from device (${BLK}, requires root)..."
"${ADB[@]}" exec-out "su -c 'cat ${BLK}'" > "$PATCHED"
[[ -s "$PATCHED" ]] || { echo "error: pulled 0 bytes from ${BLK}" >&2; exit 1; }

"$BIN" boot-diff --stock "$STOCK" --patched "$PATCHED" --out out/boot-exclude.txt
echo
echo "== exclude filter written: out/boot-exclude.txt"
