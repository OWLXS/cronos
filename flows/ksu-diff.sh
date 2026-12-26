#!/usr/bin/env bash
# ksu-diff.sh — compatibility wrapper forwarding to boot-diff.sh
# Usage: ./flows/ksu-diff.sh [stock-image] [partition-name] [serial]
set -euo pipefail
exec "$(dirname "$0")/boot-diff.sh" "$@"
