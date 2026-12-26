#!/usr/bin/env bash
# validate-vendor.sh — compare a generated vendor tree against a reference tree
# (files, SHA-256 hashes, and Android.bp / *.mk diffs).
#
# Usage: validate-vendor.sh <generated-vendor-dir> <reference-vendor-dir> <report-file>
set -euo pipefail

OURS="${1:?usage: validate-vendor.sh <generated-vendor-dir> <reference-vendor-dir> <report-file>}"
REF="${2:?missing reference vendor dir}"
REPORT="${3:?missing report output path}"

[[ -d "$OURS" ]] || { echo "error: $OURS does not exist" >&2; exit 1; }
[[ -d "$REF" ]]  || { echo "error: $REF does not exist" >&2; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "== validate-vendor: $(basename "$OURS") vs $(basename "$REF") ==" | tee "$REPORT"
echo "generated at $(date '+%Y-%m-%d %H:%M:%S')" | tee -a "$REPORT"

# --- 1. file set comparison ---
( cd "$OURS" && find . -type f | sort ) > "$TMP/ours.lst"
( cd "$REF"  && find . -type f | sort ) > "$TMP/ref.lst"

comm -23 "$TMP/ref.lst" "$TMP/ours.lst" > "$TMP/missing.lst"
comm -13 "$TMP/ref.lst" "$TMP/ours.lst" > "$TMP/extra.lst"

{
  echo
  echo "--- MISSING IN GENERATED TREE (present in reference): $(wc -l < "$TMP/missing.lst")"
  cat "$TMP/missing.lst"
  echo
  echo "--- EXTRA IN GENERATED TREE (absent from reference): $(wc -l < "$TMP/extra.lst")"
  cat "$TMP/extra.lst"
} | tee -a "$REPORT"

# --- 2. SHA-256 comparison of common files ---
comm -12 "$TMP/ref.lst" "$TMP/ours.lst" > "$TMP/common.lst"
{
  echo
  echo "--- HASH MISMATCHES (common files):"
  diffcount=0
  while IFS= read -r f; do
    h1=$(sha256sum "$OURS/$f" | cut -d' ' -f1)
    h2=$(sha256sum "$REF/$f"  | cut -d' ' -f1)
    if [[ "$h1" != "$h2" ]]; then
      echo "  $f"
      echo "    generated: $h1"
      echo "    reference: $h2"
      diffcount=$((diffcount + 1))
    fi
  done < "$TMP/common.lst"
  echo "  total hash mismatches: $diffcount / $(wc -l < "$TMP/common.lst") common files"
} | tee -a "$REPORT"

# --- 3. makefile diffs (Android.bp / *.mk) ---
{
  echo
  echo "--- MAKEFILE DIFFS (Android.bp, *.mk):"
  for mf in Android.bp BoardConfigVendor.mk; do
    for cand in "$REF/$mf" "$REF"/*-vendor.mk; do
      [[ -f "$cand" ]] || continue
      rel="${cand#"$REF"/}"
      if [[ -f "$OURS/$rel" ]]; then
        if ! diff -q "$OURS/$rel" "$cand" >/dev/null; then
          echo "### $rel"
          diff -u "$cand" "$OURS/$rel" | head -80 || true
        fi
      else
        echo "### $rel MISSING in generated tree"
      fi
    done
  done
} | tee -a "$REPORT"

echo | tee -a "$REPORT"
echo "report saved to $REPORT"
