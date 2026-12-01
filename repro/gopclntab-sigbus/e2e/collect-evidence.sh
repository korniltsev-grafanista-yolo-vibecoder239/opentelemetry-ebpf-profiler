#!/usr/bin/env bash
# Copies the small, path-trimmed parts of a run.sh output dir into evidence/.
#   collect-evidence.sh OUTDIR NAME
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1; NAME=$2; E=$HERE/../evidence; mkdir -p "$E"
REPO=$(cd "$HERE/../../.." && pwd)
trim() { sed "s#$REPO/##g; s#/home/user/.vibe/worktrees/opentelemetry-ebpf-profiler/#WT/#g; s#/home/user/.local/go/#GOROOT/#g"; }
{ echo "## events"; trim < "$OUT/events.txt"
  echo; echo "## processes mapping a gospin copy before truncation (pid cmdline -> copies)"; trim < "$OUT/maps-before.txt"
  echo; echo "## collector.log: fault/crash lines and the first stack (if any)"
  n=$(grep -n "unexpected fault address" "$OUT/collector.log" | head -1 | cut -d: -f1 || true)
  if [ -n "$n" ]; then sed -n "$n,$((n+40))p" "$OUT/collector.log" | cut -c1-300 | trim; else
    grep -iE "fault|truncat|sigbus|gopclntab" "$OUT/collector.log" | cut -c1-300 | trim | head -20; fi
  if [ -f "$OUT/metrics-go.txt" ]; then echo; echo "## Go symbolization metrics 15s after truncation"; cat "$OUT/metrics-go.txt"; fi
  echo; echo "## last 3 B samples (frames leaf to root)"; tail -3 "$OUT/samples-B.jsonl" | trim | cut -c1-400
} > "$E/e2e-$NAME.txt"
echo "wrote $E/e2e-$NAME.txt ($(wc -c < "$E/e2e-$NAME.txt") bytes)"
