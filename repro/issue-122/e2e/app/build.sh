#!/usr/bin/env bash
# Builds release N of the test app into OUT/appN with a deterministic layout.
#   build.sh OUTDIR N PADN
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(cd "$1" && pwd) N=$2 PAD=$3
W=$(mktemp -d "$OUT/.app$N.XXXX")
sed "s/RELN/$N/g" "$HERE/main.go.tmpl" > "$W/main.go"
{
  echo "package main"
  for i in $(seq "$PAD"); do
    echo "//go:noinline"
    echo "func r${N}pad$i(n int) int { a := []int{n, $i, n * $i, n + $i}; for j := range a { a[j] = a[j]*$i + j*n; if a[j]%7 == $((i % 7)) { a[j] ^= $i } }; return a[0] + a[1]*3 + a[2]*5 + a[3]*7 }"
  done
  echo "//go:noinline"
  echo "func pad(n int) int { s := 0"
  for i in $(seq "$PAD"); do echo "  s += r${N}pad$i(n)"; done
  echo "  return s }"
} > "$W/a_pad.go"
printf 'module app%s\n\ngo 1.24\n' "$N" > "$W/go.mod"
(cd "$W" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$OUT/app$N" .)
rm -rf "$W"
