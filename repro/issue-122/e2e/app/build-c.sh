#!/usr/bin/env bash
# Builds native release N of the test app into OUT/cappN.
#   build-c.sh OUTDIR N PADN STACKN
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(cd "$1" && pwd) N=$2 PAD=$3 STACK=$4
W=$(mktemp -d "$OUT/.capp$N.XXXX")
sed -e "s/RELN/$N/g" -e "s/STACKN/$STACK/g" "$HERE/main.c.tmpl" > "$W/main.c"
{
  for i in $(seq "$PAD"); do
    echo "__attribute__((noinline)) int r${N}pad$i(int n) { volatile int a[$(( (i % 13) + 2 ))]; for (int j = 0; j < $(( (i % 13) + 2 )); j++) a[j] = n * $i + j; return a[0] + a[1]; }"
  done
  echo "static int pad(int n) { int s = 0;"
  for i in $(seq "$PAD"); do echo "  s += r${N}pad$i(n);"; done
  echo "  return s; }"
} > "$W/pad.h"
gcc -O2 -fomit-frame-pointer -fasynchronous-unwind-tables -g -o "$OUT/capp$N" "$W/main.c"
rm -rf "$W"
