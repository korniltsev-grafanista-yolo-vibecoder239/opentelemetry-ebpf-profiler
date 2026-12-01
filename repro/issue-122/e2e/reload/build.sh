#!/usr/bin/env bash
# Builds the reload helper and two plugin versions into OUTDIR.
#   build.sh OUTDIR
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(cd "$1" && pwd)
gcc -O2 -o "$OUT/reload" "$HERE/reload.c" -ldl
plugin() { # version pad stack where(pre|post)
  local W; W=$(mktemp -d "$OUT/.plugin$1.XXXX")
  sed -e "s/VERN/$1/g" -e "s/STACKN/$3/g" "$HERE/plugin.c.tmpl" > "$W/plugin.c"
  {
    for i in $(seq "$2"); do
      echo "__attribute__((noinline)) int v${1}pad$i(int n) { volatile int a[$(( (i % 13) + 2 ))]; for (int j = 0; j < $(( (i % 13) + 2 )); j++) a[j] = n * $i + j; return a[0] + a[1]; }"
    done
    echo "static int pad(int n) { int s = 0;"
    for i in $(seq "$2"); do echo "  s += v${1}pad$i(n);"; done
    echo "  return s; }"
  } > "$W/pad.tmp"
  : > "$W/pre.h"; : > "$W/post.h"; mv "$W/pad.tmp" "$W/$4.h"
  gcc -O2 -fPIC -shared -fomit-frame-pointer -fasynchronous-unwind-tables -o "$OUT/plugin$1.so" "$W/plugin.c"
  rm -rf "$W"
}
plugin 1 60 64 pre
plugin 2 60 512 post
