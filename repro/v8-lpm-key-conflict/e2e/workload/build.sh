#!/usr/bin/env bash
# Build the e2e workload into $1 (default <repo>/.scratch/bin).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../../../../.scratch/bin}
CC=${CC:-$(command -v cc || command -v gcc || command -v clang-22)}
mkdir -p "$OUT"
"$CC" -O1 -fPIC -shared -o "$OUT/libflipT.so" "$HERE/flipT.c"
"$CC" -O1 -fPIC -shared -o "$OUT/libfliptrig.so" "$HERE/trig.c"
"$CC" -O2 -fPIC -shared -o "$OUT/flip.so" "$HERE/flip.c" -lpthread
# Offsets of the spin functions relative to file offset 0x1000 (the mapped window).
off() { # lib sym
  local va segva
  va=$(nm -D "$1" | awk -v s="$2" '$3==s {print $1}')
  # vaddr of the executable PT_LOAD that starts at file offset 0x1000
  segva=$(readelf -lW "$1" | awk '$1=="LOAD" && $2=="0x001000" {print $3}')
  printf '%#x\n' $(( 0x$va - segva ))
}
echo "FLIP_FN=$(off "$OUT/libflipT.so" flipT_spin)" > "$OUT/offsets.env"
echo "FLIP_TRIG_FN=$(off "$OUT/libfliptrig.so" trig_spin)" >> "$OUT/offsets.env"
cat "$OUT/offsets.env"
readelf -lW "$OUT/libflipT.so" | grep LOAD
