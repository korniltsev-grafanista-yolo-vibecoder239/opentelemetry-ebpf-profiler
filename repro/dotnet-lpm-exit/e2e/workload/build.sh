#!/usr/bin/env bash
# Build the PID-reuse workload into $1 (default <repo>/.scratch/bin) and write
# offsets.env (file offset of the executable PT_LOAD and sled offset in it).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../../../../.scratch/bin}
CC=${CC:-$(command -v cc || command -v gcc || command -v clang-22)}
mkdir -p "$OUT"
"$CC" -shared -nostdlib -Wl,-z,noexecstack -o "$OUT/libsled.so" "$HERE/sled.S"
"$CC" -O2 -o "$OUT/spinat" "$HERE/spinat.c"
"$CC" -O2 -o "$OUT/settid" "$HERE/settid.c"
read -r segoff segva < <(readelf -lW "$OUT/libsled.so" | awk '$1=="LOAD" && / R E / {print $2, $3}')
va=$(nm -D "$OUT/libsled.so" | awk '$3=="sled_spin" {print $1}')
printf 'SLED_FILEOFF=%#x\nSLED_FNOFF=%#x\n' $((segoff)) $(( 0x$va - segva )) > "$OUT/offsets.env"
cat "$OUT/offsets.env"
readelf -lW "$OUT/libsled.so" | grep LOAD
