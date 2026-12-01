#!/bin/bash
# Build the kallsyms stress tests (injected into package kallsyms via -overlay).
# Usage: build.sh [race|norace] [orig|trace|tracefix|fix]
#   orig      cilium/ebpf as pinned in go.mod
#   trace     + instrumentation: print RH_STALE_CLEANUP when an FD cleanup runs
#             after Disown (i.e. a second close of the raw fd number)
#   tracefix  trace + runtime.KeepAlive(fd) after cleanup.Stop() in Disown
#   fix       only the KeepAlive fix
# Output: $OUT/ks_stress.<mode>.<variant>.test (OUT defaults to <repo>/.scratch/kallsyms-ebadf)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT=${OUT:-$ROOT/.scratch/kallsyms-ebadf}
MODE=${1:-race}; VARIANT=${2:-orig}
mkdir -p "$OUT"
cd "$ROOT"
CIL=$(go list -m -f '{{.Dir}}' github.com/cilium/ebpf)
case "$(go list -m -f '{{.Version}}' github.com/cilium/ebpf)" in
  v0.22.0) ;; *) echo "cilium-overlay files were made from cilium/ebpf v0.22.0" >&2; exit 1;;
esac
# Files under GOMODCACHE cannot be overlaid, so patched variants build against a
# copy of the module selected through -modfile + replace.
modflags=()
if [ "$VARIANT" != orig ]; then
  [ -d "$HERE/cilium-overlay/$VARIANT" ] || { echo "unknown variant $VARIANT" >&2; exit 1; }
  CP=$OUT/cilium-$VARIANT
  rm -rf "$CP"; cp -r "$CIL" "$CP"; chmod -R u+w "$CP"
  for f in "$HERE/cilium-overlay/$VARIANT/"*.go.in; do
    b=$(basename "$f" .in); cp "$f" "$CP/internal/sys/$b"
  done
  cp go.mod "$OUT/go.$VARIANT.mod"; cp go.sum "$OUT/go.$VARIANT.sum"
  go mod edit -modfile="$OUT/go.$VARIANT.mod" -replace "github.com/cilium/ebpf=$CP"
  modflags=(-modfile="$OUT/go.$VARIANT.mod")
fi
J=$OUT/overlay.json
echo "{\"Replace\":{\"$ROOT/kallsyms/ks_rhstress_test.go\":\"$HERE/ks_rhstress_test.go.in\"}}" > "$J"
flags=()
[ "$MODE" = race ] && flags+=(-race)
CGO_ENABLED=1 go test "${flags[@]}" "${modflags[@]}" -c -overlay "$J" -o "$OUT/ks_stress.$MODE.$VARIANT.test" ./kallsyms
echo "built $OUT/ks_stress.$MODE.$VARIANT.test"
