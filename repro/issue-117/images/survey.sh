#!/usr/bin/env bash
# Pulls the images in images.txt (through mirror.gcr.io, a Docker Hub mirror),
# copies every ELF file whose name an interpreter loader could match out of
# each image, and runs tools/interpcount on them.
#
#   survey.sh OUTDIR        (needs sudo -n docker; files go to OUTDIR/files)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
BIN=$(realpath -m "${BIN:-$HERE/../scratch/bin}")
REG=${REG:-mirror.gcr.io/library}
NAME=kk-issue-117-survey
: > "$OUT/candidates.txt"
trap 'sudo -n docker rm -f $NAME >/dev/null 2>&1 || true' EXIT
while read -r img; do
  [ -z "$img" ] && continue
  tag=${img//[:\/]/_}
  root=$OUT/files/$tag
  sudo -n docker pull -q "$REG/$img" > /dev/null
  sudo -n docker image inspect "$REG/$img" --format "$img {{.Id}} {{.Size}}" >> "$OUT/images-pulled.txt"
  sudo -n docker rm -f $NAME >/dev/null 2>&1 || true
  sudo -n docker run -d --name $NAME --network none --entrypoint sleep "$REG/$img" 600 > /dev/null
  sudo -n docker exec $NAME sh -c 'find / -xdev -type f \( -name "python[0-9]*" -o -name "libpython*" \
      -o -name perl -o -name "libperl.so*" -o -name "php*" -o -name "libphp*.so" -o -name ruby \
      -o -name "libruby*.so*" -o -name node -o -name nsolid -o -name "libnode.so*" \) 2>/dev/null' \
    | grep -v '\.py$\|\.pyc$\|\.ini\|\.h$\|\.pc$\|\.conf' | sort > "$OUT/list.$tag"
  mkdir -p "$root"
  while read -r p; do
    mkdir -p "$root$(dirname "$p")"
    sudo -n docker cp "$NAME:$p" "$root$p" 2>/dev/null || continue
    echo "$img $root $p" >> "$OUT/candidates.txt"
  done < "$OUT/list.$tag"
  sudo -n docker rm -f $NAME > /dev/null
  sudo -n chown -R "$(id -u):$(id -g)" "$root"
  echo "$img: $(wc -l < "$OUT/list.$tag") candidates"
done < "$HERE/images.txt"
"$BIN/interpcount" < "$OUT/candidates.txt" > "$OUT/interpcount.tsv" 2> "$OUT/interpcount.err"
