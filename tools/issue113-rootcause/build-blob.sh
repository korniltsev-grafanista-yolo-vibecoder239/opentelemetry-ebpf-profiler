#!/usr/bin/env bash
# build-blob.sh <src-root> [image]: build <src-root>/support/ebpf/tracer.ebpf.$ARCH with
# the pinned clang-17 toolchain in docker (image from Dockerfile.clang17). <src-root> is a
# copy of the repository (at least support/ebpf and tools/errors-codegen).
# ARCH=amd64 (default) or arm64.
set -euo pipefail
src=$(cd "$1" && pwd)
image=${2:-issue113-clang17}
HERE=$(cd "$(dirname "$0")" && pwd)
docker=${DOCKER:-sudo -n docker}
$docker image inspect "$image" >/dev/null 2>&1 || $docker build -q -t "$image" -f "$HERE/Dockerfile.clang17" "$HERE"
rm -f "$src"/support/ebpf/*.o "$src"/support/ebpf/*.d
# errors.h is committed; keep make from regenerating it (that step needs Go).
touch -d 2020-01-01 "$src"/tools/errors-codegen/errors.json 2>/dev/null || true
touch "$src"/support/ebpf/errors.h
$docker run --rm --user "$(id -u):$(id -g)" -e ARCH="${ARCH:-amd64}" -v "$src:/src" -w /src/support/ebpf "$image" \
  bash -c 'make -j2 TARGET_ARCH=$ARCH CLANG_FORMAT=true >/dev/null && ls -la tracer.ebpf.$ARCH'
