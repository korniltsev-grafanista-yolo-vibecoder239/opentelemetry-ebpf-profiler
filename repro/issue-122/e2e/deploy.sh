#!/usr/bin/env bash
# The realistic part of the issue 122 check: tarball A/B deploys of reproducibly
# built services on a small, private ext4 filesystem.
#
#   deploy.sh OUTDIR BINDIR RUNAS_UID RUNAS_GID
#
# Runs as root inside a private mount namespace (run.sh starts it with
# unshare -m). It creates and loop-mounts OUTDIR/fs.img at OUTDIR/mnt, so the
# mount is not visible outside the namespace, and runs the services as RUNAS.
#
# Every release tarball is made with the same fixed mtime (tar --mtime, as
# reproducible release pipelines and SOURCE_DATE_EPOCH builds do). tar unlinks
# the running binary and creates a new file, so release 2 gets a new inode while
# release 1 still runs. Release 3 is extracted after release 1 has exited, and
# ext4 hands it release 1's inode number. All three files have the same mtime,
# different sizes and different ctimes.
#
# Scenario "go": a canary instance keeps running release 1 from its own copy,
# so release 1's FileID stays in use. The profiler keeps the first file it
# saw for a Go FileID mapped (gopclntab), so the canary starts first; otherwise
# the profiler pins release 1's inode and ext4 cannot reuse it.
# Scenario "c": a native (C) service with no canary. Nothing pins the inode, and
# release 1's stack deltas stay loaded for ExecutableUnloadDelay (5 min) after
# it exits.
# Scenario "nix": Nix store style. Every release lives in its own store path,
# all files have mtime 1. Release 1's path is garbage collected after it exits
# and release 3 is added under a new store path. Different path, same inode.
# Scenario "reload": one process dlopens plugin v1, dlcloses it, replaces the
# file (unlink + create: new inode allocation, new mtime) with plugin v2 and
# dlopens it again at the same address. This exercises the per-process mapping
# reuse in SynchronizeProcess, which compares only vaddr, length, device and
# inode, not the ELF info cache.
set -euo pipefail
OUT=$1 BIN=$2 RUID=$3 RGID=$4
CPU=${CPU:-13}
EV=$OUT/events.txt
IMG=$OUT/fs.img MNT=$OUT/mnt
ns() { date +%s%N; }
ev() { echo "$* $(ns)" >> "$EV"; }
as_user() { setpriv --reuid="$RUID" --regid="$RGID" --init-groups "$@"; }

truncate -s 64M "$IMG"
mkfs.ext4 -q -F -N 256 "$IMG"
mkdir -p "$MNT"
mount -o loop "$IMG" "$MNT"
# Lazy unmount: other system-wide profilers on the box may still map our files.
trap 'umount "$MNT" 2>/dev/null || umount -l "$MNT"; rm -f "$IMG"' EXIT
chown "$RUID:$RGID" "$MNT"
ev "FS $(stat -c 'dev=%D' "$MNT")"

mkrel() { # kind release binary
  local st=$MNT/rel/stage-$1$2
  as_user mkdir -p "$st/bin"
  as_user cp "$3" "$st/bin/app"
  as_user tar --mtime=@1700000000 --owner=0 --group=0 -C "$st" -cf "$MNT/rel/$1$2.tar" bin
  rm -rf "$st"
}
deploy() { # kind release dir
  as_user mkdir -p "$3"
  as_user tar -C "$3" -xf "$MNT/rel/$1$2.tar"
  ev "DEPLOY $1 rel$2 $3 $(stat -c 'ino=%i size=%s mtime=%Y ctime=%Z' "$3/bin/app")"
}
start() { # kind release dir args...
  local k=$1 r=$2 d=$3; shift 3
  taskset -c "$CPU" setpriv --reuid="$RUID" --regid="$RGID" --init-groups "$d/bin/app" "$@" >> "$OUT/app.log" 2>&1 &
  PID=$!; sleep 0.3
  ev "START $k rel$r pid=$PID $d $(stat -L -c 'ino=%i' /proc/$PID/exe)"
}

as_user mkdir -p "$MNT/rel"
for n in 1 2 3; do mkrel go $n "$BIN/app$n"; mkrel c $n "$BIN/capp$n"; done

nix_add() { # release hash
  local d=$MNT/srv/nix/store/$2-app-$1
  as_user mkdir -p "$d/bin"
  as_user cp "$BIN/capp$1" "$d/bin/app"
  as_user touch -h -d @1 "$d/bin/app" "$d/bin" "$d"
  ev "DEPLOY nix rel$1 $d $(stat -c 'ino=%i size=%s mtime=%Y ctime=%Z' "$d/bin/app")"
}
for s in ${SCENARIOS:-go c nix reload}; do
  if [ "$s" = reload ]; then
    D=$MNT/srv/plugins
    as_user mkdir -p "$D/bin"
    as_user cp "$BIN/reload" "$D/bin/reload"
    taskset -c "$CPU" setpriv --reuid="$RUID" --regid="$RGID" --init-groups \
      "$D/bin/reload" "$D/plugin.so" "$BIN/plugin1.so" "$BIN/plugin2.so" 20 >> "$OUT/app.log" 2>&1 &
    PR=$!; sleep 0.3
    ev "START reload rel0 pid=$PR $D ino=0"
    wait "$PR" || true; ev "EXIT reload pid=$PR"
    continue
  fi
  if [ "$s" = nix ]; then
    nix_add 1 aaaaaaaa; start nix 1 "$MNT/srv/nix/store/aaaaaaaa-app-1" 20; P1=$PID
    sleep 8
    nix_add 2 bbbbbbbb
    wait "$P1" || true; ev "EXIT nix rel1 pid=$P1"
    start nix 2 "$MNT/srv/nix/store/bbbbbbbb-app-2" 25; P2=$PID
    sleep 3
    rm -rf "$MNT/srv/nix/store/aaaaaaaa-app-1"; ev "GC nix rel1"   # nix-collect-garbage
    sleep 7
    nix_add 3 cccccccc
    wait "$P2" || true; ev "EXIT nix rel2 pid=$P2"
    start nix 3 "$MNT/srv/nix/store/cccccccc-app-3" 25; P3=$PID
    wait "$P3" || true; ev "EXIT nix rel3 pid=$P3"
    continue
  fi
  APP=$MNT/srv/$s-app
  if [ "$s" = go ]; then
    deploy go 1 "$MNT/srv/go-canary"
    start go 1 "$MNT/srv/go-canary" 4 150; PC=$PID   # burn 4 s, then idle
    sleep 8
  fi
  deploy "$s" 1 "$APP"
  start "$s" 1 "$APP" 20; P1=$PID
  sleep 8
  deploy "$s" 2 "$APP"   # release 1 still runs: its inode stays allocated
  wait "$P1" || true; ev "EXIT $s rel1 pid=$P1"
  start "$s" 2 "$APP" 25; P2=$PID
  sleep 10
  deploy "$s" 3 "$APP"   # unlinks release 2's file (still running); reuses release 1's inode
  wait "$P2" || true; ev "EXIT $s rel2 pid=$P2"
  start "$s" 3 "$APP" 25; P3=$PID
  wait "$P3" || true; ev "EXIT $s rel3 pid=$P3"
  if [ "$s" = go ]; then kill "$PC" 2>/dev/null || true; wait "$PC" || true; ev "EXIT go canary pid=$PC"; fi
done
