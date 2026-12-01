#!/usr/bin/env bash
# Live count for issue 117: runs a real profiler (sampling CPU 14 only) and one
# short interpreter workload in each image of ../images/images.txt, pinned to
# CPU 14, one container at a time (CPU 14 so it can run next to run.sh), then reads the profiler's interpreter_offsets
# map with bpftool and matches its keys to the FileIDs from ../images/survey.sh.
#
#   containers.sh OUTDIR COLLECTOR_BINARY SURVEY_DIR
#
# Use a collector whose map is larger than 32 entries (the fix), otherwise the
# count saturates at 32. Needs sudo -n (profiler, bpftool, docker).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
COLLECTOR=$2
SURVEY=$(cd "$3" && pwd)
BIN=$(realpath -m "${BIN:-$HERE/../scratch/bin}")
REG=${REG:-mirror.gcr.io/library}
CPU=${CPU:-14}
PIN=/sys/fs/bpf/kk-issue-117-live
SINKPORT=48173
METRICSPORT=48174
NAME=kk-issue-117-live
EV=$OUT/events.txt
: > "$EV"
ns() { date +%s%N; }

SINK_PID= ; COLL_PID=
cleanup() {
  sudo -n docker rm -f $NAME > /dev/null 2>&1 || true
  [ -n "$COLL_PID" ] && sudo -n kill -INT "$COLL_PID" 2>/dev/null || true
  for _ in $(seq 30); do [ -n "$COLL_PID" ] && [ -d "/proc/$COLL_PID" ] && sleep 1 || break; done
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  sudo -n rm -rf "$PIN" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# profiler.yaml with this run's CPU, ports and bpf_fs_root.
sed -e "s/pin_cpu_ids: \"15\"/pin_cpu_ids: \"$CPU\"/" -e "s/48171/$SINKPORT/" -e "s/48172/$METRICSPORT/" \
  -e "s#/sys/fs/bpf/kk-issue-117/#$PIN/#" "$HERE/profiler.yaml" > "$OUT/profiler.yaml"
"$BIN/sink" -listen 127.0.0.1:$SINKPORT -exe-substr "python,node,ruby,php,perl,apache" \
  > "$OUT/samples.jsonl" 2> "$OUT/sink.log" &
SINK_PID=$!
sudo -n mkdir -p "$PIN"
sudo -n "$COLLECTOR" --config "$OUT/profiler.yaml" --feature-gates=+service.profilesSupport \
  > "$OUT/collector.log" 2>&1 &
SUDO_PID=$!
for _ in $(seq 60); do COLL_PID=$(pgrep -P "$SUDO_PID" | head -1 || true); [ -n "$COLL_PID" ] && break; sleep 0.5; done
for _ in $(seq 120); do curl -s -m 2 127.0.0.1:$METRICSPORT/metrics | grep -q '^bpf_' && break; sleep 1; done
MAPID=
for id in $(sudo -n sh -c "grep -h '^map_id:' /proc/$COLL_PID/fdinfo/* 2>/dev/null" | awk '{print $2}' | sort -un); do
  if [ "$(sudo -n bpftool map show id "$id" -j | jq -r .name)" = interpreter_off ]; then MAPID=$id; break; fi
done
[ -n "$MAPID" ] || { echo "interpreter_offsets map not found" >&2; exit 1; }
sudo -n bpftool map show id "$MAPID" > "$OUT/map-show.txt"
sleep 5
sudo -n bpftool map dump id "$MAPID" -j > "$OUT/map-dump-start.json"

PY='def issue117_burn():
    import time
    e = time.monotonic() + 3
    while time.monotonic() < e:
        sum(i * i for i in range(200))
issue117_burn()'
JS='function issue117_burn(){const e=Date.now()+3000;let n=0;while(Date.now()<e){n+=Math.sqrt(n+1)}} issue117_burn()'
RB='def issue117_burn; e = Time.now + 3; n = 0; n += 1 while Time.now < e; end; issue117_burn'
PHP='function issue117_burn(){$e=microtime(true)+3;$n=0;while(microtime(true)<$e){$n++;}} issue117_burn();'
PL='use Time::HiRes qw(time); sub issue117_burn { my $e = time + 3; my $n = 0; $n++ while time < $e } issue117_burn()'

while read -r img; do
  [ -z "$img" ] && continue
  case $img in
    python:*) cmd=(python3 -c "$PY") ;;
    node:*) cmd=(node -e "$JS") ;;
    ruby:*) cmd=(ruby -e "$RB") ;;
    php:*-fpm*) cmd=(sh -c 'php-fpm -F >/dev/null 2>&1 & sleep 1; php -r "$0"; kill $!' "$PHP") ;;
    php:*-apache*) cmd=(sh -c 'apache2-foreground >/dev/null 2>&1 & sleep 1; php -r "$0"; apache2ctl stop' "$PHP") ;;
    php:*) cmd=(php -r "$PHP") ;;
    perl:*) cmd=(perl -e "$PL") ;;
  esac
  echo "IMG $img start $(ns)" >> "$EV"
  sudo -n docker rm -f $NAME > /dev/null 2>&1 || true
  sudo -n docker run -d --name $NAME --network none --cpuset-cpus "$CPU" "$REG/$img" "${cmd[@]}" > /dev/null
  echo "PID $img $(sudo -n docker inspect -f '{{.State.Pid}}' $NAME)" >> "$EV"
  sudo -n timeout 20 docker wait $NAME > /dev/null || true
  sudo -n docker logs $NAME > "$OUT/logs.${img//[:\/]/_}" 2>&1 || true
  sudo -n docker rm -f $NAME > /dev/null
  echo "MAPCOUNT $img $(sudo -n bpftool map dump id "$MAPID" -j | jq length) $(ns)" >> "$EV"
  sleep 2
done < "$HERE/../images/images.txt"
sleep 5
sudo -n bpftool map dump id "$MAPID" -j > "$OUT/map-dump-end.json"
curl -s -m 5 127.0.0.1:$METRICSPORT/metrics | grep -E '^(bpf|agent)_' > "$OUT/metrics-final.txt" || true

# Match map keys to the FileIDs of the image files.
jq -r '.[].formatted.key' "$OUT/map-dump-end.json" | while read -r k; do printf '%016x\n' "$k"; done \
  | sort > "$OUT/map-keys.txt"
awk -F'\t' '$4 != "-" {print $3"\t"$1"\t"$2"\t"$4}' "$SURVEY/interpcount.tsv" | sort > "$OUT/survey-keys.tsv"
join -t $'\t' "$OUT/map-keys.txt" "$OUT/survey-keys.tsv" > "$OUT/matched.tsv" || true
echo "map entries at start: $(jq length "$OUT/map-dump-start.json")" | tee "$OUT/summary.txt"
echo "map entries at end: $(wc -l < "$OUT/map-keys.txt")" | tee -a "$OUT/summary.txt"
echo "entries matching image files: $(cut -f1 "$OUT/matched.tsv" | sort -u | wc -l)" | tee -a "$OUT/summary.txt"
echo "DONE $(ns)" >> "$EV"
