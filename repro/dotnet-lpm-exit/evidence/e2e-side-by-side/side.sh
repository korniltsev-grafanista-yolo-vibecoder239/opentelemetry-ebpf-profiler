#!/usr/bin/env bash
# side.sh N SIDEBIN MAINBIN: N rounds of run.sh (MAINBIN) with SIDEBIN running alongside on the same CPU.
set -u
R=/home/user/.vibe/worktrees/opentelemetry-ebpf-profiler/kk/dotnet-lpm-exit-investigation
cd $R
for i in $(seq $1); do
  sudo -n mkdir -p /sys/fs/bpf/kk-dotnet-lpm-exit-investigation/side
  sudo -n bash -c "echo \$\$ > $R/.scratch/side/side.pid; exec $2 --config $R/.scratch/side/side.yaml --feature-gates=+service.profilesSupport" > .scratch/side/side-$i.log 2>&1 &
  sleep 8
  timeout 300 repro/dotnet-lpm-exit/e2e/run.sh .scratch/side/main-$i $3 > .scratch/side/main-$i.out 2>&1
  curl -s -m 5 127.0.0.1:48576/metrics | grep -E '^agent_dotnet_symbolization_failures|^bpf_dotnet_frames' > .scratch/side/side-$i.metrics
  curl -s -m 5 127.0.0.1:48572/metrics > /dev/null
  sudo -n kill -INT $(cat .scratch/side/side.pid); sleep 5
  sudo -n rm -rf /sys/fs/bpf/kk-dotnet-lpm-exit-investigation/side
  echo "round $i done" >> .scratch/side/rounds.log
done
