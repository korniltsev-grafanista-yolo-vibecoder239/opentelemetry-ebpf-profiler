#!/bin/bash
# Reproducer driver for issue 121. Run from anywhere inside the worktree.
#
#   repro/issue-121/run.sh race   [label]   # TestUpdateExeIDToStackDeltas data race (root, -race)
#   repro/issue-121/run.sh window [label]   # EnqueueUpdate check-then-send window (overlay tests)
#
# UNFIXED=1 builds against the unfixed pool and tests of 36fadc88 (overlaid
# with go test -overlay), so before and after can be run from the same tree.
#
# Output goes to .scratch/issue-121/<label>/ (git-ignored). Test binaries run
# through `sudo -n systemd-run --scope` with a 300% CPU quota.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
mode=${1:?usage: run.sh race|window [label]}
label=${2:-$(git -C "$root" rev-parse --short HEAD)}
out=$root/.scratch/issue-121/$label
mkdir -p "$out"
export PATH=/home/user/.local/go/bin:$PATH
dst=$root/processmanager/ebpf
src=$root/repro/issue-121
cd "$dst"

scope() { sudo -n systemd-run --quiet --scope --unit="kk-issue-121-$label-$RANDOM" -p CPUQuota=300% -p MemoryMax=4G "$@"; }

# Overlay entries: "real path":"replacement".
entries=()
if [ "${UNFIXED:-0}" = 1 ]; then
	mkdir -p "$out/unfixed"
	for f in asyncupdate.go asyncupdate_integration_test.go ebpf_integration_test.go; do
		git -C "$root" show "36fadc88:processmanager/ebpf/$f" >"$out/unfixed/$f"
		entries+=("\"$dst/$f\":\"$out/unfixed/$f\"")
	done
fi
overlay() {
	local IFS=,
	printf '{"Replace":{%s}}\n' "${entries[*]}" >"$out/overlay.json"
	echo "$out/overlay.json"
}

case $mode in
race)
	bin=$out/pmebpf-race.test
	go test -p 3 -race -c -tags osusergo,netgo,integration -overlay "$(overlay)" -o "$bin" .
	# Exact command from the issue: -count=50 per process; the race detector
	# reports each distinct race once per process.
	for c in 1 2 4 16; do
		log=$out/count50.cpu$c.log
		scope env GORACE=halt_on_error=0 "$bin" -test.run 'TestUpdateExeIDToStackDeltas$' \
			-test.count=50 -test.cpu=$c -test.v >"$log" 2>&1 || true
		echo "count50 cpu=$c races=$(grep -c 'WARNING: DATA RACE' "$log") pass=$(grep -c -- '--- PASS' "$log") fail=$(grep -c -- '--- FAIL' "$log")"
	done | tee "$out/count50.txt"
	# One test run per process, so every hit is counted.
	n=${PROCS:-30}
	for c in 1 2 4 16; do
		scope bash -c '
			r=0; f=0
			for i in $(seq 1 '"$n"'); do
				o=$(GORACE=halt_on_error=0 '"$bin"' -test.run "TestUpdateExeIDToStackDeltas$" -test.count=1 -test.cpu='"$c"' 2>&1) || true
				echo "$o" | grep -q "WARNING: DATA RACE" && r=$((r+1))
				echo "$o" | grep -q -- "--- FAIL" && f=$((f+1))
			done
			echo "perproc cpu='"$c"' procs='"$n"' race_procs=$r fail_procs=$f"'
	done | tee "$out/perproc.txt"
	# Whole package (all integration tests) at mixed -cpu.
	log=$out/package.log
	scope env GORACE=halt_on_error=0 "$bin" -test.count=${PKGCOUNT:-10} -test.cpu=1,2,4,16 -test.v >"$log" 2>&1 || true
	echo "package races=$(grep -c 'WARNING: DATA RACE' "$log") pass=$(grep -c -- '--- PASS' "$log") fail=$(grep -c -- '--- FAIL' "$log")" | tee "$out/package.txt"
	;;
window)
	entries+=("\"$dst/asyncupdate_issue121_test.go\":\"$src/testdata/overlay/asyncupdate_issue121_test.go\"")
	# The fixed-code variant only compiles against the fixed pool.
	if [ "${UNFIXED:-0}" != 1 ] && grep -q 'wg      sync.WaitGroup' "$dst/asyncupdate.go"; then
		entries+=("\"$dst/asyncupdate_issue121_fixed_test.go\":\"$src/testdata/overlay-fixed/asyncupdate_issue121_fixed_test.go\"")
	fi
	bin=$out/pmebpf-window.test
	go test -p 3 -race -c -overlay "$(overlay)" -o "$bin" .
	scope env GORACE=halt_on_error=0 RH121_TRIALS=${TRIALS:-2000} "$bin" -test.run 'TestIssue121' -test.v -test.count=1 \
		>"$out/window.log" 2>&1 || true
	grep -E '^(=== RUN|--- |    asyncupdate_issue121|    --- )|^(ok|FAIL|PASS)|DATA RACE' "$out/window.log" | tee "$out/window.txt"
	;;
*)
	echo "unknown mode $mode" >&2
	exit 2
	;;
esac
