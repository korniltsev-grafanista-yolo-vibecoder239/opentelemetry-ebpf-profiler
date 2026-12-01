# Issue 121 reproducer: asyncMapUpdaterPool workers are never joined

https://github.com/grafana/opentelemetry-ebpf-profiler/issues/121

Two reproducers, both driven by `run.sh`. Output goes to
`.scratch/issue-121/<label>/` in the worktree (git-ignored). The test binaries
run as root through `sudo -n systemd-run --scope -p CPUQuota=300% -p MemoryMax=4G`.

Requirements: Linux, Go on `PATH` (the script adds `/home/user/.local/go/bin`),
passwordless `sudo -n`.

`UNFIXED=1` overlays `asyncupdate.go`, `asyncupdate_integration_test.go` and
`ebpf_integration_test.go` from 36fadc88 (`go test -overlay`), so before and
after can be run from the same tree without checking anything out:

    UNFIXED=1 repro/issue-121/run.sh race unfixed
    repro/issue-121/run.sh race fixed
    UNFIXED=1 repro/issue-121/run.sh window unfixed
    repro/issue-121/run.sh window fixed

## 1. Data race in TestUpdateExeIDToStackDeltas (`race`)

Builds `processmanager/ebpf` with `-race -tags osusergo,netgo,integration` and runs:

- `-test.run TestUpdateExeIDToStackDeltas$ -test.count=50` at `-test.cpu` 1, 2, 4
  and 16 (the command from the issue). The race detector reports a given race
  once per process, so a hit shows as `races=1`.
- `PROCS` (default 30) separate processes with `-test.count=1` per `-cpu` value,
  which counts every hit.
- The whole package with `-test.count=$PKGCOUNT` (default 10) and `-test.cpu=1,2,4,16`.

## 2. EnqueueUpdate check-then-send window after cancel (`window`)

Injects `testdata/overlay/asyncupdate_issue121_test.go` into `processmanager/ebpf`
with `go test -overlay` (built with `-race`). The tracked tree is not modified.
`gatedCtx` parks a sender right after `ctx.Err()` returned nil, which is
the state of a sender that passed the check just before the cancel and was
preempted before the send. The test then cancels, waits for the worker to exit
and releases the senders.

- `TestIssue121ConcurrentSendersBlockAfterCancel`: 9 concurrent senders to one
  worker with an 8-slot queue. Unfixed: 8 requests are stranded in the dead
  queue and the 9th `EnqueueUpdate` blocks forever.
- `TestIssue121SerializedSenderStrandsRequest`: the production pattern. One
  sender runs at a time, under a mutex that stands in for the
  ExecutableInfoManager state lock. Unfixed: nothing blocks, but the request
  caught in the window gets a nil error and is stranded, so the pool never
  closes its inner map.
- `TestIssue121UngatedShutdownWindow`: the same serialized sender without the
  gate, using real BPF maps and cancelled at a random point in each trial. It
  counts the trials that strand a request (`TRIALS=`, default 2000).

The first two tests detect the fixed pool and skip. The fixed pool checks its
own derived context, so the caller's `gatedCtx` would never be consulted. On
the fixed tree, `run.sh window` also overlays
`testdata/overlay-fixed/asyncupdate_issue121_fixed_test.go`. That file puts the
gate on `pool.ctx` and replays the same window 200 times each with concurrent
or serialized senders, stopped by cancel or by `Close`.

The overlay files live under `testdata/` so that `go build ./...` and
`go test ./...` ignore them.

See `FINDINGS.md` for the analysis and `evidence/` for the collected output.
