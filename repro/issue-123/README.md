# Issue 123 reproducers: executable references leaked by an abandoned SynchronizeProcess pass

See FINDINGS.md for the analysis and results. Everything here was run on
kernel 7.0.0-42 x86_64 with Go 1.27.4 from `/home/user/.local/go/bin`.

## 1. Unit test (deterministic, no root)

`processmanager/syncleak_test.go` builds a real `ProcessManager` (real
`ExecutableInfoManager`, Go interpreter loader, a counting probe attacher)
over an eBPF handler that mirrors `exe_id_to_stack_deltas` and per-PID proc
data. A fake process delivers some executable mappings to the
`IterateMappings` callback and then returns ESRCH, ENOENT, EACCES or
`process.ErrNoMappings`. After process exit handling, `ProcessedUntil` and a
`CleanupUnused(0)` tick, nothing may remain loaded.

    go test ./processmanager/ -count=1 -v \
      -run 'TestSynchronizeProcess(MidRead|AliveError|NoErrorControl)'

On the base commit (36fadc88) all 10 failing-path subtests fail with the
executables still in `exe_id_to_stack_deltas`; the no-error control passes.
With the fix commit all pass.

`pyroscope_alloy/syncleak_test.go.txt` is the same test adapted to the
`pyroscope_alloy` API (01c49966). Copy it to
`processmanager/syncleak_test.go` in a pyroscope_alloy checkout.

`readcount_test.go.txt` (copy into `process/` of either tree) counts the
`read()` calls `iterateMappings` makes for `/proc/PID/maps`.

## 2. End-to-end with a real profiler (deterministic trigger, root)

Pieces:

- `victim.c`: static binary that maps `LEAK_PAD` extra one-page anonymous
  regions (maps text > 4 KiB with 200), signals readiness on fd 3, spins.
  Build: `clang -O1 -static -o victim victim.c`.
- `fanodrv/main.go` (`//go:build ignore`): for every victim it makes a unique
  copy (unique FileID), runs it with `taskset -c CPU`, and marks the copy
  with fanotify `FAN_OPEN_PERM`. It holds the profiler's 3rd open of the
  file (getELFInfo opens it via /proc/PID/map_files for mtime, ELF and
  FileID; the 3rd is the last one before `AddOrIncRef`), SIGKILLs and reaps
  the victim while the profiler is blocked, then allows the open. The
  profiler finishes `AddOrIncRef` from the open fd and its next
  `/proc/PID/maps` read returns ESRCH. Opens by other processes are allowed
  at once. Build: `go build -o fanodrv repro/issue-123/fanodrv/main.go`.
- `run.sh`: starts one collector per build, each pinned to its own CPU
  (`pin_cpu_ids`) with its own `bpf_fs_root` and Prometheus port, runs 16
  padded victims and 8 unpadded controls per profiler, records what each
  profiler logged for each victim PID (`victim-errors.txt`), and checks the
  victims' FileIDs in that profiler's `exe_id_to_*_stack_deltas` outer maps
  right after the victims and after the next two `CleanupUnused` ticks
  (every 5 min with a 5 min unload age; not configurable in the collector).
  Stops the profilers and removes the pins at the end. About 17 minutes.
- `checkids.sh`, `fileid.py`: FileID computation and the map lookup.
- `profiler.yaml.tmpl`: collector config (debug logs, sampling off, output
  filtered by run.sh).

Collector binaries: copy the generated scaffold
(`cmd/otelcol-ebpf-profiler/{components.go,main*.go,go.mod,go.sum}`) from an
otelcol-builder run into the tree and `go -C cmd/otelcol-ebpf-profiler build`.
For pyroscope_alloy drop the `probes/heap` import from components.go and run
`GOPROXY=off GOFLAGS=-mod=mod go mod tidy` first.

    VICTIM=$PWD/victim FANODRV=$PWD/fanodrv repro/issue-123/run.sh OUT \
      base:/path/otelcol-base:14:48232 fix:/path/otelcol-fix:15:48233

## 3. Realistic churn (no trigger)

`churn.sh OUT SECONDS NAME:BINARY:CPUS:PORT ...` runs profilers side by side
against whatever runs on the host and dumps their `exe_id` keys at the end.
Use it with a "fixcount" build: the fix plus one info line per abandoned pass
in `releaseUnpublishedMappings` (`fixcount.patch`, applies on top of the fix
commit, and with offsets on pyroscope_alloy plus the fix):

    log.Infof("issue123-release n=%d ids=%s", len(mpAdd), <fileID=name,...>)

Every reference listed there is one that an unfixed build leaks for good.
`churn_summary.py` prints the rates and cross-checks the base profiler's
extra `exe_id` keys against the released FileIDs.
