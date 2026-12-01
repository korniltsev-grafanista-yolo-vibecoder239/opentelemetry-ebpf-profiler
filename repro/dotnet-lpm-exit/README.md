# .NET LPM entries at exit, and "key does not exist" on native deletes

See FINDINGS.md for the results. This directory has the reproducers and the
evidence.

## 1. Unit tests (no root)

    go test -v ./interpreter/dotnet/ -run TestDotnetDetach
    go test -v ./processmanager/ -run TestNativeLPMInsertFailure

- `interpreter/dotnet/lpm_detach_test.go`: a .NET instance inserts the
  pid_page_to_mapping_info prefixes of a stub range list (the same call
  SynchronizeMappings makes), then `Detach` runs (what processPIDExit does
  through processRemovedInterpreters). Fails on main and pyroscope_alloy: all
  prefixes are still there and still route the PID to the .NET unwinder.
  `TestDotnetDetachAfterDoubleAddRange` covers addRangeSection calling addRange
  twice for one range.
- `processmanager/lpm_insert_failure_test.go`: real SynchronizeProcess and
  processPIDExit on a fake LPM map with a capacity (ENOSPC when full, like the
  kernel trie). Sync 1 runs with the map full, sync 2 with space again and the
  mapping unchanged, then the process exits. Fails on main and pyroscope_alloy:
  the missing prefixes are never retried, and exit returns "batch delete: key
  does not exist". Needs /usr/lib/x86_64-linux-gnu/libz.so.1 (skips otherwise).

For pyroscope_alloy (01c49966) copy both files into a checkout; in
lpm_insert_failure_test.go change the return type of `OpenMappingFile` to
`(process.ReadAtCloser, error)` and drop the `io/fs` import.
`pyroscope_alloy/fix.patch` is the fix for that tree. Outputs:
`evidence/unit-*.txt`.

## 2. End to end: .NET exit and PID reuse (root, docker)

`e2e/run.sh OUTDIR [COLLECTOR]` starts a profiler that samples one CPU (`CPU`,
default 12), its own bpf_fs_root and a local OTLP sink, then:

1. runs a .NET 8 app (`e2e/app`, spins in JIT code for 20 s) in
   `mcr.microsoft.com/dotnet/sdk:8.0` with `--pid=host`, pinned to that CPU, and
   dumps the PID's pid_page_to_mapping_info entries while it runs (`live`);
2. dumps them again 15 s after it exited (`exit`);
3. starts `spinat` with the same PID (`clone3` with `set_tid`). spinat maps the
   2 MiB NOP sled of `libsled.so` (plain native code with CFI) over the 2 MiB
   window that held most .NET entries and spins in it for 15 s. The script
   dumps the entries (`reuse`), computes which unwinder each sled page resolves
   to (longest prefix match) and collects the samples of that PID.

Build first:

    repro/dotnet-lpm-exit/e2e/workload/build.sh          # libsled.so, spinat, settid -> .scratch/bin
    (cd repro/dotnet-lpm-exit/e2e/sink && go build -o ../../../../.scratch/bin/sink .)
    mkdir -p .scratch/dotnet-app && cp repro/dotnet-lpm-exit/e2e/app/* .scratch/dotnet-app/
    sudo docker run --rm -v $PWD/.scratch/dotnet-app:/src -w /src mcr.microsoft.com/dotnet/sdk:8.0 \
      sh -c "dotnet publish -c Release -o /src/out && chown -R $(id -u):$(id -g) /src"

Collector binaries: copy the generated scaffold
(`cmd/otelcol-ebpf-profiler/{components.go,main*.go,go.mod,go.sum}`) into the
tree and `go -C cmd/otelcol-ebpf-profiler build -o .scratch/bin/otelcol-base`.
For pyroscope_alloy drop the `probes/heap` import and factory from components.go
and run `GOPROXY=off GOFLAGS=-mod=mod go mod tidy` first.

    repro/dotnet-lpm-exit/e2e/run.sh .scratch/e2e-base .scratch/bin/otelcol-base
    repro/dotnet-lpm-exit/e2e/run.sh .scratch/e2e-fix  .scratch/bin/otelcol-fix

`summary.txt` shows the entries per unwinder program (1 native, 8 .NET) for each
snapshot, the sled routing, the metric deltas during the reuse phase and the leaf
frames per executable. The sink prints one line per stack with `n` = number of
samples; `analyze.py` weights by it.

## 3. End to end: a native insert that fails (root)

`insertfail/run.sh OUTDIR [COLLECTOR]` maps `libsled-hi.so` (the sled linked at
0x1000000000000, above every user address, like the fuzzed Go binaries of race
hunt round r08) at 0x7e0000000000, so the bias does not fit and the insert fails.
It prints the collector lines for that PID. Build the library with:

    cc -shared -nostdlib -Wl,-z,noexecstack -Wl,-Ttext-segment=0x1000000000000 \
      -o .scratch/bin/libsled-hi.so repro/dotnet-lpm-exit/e2e/workload/sled.S

A map-full insert failure (the common case on the race-hunt box, see FINDINGS) is
not reproduced end to end here, because filling a 1M-entry map would disturb the
other profilers on the machine; the unit test covers it.

## 4. Lead 2 breakdown

- `lead2_breakdown.py NODEPIDS V8E2EPIDS LOG...` attributes "Failed to delete
  mappings ... key does not exist" lines to node+hugemaps PIDs, the issue 125 e2e
  node PIDs, PIDs whose insert failed earlier in the same log, or unattributed.
- `diag/diag.patch` + `diag/diag.go.txt` (copy to processmanager/ebpf/diag.go): a diagnostic
  build. It records the last writer of every pid_page_to_mapping_info key and
  logs one `DIAG delete-missing` line per failed native delete with the
  process's exe, mapping file, caller (sync/exit), interpreters, overlapping
  mappings and who last touched each missing key. Not for merging.
