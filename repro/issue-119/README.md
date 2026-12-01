# Reproducer for grafana/opentelemetry-ebpf-profiler#119

The heap probe adds a `usdt_specs` entry keyed by (PID, runtime address) for
every USDT site of every mapping it attaches to, and removes entries only when
the process exits. A long-lived process that unmaps a USDT library and maps it
again elsewhere keeps adding entries. The map is shared by all processes, so
once it is full no new process on the host gets heap probes until the profiler
restarts. See FINDINGS.md for the analysis and the fix.

There are two reproducers: a deterministic Go test and an end-to-end run against
a real profiler. Results are in `evidence/`. `base` is open-telemetry main
36fadc88 plus the reproducer commit; `fix` adds the fix commit.

## Workload

`probes/heap/testdata/issue119/` holds a hand-written SDT header (no
`sys/sdt.h` needed), `usdtlib.c` (a library with 16 `otel_memory:alloc` sites
in four page-aligned functions, so a partial munmap can remove some of them)
and `helper.c`, a helper process with three modes:

- interactive (stdin): `dlopen`, `dlmopen`, `dlclose`, `fire`, `filler`,
  `map PATH OFF LEN [ADDR]` (raw PROT_EXEC mapping, MAP_FIXED if ADDR is given),
  `unmap`, `peek ADDR` (prints the byte at ADDR, 0xcc when a uprobe is armed);
- `--loop LIB C MS N H`: C cycles of dlopen, fire N times, sleep MS ms, dlclose,
  then block the old load address so the next dlopen lands elsewhere; then
  sleep H seconds with the library unmapped. Each cycle maps the 16 sites at
  16 new addresses;
- `--canary LIB SECS N`: dlopen once and fire the sites N times per second.

Build by hand (the Go test compiles them itself):

```sh
mkdir -p .scratch/bin
cc -O1 -shared -fPIC -o .scratch/bin/libu119.so probes/heap/testdata/issue119/usdtlib.c
cc -O1 -o .scratch/bin/u119helper probes/heap/testdata/issue119/helper.c
```

## 1. Go test (deterministic)

`probes/heap/specleak_test.go` (`TestIssue119USDTSpecs`) drives the real
`ProcessManager.SynchronizeProcess`, the real heap probe `Attach`/`Detach`, a real
`usdt_specs` BPF hash map and real PID-scoped uprobe links on live helper
processes. Only the uprobe program is replaced by one that counts hits, and the
process manager's own maps are stubbed. After each step the test compares the
helper's `usdt_specs` entries with the USDT sites currently mapped according to
`/proc/PID/maps`.

It needs root (BPF maps, uprobes, `/proc/PID/map_files`) and a C compiler, and
skips otherwise. Build it as your user and run the binary with sudo from the
package directory:

```sh
export PATH=$HOME/.local/go/bin:$PATH
go test -c -o .scratch/heap.test ./probes/heap/
mkdir -p .scratch/tmp
cd probes/heap && sudo -n env TMPDIR=$PWD/../../.scratch/tmp \
  ../../.scratch/heap.test -test.run TestIssue119 -test.v
```

Subtests:

- `dlclose`: 8 dlopen/dlclose cycles at moving addresses, with a sync after each
  dlopen as the profiler does on mmap events.
- `map-full`: a 64-entry map. One process leaks entries over 6 cycles, and then
  a second process cannot register its 16 sites.
- `partial-munmap`: munmap of the first three pages and of the last page of a
  mapping.
- `remap-same-address`: the same file is unmapped and mapped again at the same
  address, once between two syncs and once with a sync in between.
- `two-mappings`, `dlmopen`: two mappings of one file. Unmapping one must keep
  the other's entries.
- `copy-same-address`: a different inode with the same contents is mapped where
  the first file was, so both files have sites at the same addresses.
- `full-map-error` (fix commit only): the error for a full map.
- `link-outlives-mapping`: this subtest documents kernel behaviour and passes on
  both builds. After dlclose and a sync, the PID's links are still there. A later
  dlopen of the same file is armed (int3 at every site) and fires before the
  profiler has synced it.

On base every subtest except `link-outlives-mapping` fails with stale entries.
With the fix, all pass. See `evidence/unit-base.txt` and `evidence/unit-fix.txt`.

`processmanager/probeattacher_test.go`
(`TestSynchronizeProcessReportsRemainingMappingsToProbes`, fix commit, no root)
checks that `SynchronizeProcess` calls the new `SynchronizeMappings` hook with
the remaining mappings, and only when a mapping was removed.

## 2. End-to-end run

`e2e/run.sh OUTDIR COLLECTOR` runs a collector with only the heap probe and a
1024-entry `usdt_specs` map (`map_scale_factor: 0`; the default 2 gives 4096 and
only changes the time to fill). It then runs:

1. canary A: maps the library once and fires it, as a positive control;
2. two leakers, 36 cycles each (up to 1152 entries);
3. canary B: started while the leakers are alive with the library unmapped;
4. canary C: started after the leakers have exited.

`e2e/specs.py` polls the profiler's own `usdt_specs` map (found through
`/proc/PID/fdinfo`) with bpftool, and `e2e/sink` (copied from the issue 115
reproducer, plus the sample type) records the samples. `e2e/analyze.py OUTDIR`
prints, for each process, its peak entries, registration warnings and heap
(`alloc_space`) samples.

```sh
export PATH=$HOME/.local/go/bin:$PATH
# collector scaffold as in the race hunt worktree
cp ../../vibe/otel-main-6720/cmd/otelcol-ebpf-profiler/{*.go,go.mod,go.sum} cmd/otelcol-ebpf-profiler/
go -C cmd/otelcol-ebpf-profiler build -o ../../.scratch/otelcol-fix .
go -C repro/issue-119/e2e/sink build -o ../../../../.scratch/bin/sink .
repro/issue-119/e2e/run.sh .scratch/e2e-fix .scratch/otelcol-fix
python3 -I repro/issue-119/e2e/analyze.py .scratch/e2e-fix
```

Ports: 48917 (sink), 48918 (metrics), 48919 (pprof). BPF pins:
`/sys/fs/bpf/kk-issue-119`, which run.sh removes on exit. The workloads are
pinned to CPU 15 (`CPU=`).

Caution on a shared machine: every other profiler on the box that has the heap
probe also attaches to the helpers, and an unfixed one leaks the same entries
into its own map. run.sh counts the other `usdt_specs` maps it can see and stops
the leakers early if one exceeds `EXTRA_LIMIT` (default 2500) entries. The
entries go away when the leakers exit.
