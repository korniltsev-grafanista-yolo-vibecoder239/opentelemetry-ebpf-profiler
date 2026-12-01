# Issue 117 reproducer: interpreter_offsets fills up and is never cleaned

See FINDINGS.md for the analysis and results. This directory holds the
reproducers and the evidence they produced.

Layout

- `../../processmanager/execinfomanager/interpoffsets_test.go`: unit tests, no
  root. A fake EbpfHandler that rejects a 33rd key like the kernel does (E2BIG),
  a fake loader that behaves like the Python/Perl/PHP/Ruby/V8 loaders, and the
  real ExecutableInfoManager lifecycle (AddOrIncRef, DecRef, CleanupUnused).
- `../../processmanager/ebpf/interpoffsets_integration_test.go`: root,
  `integration` build tag. Creates interpreter_offsets from the real eBPF blob
  (32 entries) and drives the real Python loader through the
  ExecutableInfoManager with 40 copies of the host's libpython that differ in
  one trailing byte.
- `e2e/run.sh`: end-to-end run against a real profiler (collector binary) that
  samples CPU 15 only. Runs 40 python3.14 copies and 3 perl copies one after
  another (each a distinct FileID), waits 11 minutes, then runs 3 new python
  copies, python copy #1 again and a new perl copy. bpftool records the
  profiler's interpreter_offsets entry count after every run and the content
  after every phase. `e2e/analyze.py OUTDIR` prints the table.
- `e2e/containers.sh`: live count. Runs one short interpreter workload in each
  image of `images/images.txt` (pinned to CPU 14) under a real profiler and
  matches the map keys to the image files. `e2e/analyze_live.py OUTDIR`
  prints entries, samples and interpreter frames per image.
- `images/survey.sh`: pulls the images (via mirror.gcr.io), copies out every
  file an interpreter loader might match and runs `tools/interpcount`, which
  runs all profiler interpreter loaders on each file and reports which ones
  register an interpreter_offsets entry.
- `tools/fileid`: prints the 64-bit FileID (the map key) of files.
- `e2e/sink`: minimal OTLP profiles receiver that prints one JSON line per
  sample (copied from the issue 115 reproducer).
- `evidence/`: trimmed outputs. `before/` is upstream main 36fadc88, `after/`
  is with the fix commit, `pyroscope_alloy/` the unit tests on 01c49966
  before and after applying the fix (and the ported patch), `survey/` the
  offline image survey, `live/` the live container count (fixed profiler).
- `scratch/` (git-ignored): binaries, copied files and full run outputs.

Running

```sh
export PATH=/home/user/.local/go/bin:$PATH   # Go toolchain
S=$PWD/repro/issue-117/scratch               # from the repository root
mkdir -p $S/bin

# Unit tests (no root). Fail on main at "interpreter file #33".
go test ./processmanager/execinfomanager/ -run TestInterpreterOffsets -v

# Integration tests (root, needs a libpython3.*.so.1.0 or ISSUE117_LIBPYTHON).
go test -c -tags integration -o $S/pmebpf.test ./processmanager/ebpf/
(cd processmanager/ebpf && sudo env TMPDIR=$S $S/pmebpf.test -test.run TestInterpreterOffsets -test.v)

# Tools and collector.
go build -o $S/bin/fileid ./repro/issue-117/tools/fileid
go build -o $S/bin/interpcount ./repro/issue-117/tools/interpcount
go -C repro/issue-117/e2e/sink build -o $S/bin/sink .
# cmd/otelcol-ebpf-profiler needs the generated components.go, main*.go,
# go.mod and go.sum (ocb output); then:
go -C cmd/otelcol-ebpf-profiler build -o $S/bin/otelcol .

# End-to-end (about 16 minutes; uses CPU 15, ports 48171/48172 and
# /sys/fs/bpf/kk-issue-117, removed at the end).
repro/issue-117/e2e/run.sh $S/e2e $S/bin/otelcol
python3 repro/issue-117/e2e/analyze.py $S/e2e

# Image survey and live count (CPU 14, ports 48173/48174).
repro/issue-117/images/survey.sh $S/survey
repro/issue-117/e2e/containers.sh $S/live $S/bin/otelcol $S/survey
python3 repro/issue-117/e2e/analyze_live.py $S/live
```

The e2e scripts kill only the processes they started and remove their BPF
pin directory on exit (also on SIGINT/SIGTERM).
