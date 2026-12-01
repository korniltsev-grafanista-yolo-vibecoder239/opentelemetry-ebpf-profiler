V8/native pid_page_to_mapping_info key conflict: reproducer

See FINDINGS.md for the analysis. Two reproducers:

1. Unit test (deterministic, no root, about 1 s)

   processmanager/lpm_owner_conflict_test.go drives the real
   ProcessManager.SynchronizeProcess and processPIDExit with the real V8 loader
   (it attaches to the system libnode.so, for example
   /usr/lib/x86_64-linux-gnu/libnode.so.127 from the Debian/Ubuntu nodejs
   package; the test skips without it) and libz.so.1 as the file mapped over the
   former JIT range. The eBPF handler is lpmModel, a fake that models the LPM
   trie semantics of the real handler (UpdateAny for native keys, UpdateNoExist
   for interpreter keys, ENOENT for deleting a missing key) and logs every insert
   and delete with its owner.

     export PATH=/home/user/.local/go/bin:$PATH
     go test -count=1 -run TestLPMOwnerConflict -v ./processmanager/

   On the unfixed code TestLPMOwnerConflictAnonToFile and
   TestLPMOwnerConflictAnonFileAnon fail, TestLPMOwnerConflictFileToAnon passes.
   With the fix commit all three pass. Output: evidence/unit-base.txt and
   evidence/unit-fix.txt.

2. End to end (real profiler, node, needs sudo)

     repro/v8-lpm-key-conflict/e2e/workload/build.sh          # -> .scratch/bin
     (cd repro/v8-lpm-key-conflict/e2e/sink && go build -o ../../../../.scratch/bin/sink .)
     # collector: copy main.go, components.go, main_*.go, go.mod, go.sum of a
     # generated cmd/otelcol-ebpf-profiler scaffold, then
     go -C cmd/otelcol-ebpf-profiler build -o ../../.scratch/otelcol-base .
     repro/v8-lpm-key-conflict/e2e/run.sh .scratch/e2e-base .scratch/otelcol-base

   run.sh starts the collector with e2e/profiler.yaml (samples CPU 13 only,
   bpf_fs_root /sys/fs/bpf/kk-v8-lpm-key-conflict/, OTLP sink on
   127.0.0.1:48931, metrics on 127.0.0.1:48932, debug logs) and node with the
   e2e/workload/flip.so preload, pinned to CPU 13. The preload keeps a 6-page
   window R executing and flips it on command between an anonymous r-x copy and
   a MAP_FIXED file-backed r-x mapping of libflipT.so (same bytes, file offset
   0x1000). Resyncs are forced by executing a fresh page of libfliptrig.so (an
   unknown PC). Phases:

     A1       R anonymous; wait until pid_page_to_mapping_info has V8 (prog 7) entries for R
     B-stale  R is now file r-x, no resync yet
     B        after a forced resync with R file-backed
     A2       R anonymous again, forced resync
     exit     node exits

   After every step e2e/ppmi.py dumps the node PID's map entries inside R
   (bpftool, read-only). analyze.py prints the leaf frames of the spinning
   thread per phase and the snapshots (summary.txt); conflict-log.txt holds the
   matching collector log lines. Trimmed outputs are in evidence/e2e-base/ and
   evidence/e2e-fix/.

Cleanup: run.sh stops node, the collector and the sink and removes its bpffs
pin directory on exit (also on Ctrl-C).
