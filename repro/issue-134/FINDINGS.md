# Issue 134 — V8 `readBytecodeLength` can index past `bytecodeSizes` and panic

Target: open-telemetry/opentelemetry-ebpf-profiler main `36fadc88`.
Also checked: grafana fork `pyroscope_alloy` at upstream `01c49966`.

## Root cause

`interpreter/nodev8/v8.go` decodes a Node/V8 BytecodeArray to map a Sparkplug
(baseline) code offset to a bytecode offset during symbolization. Two indices are
driven by bytes read out of the profiled process, and neither was bounds-checked:

1. `readBytecodeLength` (v8.go:1606 on base) rejected an opcode with
   `if opcode <= 0x03 && opcode > d.bytecodeCount`. That condition is almost never
   true (0x00..0x03 are the four scaling-prefix opcodes, all well below a ~200-entry
   `bytecodeCount`). The real guard it needed is `opcode >= bytecodeCount`. After a
   Wide / ExtraWide prefix, `scaleOffset` is `bytecodeCount` or `2*bytecodeCount`, so
   `d.bytecodeSizes[scaleOffset+opcode]` indexes past the slice for any opcode byte
   at or above `bytecodeCount`. With a real table it panics
   (`index out of range`), taking the whole collector down.

2. The loader (v8.go:2364 on base) accepted a `kBytecodeSizes` symbol with
   `sym.Size%3 == 0 && sym.Size < 3*256`, which is also true for size 0. That yields
   a non-nil, empty `bytecodeSizes`; the `== nil` guard in
   `mapBaselineCodeOffsetToBytecode` passes and the first index panics
   (`index out of range [16] with length 0`).

The opcode byte comes from `code.sfi.bytecode`, which `getSFI` fills with
`i.rm.Read(... vms.BytecodeArray.Data ...)` — a raw remote read of the target's
BytecodeArray, with no validation of the bytes. `readBytecodeLength` runs on the
trace-handling / symbolization path (`Symbolize` → `symbolizeSFI`/`symbolizeCode` →
`symbolizeBaselineCode` → `mapBaselineCodeOffsetToBytecode`). There is no `recover`
on that path, so a panic in any symbolization goroutine terminates the process.

## Verified vs. inferred

Verified (hard evidence in `evidence/`):

- Unit tests built on the **real** `kBytecodeSizes` table extracted from this box's
  `libnode.so.127` (Node 22.22.1, V8 12.4.254.21; 3 × 203 = 609 bytes,
  `testdata/node22-kBytecodeSizes.hex`):
  - `TestReadBytecodeLength` — before the fix, `01 ff` (ExtraWide + 0xff) panics
    `index out of range [661] with length 609`; `03 cb` (DebugBreakExtraWide +
    opcode==count) panics `[609] with length 609`; `ff` / `203` with no prefix return
    a wrong length silently (`5`, `1`) instead of −1. After the fix all return −1.
  - `TestMapBaselineCodeOffsetToBytecode` — the public caller panics on a crafted
    bytecode of `01 ff` (`[661]/609`) and on a zero-size table (`[16]/0`) before the
    fix; returns 0 after.
  - See `evidence/unit-before.txt` and `evidence/unit-after.txt`.
- The opcode source is an unvalidated remote read — read directly from the source
  (getSFI at v8.go:1180-1193).
- `pyroscope_alloy` (`01c49966`) carries the identical three lines
  (`opcode <= 0x03 && opcode > d.bytecodeCount`, `d.bytecodeSizes[scaleOffset+...]`,
  `sym.Size%3 == 0 && sym.Size < 3*256`) and the identical inlining loop, so it has
  the same bug.
- The symbolization path is reached by a live, ordinary Node process. I ran my own
  non-race collector built from this branch (so with the fix), isolated to its own
  `bpf_fs_root /sys/fs/bpf/kk-issue-134/` and `pin_cpu_ids: "13"`, against a Node 22
  workload pinned to CPU 13 running `--always-sparkplug`. The profiler read 68
  Baseline Code objects and symbolized `spark.js` frames in ~49 s and exited cleanly
  with no panic (`evidence/e2e-baseline-path-live.txt`). This confirms both that the
  decoder is exercised at runtime and that a normal process does **not** crash it,
  because legitimate V8 bytecode only ever contains in-range opcodes.

Inferred (not reproduced live):

- A real, non-malicious crash requires the remote read to observe out-of-range
  opcode bytes at the symbolized offset. V8 never emits such bytecode, so this needs
  either a **torn read while the GC is relocating the BytecodeArray** (the
  `process_vm_readv`-based remote read is not atomic against the target's heap
  compaction, so it can return a mix of old/new/garbage bytes) or a process that
  **crafts its own V8 heap**. Both are plausible from the code; I did not reproduce
  either against a live profiler.
- I did **not** attempt a crafted-input crash on this host on purpose. The 24-hour
  race-hunt profiler runs system-wide with all interpreters (including V8/Node)
  enabled and `kprobe/exec` process discovery, so any process engineered to feed bad
  BytecodeArray bytes could be symbolized by the hunt profiler too and crash it. Per
  the task, I stopped at that line rather than risk the shared profiler.

## Other target-driven indices in interpreter/nodev8 (audit)

- `readBytecodeLength` `bytecodeSizes[scaleOffset+opcode]` — **was unchecked, fixed.**
- Loader zero-size `kBytecodeSizes` — **was unchecked, fixed.**
- `symbolizeCode` inlining walk — `itemOff := uint(inliningID-1) * 16` into
  `code.inliningPositions`, where `inliningID` comes from the remote
  `codePositionTable` / `inliningPositions` (target memory). The reads themselves go
  through `nopanicslicereader` (`npsr.Uint64`/`Int32`/`Ptr`), which is bounds-safe
  (returns 0 out of range), so no panic there. But the loop only ends when
  `sourcePos.inliningID() > inliningID`; an inlining entry that points back to **its
  own** id (`inliningID() == inliningID`) is not caught, so the loop never terminates
  and appends a frame forever — a hang / unbounded allocation, not a panic. Changed
  the guard to `>=`. `TestInliningPositionsLoop` reproduces the non-termination
  (times out before the fix, returns an error after).
- `npsr.*` readers over `code`, `deoptimizationData`, `slotData`, `inliningSFIs`,
  `code.codePositionTable`, `sfi.bytecodePositionTable` — all bounds-safe by
  construction (nopanicslicereader, or `bytes.Reader`-based VLQ decoders that return
  io errors). `readFixedTable` rejects size 0 and caps at `maximumFixedTableSize`.
  `mapPositionToLine` guards empty table and negative pos. No other raw slice index
  on target data was found.

## Fix

`interpreter/nodev8/v8.go`:

1. `readBytecodeLength`: compute `idx := scaleOffset + uint(opcode)` and reject when
   `opcode >= d.bytecodeCount || idx >= uint(len(d.bytecodeSizes))`, then index by
   `idx`. (The second clause is redundant for a well-formed table but guards any
   future caller.)
2. Loader: add `sym.Size > 0` to the `kBytecodeSizes` acceptance test.
3. Inlining loop: change `inliningID() > inliningID` to `>=` so a self-referencing
   entry is rejected instead of looping forever.

All `interpreter/nodev8` tests pass with the fix (`evidence/unit-after.txt`), and the
isolated e2e above ran on the fixed binary with no regression.

`pyroscope_alloy` needs the same three edits (same code).

## Reproduce

See `README.md`.
