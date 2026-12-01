# Issue 131 reproducer: BEAM loader panics on a zero-size version symbol

See FINDINGS.md for the analysis, the audit of the other loaders and the fix. Everything here runs offline: nothing loads
eBPF programs and nothing executes a file named beam.smp, so profilers running
system-wide on the same host are not affected.

## 1. Unit test (main reproducer)

    go test -count=1 -v ./interpreter/beam/

`interpreter/beam/beam_test.go` builds a minimal x86-64 ELF in memory (one
PT_LOAD, PT_DYNAMIC with a SysV DT_HASH table, and a `.symtab` section) with
the symbols the BEAM loader reads, then runs `beam.GetLoader(...).Load` on it
under the name `.../beam.smp`:

- `TestLoaderValid`: the well-formed image loads as "BEAM OTP 27, ERTS 15.0",
  so the synthetic ELF really drives the loader to the end.
- `TestLoaderMalformedVersionSymbols`: zero-size `etp_otp_release` (panic at
  beam.go:155 on base), zero-size `etp_erts_version` (panic at beam.go:227 on
  base), missing NUL terminators, no NUL within the bytes read, and an empty
  string. Each must return an error naming the symbol.
- `TestLoaderHugeSymbolSize`: `st_size` = 2^63. Base main misparses it; the
  pyroscope_alloy branch panics inside `pfelf.SymbolData`.

Expected output on base: `evidence/unit-base.txt` and
`evidence/unit-pyroscope_alloy.txt`. With the fix: `evidence/unit-fixed.txt`.

## 2. Real binaries plus an offline checker

    make -C repro/issue-131/fakebeam            # needs gcc, writes out/*/beam.smp
    go build -o /tmp/beamcheck ./repro/issue-131/beamcheck
    /tmp/beamcheck repro/issue-131/fakebeam/out/beam-*/beam.smp

`fakebeam/` has three gcc-built executables, all named `beam.smp`:

- `beam-otp0`: `etp_otp_release` with `st_size` 0.
- `beam-erts0`: every symbol the loader needs for OTP 27, with a zero-size
  `etp_erts_version`.
- `beam-valid`: the same with correct sizes (the control).

`beamcheck` calls the loader on a file the same way the process manager does
for a new mapping, without a recover. It only reads the file. On base the two
bad binaries end the process with exit status 2 and a `slice bounds out of
range [:-1]` panic (`evidence/beamcheck-base.txt`). Do not run these binaries
on a host where a system-wide profiler runs: any profiler built from the
affected code will crash once it notices the process.

## 3. Audit probes for the other loaders

    repro/issue-131/audit/run-audit.sh

This injects `*_audit_test.go.txt` into the php, python, libc, asm/amd, asm/arm and
nodev8 packages with `go test -overlay`. The source tree is not changed. Each
probe feeds a decoder that consumes symbol bytes empty, short and 20k random
inputs and counts panics. One extra probe calls V8 `readBytecodeLength` with
crafted bytecode. Output: `evidence/audit-probes.txt`.
