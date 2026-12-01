# Issue 131: BEAM loader panics on zero-size version symbols

Issue: https://github.com/grafana/opentelemetry-ebpf-profiler/issues/131
Base: open-telemetry main 36fadc88. Also checked: grafana pyroscope_alloy 01c49966.
Branch: kk/issue-131-beam-zero-size-symbol.

## Root cause

`interpreter/beam/beam.go` reads two string symbols with
`ef.SymbolData(name, max)` and drops the NUL terminator by slicing one byte
off the end:

- beam.go:155 `otpReleaseString[:len(otpReleaseString)-1]` (`etp_otp_release`, max 4 bytes)
- beam.go:227 `ertsVersion[:len(ertsVersion)-1]` (`etp_erts_version`, max 64 bytes)

`pfelf.File.ReadSymbolData` (libpf/pfelf/file.go:755) returns
`min(st_size, max)` bytes, so a symbol with `st_size == 0` gives an empty
slice, and `[:-1]` panics with `slice bounds out of range [:-1]`.

The loader runs on the process-event path:
`tracer.processPIDEvents` -> `SynchronizeProcess` -> ... ->
`execinfomanager.detectAndLoadInterpData` (processmanager/execinfomanager/manager.go:316)
-> `interpreter.Loader.Load` -> `beam.loader`. There is no `recover()`
anywhere in non-test code (`git grep -n "recover()"` finds none), so the
panic ends the profiler process.

The trigger only needs a file whose path matches `(^|/)beam\.smp` (the regex
has no `$`, so `beam.smp.anything` or a `beam.smp/` directory also match) and
that exports `etp_otp_release` with `st_size` 0. BEAM is enabled by default
(`interpreterconfig.AllInterpreters()` is the zero Config, and the race-hunt
profiler.yaml has no `interpreters` override). For the beam.go:227 panic the
binary also needs the other symbols the loader reads first (`r` in .symtab,
`the_active_code_index`, `erts_atom_table`, the `etp_*` masks,
`beam_normal_exit`).

The same slicing also misparses strings without a NUL terminator, without a
panic: `"27"` becomes OTP 2 and `"15.0"` becomes ERTS `"15."`. A 4-byte
`"0027"` is truncated to `"002"`.

## What was verified

1. Unit test on base (interpreter/beam/beam_test.go, evidence/unit-base.txt).
   The test builds a minimal ELF in memory. `TestLoaderValid` shows the image
   loads as "BEAM OTP 27, ERTS 15.0", so it drives the loader all the way
   through. With the base loader:
   - zero-size `etp_otp_release`: `panic: slice bounds out of range [:-1]` at beam.go:155
   - zero-size `etp_erts_version`: same panic at beam.go:227
   - missing NUL or no NUL within the bytes read: no error, wrong value (OTP 2, ERTS "15.", 63 x "1")
   - `st_size` = 2^63 on `etp_otp_release`: wrong error ("invalid OTP Release: [50 55 0 0]")
2. Real gcc-built executables (fakebeam/*.S) plus beamcheck, which calls the
   loader the way the process manager does, without a recover
   (evidence/beamcheck-base.txt). The control loads fine. `beam-otp0`
   panics at beam.go:155 and `beam-erts0` at beam.go:227. In both cases the
   process exits with status 2. beamcheck only reads the files.
3. pyroscope_alloy 01c49966 is affected (evidence/unit-pyroscope_alloy.txt),
   tested with the same test file in a detached worktree. It has both panics
   at the same lines, and a third one: its `pfelf.File.SymbolData` does
   `make([]byte, min(int(sym.Size), maxSize))` (libpf/pfelf/file.go:587 there).
   A symbol with `st_size >= 2^63` becomes a negative int, and the test shows
   `panic: makeslice: len out of range`. That reaches every `SymbolData`
   caller on that branch (BEAM, Python, PHP, Ruby, V8, libc, tls), not only
   BEAM. Main already uses `min(sym.Size, uint64(maxSize))` and is not
   affected.
4. Fix (commit "beam: return an error ..."): all cases pass
   (evidence/unit-fixed.txt). beamcheck now gets errors such as
   "failed to read OTP release: symbol 'etp_otp_release' (0 bytes read) is
   not NUL-terminated" and exits 0 (evidence/beamcheck-fixed.txt).
5. Recover (commit "interpreter: recover panics in Loader.Load ..."): with
   the original beam.go swapped back in via `go test -overlay`, both panics
   become `ErrLoaderPanic` errors and the stack is logged
   (evidence/unit-recover-only.txt). `interpreter/types_test.go` covers it.

## What was not verified (inferred)

No end-to-end run against a live profiler. The host has no KVM or qemu, and
every system-wide profiler on it (the race-hunt `-race` collector, with
default interpreters and kprobe/exec) would sync a `beam.smp` process and
crash. So I never ran a fake beam.smp on the host. I started a qemu TCG VM
inside a docker container (host 7.0.0-42 kernel, my own static collector
build, debug exporter, no ports). The guest profiler loaded and exported its
first profile after 17 s. The step that starts the fake binary as an
unprivileged user did not work with busybox's `setpriv`, and I stopped there.
So the claim "the profiler process exits" rests on the following: Go kills
the whole process on an unrecovered panic in any goroutine, the call path
above has no recover, and beamcheck shows the panic on the same loader entry
point. The claim "any local user" rests on reading the code: nothing on the
path checks the owner of the process or file.

## Audit of other loaders and pfelf helpers

I looked for data from symbols or strings that is sliced with `len-1`, a fixed
offset or a size taken from the ELF, without a length check. "Probe" means
`audit/run-audit.sh` fed the function nil, 1..N constant bytes and 20,000
random inputs (evidence/audit-probes.txt). "Inspection" means source review
only.

Can panic:
- interpreter/beam/beam.go:155: yes, zero-size `etp_otp_release`. Fixed.
- interpreter/beam/beam.go:227: yes, zero-size `etp_erts_version`. Fixed.
- interpreter/nodev8/v8.go:1610 (`readBytecodeLength`): yes, verified by
  probe, but on the symbolization path, not in the loader, so the new recover
  does not cover it. There are two ways in:
  (a) the loader (v8.go:2364-2372) accepts a `kBytecodeSizes` symbol with
  `st_size` 0. That gives a non-nil empty `bytecodeSizes`, so the nil check at
  v8.go:1621 passes and the index panics ("index out of range [16] with length 0").
  (b) The bounds check at v8.go:1606, `opcode <= 0x03 && opcode > d.bytecodeCount`,
  is wrong: it should reject `opcode >= bytecodeCount`. After a Wide or
  ExtraWide prefix, any opcode >= count indexes past the table. With a
  real-sized table (200 opcodes) the input `01 ff` panics ("index out of range
  [655] with length 600"). The opcode byte is read from the profiled
  process's BytecodeArray. I infer that a process controlling its own V8 heap,
  with baseline (Sparkplug) frames being symbolized, can crash the profiler.
  This was not reproduced end to end. It is not filed and is out of scope for #131.
- pyroscope_alloy only: libpf/pfelf/file.go:587 `make([]byte, min(int(sym.Size), maxSize))`
  panics for `st_size >= 2^63` (verified, see above).

No panic, but a silently wrong value:
- beam.go:155/227: a missing NUL truncates the last character. Fixed.
- beam.go:199-213 (`etp_ptr_mask`, `etp_header_subtag_mask`,
  `etp_heap_bits_subtag`): a short symbol gives 0 through `npsr.Uint64`.
  Inspection.
- nodev8/v8.go:2329 (V8 version symbols): a short symbol gives 0 through
  `npsr.Uint32`, then fails the version check. Inspection.

Checked, cannot panic:
- php/php.go:204 `execute_ex`, php/php.go:237 `zend_vm_kind`,
  php/opcache.go:313 `zend_jit_unprotect`: x86 and ARM decoders. Probe.
- python/python.go:774 `decodeStub`: AMD64 and ARM64 decoders. Probe.
- python/python.go:1070 `findColdRange` -> `amd.FindExternalJump`, including
  a symbol Size of 0 that disagrees with len(code). Probe.
- nodev8/jsdispatch.go:27 `min(sym.Size, 256)` -> `decodeJsDispatchTableOffset`. Probe.
- tls/accessor.go:25 -> `amd.ExtractTLSOffset` and `arm.ExtractTLSOffset`.
  Probe. The ARM version dereferences its `*pfelf.File`. A nil file panics,
  but every caller passes one.
- libc/libc.go:147 `pthread_getspecific`: guarded by `len(code) < 8`, and the
  decoders also probe clean.
- libc/nptldb.go:40: requires an exact size. Inspection.
- ruby/ruby.go:1426 `ruby_version`: TrimRight, then a regex with three groups
  and `len(matches) < 3`. FindStringSubmatch returns nil or 4 entries.
  Inspection.
- php/php.go:148 `versionExtract`: nil check on a fixed-group regex. Inspection.
- perl/data.go:166: 1-byte ReadAt per symbol. Inspection.
- python/python.go:538/547 `frozenNameToFileName`: the `"<frozen "` prefix
  guarantees len >= 8, and `fName == ""` is rejected. Inspection.
- python/python.go:62 `Py_Version`: a fixed 4-byte remote read. Inspection.
- hotspot/data.go:427-459: searches with pfbufio, no slicing. Inspection.
- usdt/arguments.go:199, 215, 302 (USDT note argument strings): each
  `len-1` follows a HasSuffix or HasPrefix check that guarantees len >= 1.
  Inspection.
- libpf/pfelf: on main, `ReadSymbolData` caps with uint64 `min`. `getString`
  bounds-checks. `LookupSymbol` rejects zero buckets and a zero bloom size,
  and turns bad offsets into ReadAt errors. `decodeString`'s
  `int(uvarint)` can be negative, but `pfbufio.Reader.Peek` returns
  errNegativeCount. Inspection.

Not covered: the Go pclntab parser (its truncate/SIGBUS issue is tracked
separately as #130), the .NET PE parser, and the HotSpot vmStructs walk over
remote memory. They do not use symbol data the same way. The race hunt's
fake-JVM lane mutated the HotSpot vmStructs heavily and saw only errors.

## Recommended fix

1. Commit 06e656cf: `readCString` in beam.go. It takes the string up to the
   first NUL. If there is no NUL within the bytes read, including the
   zero-size case, it returns an error naming the symbol. Both version symbols
   use it, so the misparse cases also become errors. This alone fixes #131.
2. Commit fbea2f75: `interpreter.Loader.Load` recovers a loader panic. It logs
   the stack at error level and returns an error wrapping `ErrLoaderPanic`.
   `detectAndLoadInterpData` already logs loader errors and moves on to the
   next loader, so a malformed executable just isn't treated as an
   interpreter. The catch: any eBPF state a loader set up before panicking is
   not undone. The BEAM loader touches no eBPF state during Load. A recover
   at this one choke point protects every loader, current and future. A
   similar recover around `Instance.Symbolize` (or in the trace handler)
   would cover the V8 `readBytecodeLength` panic above, but it is a hot path,
   so the direct fix there is better: check `scaleOffset+opcode <
   len(bytecodeSizes)` and reject a zero-size `kBytecodeSizes` in the loader.
3. pyroscope_alloy needs both commits, plus the main version of `SymbolData`'s
   size cap (`min(sym.Size, uint64(maxSize))`) or an equivalent check.

Side note: on an unsupported OTP version, the BEAM loader returns `d, err`
(beam.go:277 on base). The `Loader.Load` contract says `nil, error`. This does
no harm today, because the caller ignores the data when there is an error,
and I left it alone.

## Reproduce

See README.md. In short: `go test -count=1 -v ./interpreter/beam/` (fails on
36fadc88 and passes on this branch) and `repro/issue-131/audit/run-audit.sh`.
