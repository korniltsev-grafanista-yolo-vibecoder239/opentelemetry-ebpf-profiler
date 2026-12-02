#!/usr/bin/env python3
"""Apply the issue 113 root-cause instrumentation to a copy of the repository.

Usage: apply.py <tree>    (a copy, e.g. from `git archive HEAD | tar -x`)

eBPF side (see issue113_trace.h):
  - prepare_trace() takes the program's ctx and calls t113_on_prepare() right
    before get_pristine_per_cpu_record() resets the record,
  - send_trace() calls t113_on_send() before bpf_ringbuf_output(),
  - the t113_* maps are defined in interpreter_dispatcher.ebpf.c.
Go side:
  - tracer/issue113_trace.go reads t113_rb into $T113_OUT,
  - tracer/events.go logs the header of every rejected record ("T113
    malformed record", joinable with the kernel event by tid and ktime) and,
    with T113_SKIP_MALFORMED=1, skips it instead of stopping,
  - processmanager.HandleTrace logs frame data its frame walk cannot handle
    ("T113 unwalkable frame data") right before that walk, then carries on
    unchanged, so the real panic still happens.
Written against open-telemetry main d7fff8f0.
"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def edit(tree, path, old, new, count=1):
    p = os.path.join(tree, path)
    s = open(p).read()
    if s.count(old) < 1:
        sys.exit(f"{path}: pattern not found:\n{old}")
    s = s.replace(old, new, count)
    open(p, "w").write(s)


def main():
    tree = sys.argv[1]
    eb = "support/ebpf/"
    shutil.copy(os.path.join(HERE, "issue113_trace.h"), os.path.join(tree, eb, "issue113_trace.h"))
    shutil.copy(os.path.join(HERE, "issue113_trace.go"), os.path.join(tree, "tracer/issue113_trace.go"))

    edit(tree, eb + "tracemgmt.h", '#include "types.h"\n', '#include "types.h"\n#include "issue113_trace.h"\n')
    edit(tree, eb + "tracemgmt.h",
         "static inline EBPF_INLINE void send_trace(UNUSED void *ctx, Trace *trace)\n{\n",
         "static inline EBPF_INLINE void send_trace(UNUSED void *ctx, Trace *trace)\n{\n"
         "  t113_on_send((const struct pt_regs *)ctx, trace);\n")
    edit(tree, eb + "tracemgmt.h",
         "prepare_trace(u16 origin, u32 pid, u32 tid, u64 group_leader, u64 trace_timestamp)",
         "prepare_trace(\n  const struct pt_regs *ctx, u16 origin, u32 pid, u32 tid, u64 group_leader,\n"
         "  u64 trace_timestamp)")
    edit(tree, eb + "tracemgmt.h",
         '  DEBUG_PRINT("Resetting CPU record");\n  PerCPURecord *record = get_pristine_per_cpu_record();',
         '  DEBUG_PRINT("Resetting CPU record");\n'
         "  // Issue 113 tracing: stamp the new owner before the reset, so that a\n"
         "  // takeover anywhere after this point (including inside the reset and the\n"
         "  // header fill) is caught at send time.\n"
         "  t113_on_prepare(ctx, origin);\n"
         "  PerCPURecord *record = get_pristine_per_cpu_record();")
    edit(tree, eb + "tracemgmt.h", "PerCPURecord *record = prepare_trace(origin, pid,",
         "PerCPURecord *record = prepare_trace(ctx, origin, pid,")
    edit(tree, eb + "heap_usdt.ebpf.c", "prepare_trace(origin_id_heap_alloc", "prepare_trace(ctx, origin_id_heap_alloc")
    edit(tree, eb + "off_cpu.ebpf.c", "prepare_trace(origin_id_off_cpu", "prepare_trace(ctx, origin_id_off_cpu")
    edit(tree, eb + "generic_probe.ebpf.c", "prepare_trace(origin_id_probe", "prepare_trace(ctx, origin_id_probe")
    edit(tree, eb + "integration_test.ebpf.c", "prepare_trace(origin_id_sampling", "prepare_trace(NULL, origin_id_sampling")
    edit(tree, eb + "interpreter_dispatcher.ebpf.c", '} per_cpu_records_kp SEC(".maps");\n',
         '} per_cpu_records_kp SEC(".maps");\n\n'
         "// Issue 113 root-cause tracing maps, see issue113_trace.h.\n"
         'struct t113_cur_t t113_cur SEC(".maps");\n'
         'struct t113_own_t t113_own SEC(".maps");\n'
         'struct t113_ctr_t t113_ctr SEC(".maps");\n'
         'struct t113_rb_t t113_rb SEC(".maps");\n')

    edit(tree, "tracer/tracer.go",
         "\tif err := t.kernelSymbolizer.StartMonitor(ctx, onlineCPUs); err != nil {",
         "\tt.startT113Monitor(ctx)\n\tif err := t.kernelSymbolizer.StartMonitor(ctx, onlineCPUs); err != nil {")
    edit(tree, "tracer/events.go",
         "\t\t\t\tcase errors.Is(err, errRecordTooSmall), errors.Is(err, errRecordUnexpectedSize):\n"
         '\t\t\t\t\tlog.Errorf("Stop receiving traces: %v", err)',
         "\t\t\t\tcase errors.Is(err, errRecordTooSmall), errors.Is(err, errRecordUnexpectedSize):\n"
         '\t\t\t\t\tt113LogBadRecord("malformed", data.RawSample, err)\n'
         "\t\t\t\t\tif t113SkipMalformed {\n\t\t\t\t\t\tcontinue\n\t\t\t\t\t}\n"
         '\t\t\t\t\tlog.Errorf("Stop receiving traces: %v", err)')
    p = os.path.join(tree, "tracer/events.go")
    s = open(p).read()
    if '"unsafe"' not in s:
        s = s.replace("import (\n", 'import (\n\t"unsafe"\n', 1)
    if '"go.opentelemetry.io/ebpf-profiler/support"' not in s:
        s = s.replace("import (\n", 'import (\n\t"go.opentelemetry.io/ebpf-profiler/support"\n', 1)
    s += '''
// t113LogBadRecord logs the header of a record the decoder rejected, so it can
// be joined with the in-kernel T113 SEND event (by tid and ktime).
func t113LogBadRecord(what string, raw []byte, err error) {
	if len(raw) < int(support.Sizeof_TraceHeader) {
		log.Errorf("T113 %s record: len=%d: %v", what, len(raw), err)
		return
	}
	p := (*support.Trace)(unsafe.Pointer(unsafe.SliceData(raw)))
	log.Errorf("T113 %s record: len=%d pid=%d tid=%d origin=%d ktime=%d cpu=%d ctx=%d kern=%d "+
		"frame=%d golang=%d thread=%d vend=%d nframes=%d: %v",
		what, len(raw), p.Pid, p.Tid, p.Origin, p.Ktime, p.Cpu_id, p.Context_value_end,
		p.Kernel_frame_end, p.Frame_data_end, p.Golang_label_end, p.Thread_label_end,
		p.Variable_data_end, p.Num_frames, err)
}
'''
    open(p, "w").write(s)

    edit(tree, "processmanager/manager.go",
         "\tfor frames := libpf.EbpfFrame(bpfTrace.FrameData); len(frames) > 0; frames = frames[frames.Length():] {",
         """\t// Issue 113 debug: report frame data that the walk below cannot handle
	// (zero length, or a length past the end) before it panics on it.
	for off, fd := 0, bpfTrace.FrameData; off < len(fd); {
		l := int(libpf.EbpfFrame(fd[off:]).Length())
		if l == 0 || off+l > len(fd) {
			hdr := make([]string, 0, 8)
			for i := 0; i < len(fd) && i < 8; i++ {
				hdr = append(hdr, fmt.Sprintf("%#016x", fd[i]))
			}
			log.Errorf("T113 unwalkable frame data: pid=%d tid=%d origin=%d ktime=%d cpu=%d nframes=%d "+
				"kernframes=%d framewords=%d bad_off=%d bad_len=%d words=%v",
				bpfTrace.PID, bpfTrace.TID, bpfTrace.Origin, bpfTrace.KTime, bpfTrace.CpuID,
				bpfTrace.NumFrames, len(bpfTrace.KernelFrames), len(fd), off, l, hdr)
			// Give the T113 reader time to drain and flush the matching
			// kernel event before the walk below panics.
			time.Sleep(2 * time.Second)
			break
		}
		off += l
	}
\tfor frames := libpf.EbpfFrame(bpfTrace.FrameData); len(frames) > 0; frames = frames[frames.Length():] {""")
    p = os.path.join(tree, "processmanager/manager.go")
    s = open(p).read()
    if '\t"time"\n' not in s.split(")")[0]:
        s = s.replace("import (\n", 'import (\n\t"time"\n', 1)
    open(p, "w").write(s)
    print("applied issue 113 instrumentation to", tree)


if __name__ == "__main__":
    main()
