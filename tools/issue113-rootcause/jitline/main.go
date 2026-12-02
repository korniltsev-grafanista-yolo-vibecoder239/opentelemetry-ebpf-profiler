// jitline maps an offset inside a JITed BPF program (as printed in a kernel
// stack, e.g. bpf_prog_<tag>_uprobe_heap_alloc+1562) to the BPF source line,
// using the program's jited line info. It also writes the raw JIT image to
// -dump for objdump -D -b binary -mi386:x86-64.
//
// Usage: jitline -id <prog id> -off <offset> [-ctx N] [-dump file]
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
)

func main() {
	id := flag.Uint("id", 0, "program id")
	off := flag.Uint64("off", 0, "offset into the JITed image of the main function")
	ctxN := flag.Int("ctx", 6, "line info records to print before the match")
	dump := flag.String("dump", "", "write the JIT image here")
	flag.Parse()

	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(*id))
	if err != nil {
		panic(err)
	}
	info, err := prog.Info()
	if err != nil {
		panic(err)
	}
	ksyms, _ := info.JitedKsymAddrs()
	jlines, ok := info.JitedLineInfos()
	if !ok || len(ksyms) == 0 {
		panic("no jited line info")
	}
	lines, err := info.LineInfos()
	if err != nil {
		panic(err)
	}
	if *dump != "" {
		if img, ok := info.JitedInsns(); ok {
			_ = os.WriteFile(*dump, img, 0o644)
		}
	}
	target := uint64(ksyms[0]) + *off
	best := -1
	for i, a := range jlines {
		if a <= target && (best < 0 || a >= jlines[best]) {
			best = i
		}
	}
	fmt.Printf("prog %d %s: base %#x, target %#x (+%d), %d line infos\n",
		*id, info.Name, ksyms[0], target, *off, len(jlines))
	for i, l := range lines {
		if i >= len(jlines) || i < best-*ctxN || i > best+1 {
			continue
		}
		mark := "   "
		if i == best {
			mark = ">>>"
		}
		fmt.Printf("%s jit+%d  %s:%d  %s\n", mark, jlines[i]-uint64(ksyms[0]),
			l.Line.FileName(), l.Line.LineNumber(), l.Line.Line())
	}
}
