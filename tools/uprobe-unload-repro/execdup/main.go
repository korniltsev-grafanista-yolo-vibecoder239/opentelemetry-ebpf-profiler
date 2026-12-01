// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Command execdup checks what happens to a PID-filtered uprobe link when the
// process it was attached to calls execve: does the old link still fire for the
// new image? probes/uprobe attaches again for the new libc mapping of the same
// PID without detaching the first link, so if the old link still fires, every
// event is counted twice.
//
// The child is a bash that waits on a fifo, execs a second bash, which waits on
// another fifo and then forks /bin/true twice (two _Fork calls). A BPF program
// counts hits per link (cookie-free: one counter map slot per link). Run as root.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
)

const target = "/usr/lib/x86_64-linux-gnu/libc.so.6"

func counterProg(m *ebpf.Map, slot int32) *ebpf.Program {
	ins := asm.Instructions{
		asm.StoreImm(asm.RFP, -4, int64(slot), asm.Word),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.LoadMapPtr(asm.R1, m.FD()),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "out"),
		asm.Mov.Imm(asm.R1, 1),
		asm.StoreXAdd(asm.R0, asm.R1, asm.DWord),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
		asm.Return(),
	}
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.Kprobe, Instructions: ins, License: "GPL"})
	check(err)
	return p
}

func libcVaddr(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, target) && strings.Contains(l, "r-xp") {
			return strings.SplitN(l, "-", 2)[0]
		}
	}
	return ""
}

func waitVaddr(pid int, not string) string {
	for i := 0; i < 5000; i++ {
		if v := libcVaddr(pid); v != "" && v != not {
			return v
		}
		time.Sleep(time.Millisecond)
	}
	check(fmt.Errorf("pid %d: libc never (re)mapped", pid))
	return ""
}

func main() {
	dir, err := os.MkdirTemp(os.Getenv("SCRATCH"), "execdup")
	check(err)
	defer os.RemoveAll(dir)
	f1, f2 := filepath.Join(dir, "f1"), filepath.Join(dir, "f2")
	check(syscall.Mkfifo(f1, 0o600))
	check(syscall.Mkfifo(f2, 0o600))

	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 2})
	check(err)
	ex, err := link.OpenExecutable(target)
	check(err)

	script := fmt.Sprintf(`read a < %s; exec /bin/bash -c 'read b < %s; /bin/true; /bin/true; :'`, f1, f2)
	c := exec.Command("/bin/bash", "-c", script)
	check(c.Start())
	pid := c.Process.Pid
	v1 := waitVaddr(pid, "")

	// Link 0: attached to the PID before exec (what probes/uprobe does when it syncs
	// the process before the exec).
	l0, err := ex.Uprobe("_Fork", counterProg(m, 0), &link.UprobeOptions{PID: pid})
	check(err)
	defer l0.Close()

	check(os.WriteFile(f1, []byte("x\n"), 0))
	v2 := waitVaddr(pid, v1)

	// Link 1: attached again after exec for the new libc mapping (what probes/uprobe
	// does on the next sync, without detaching link 0).
	l1, err := ex.Uprobe("_Fork", counterProg(m, 1), &link.UprobeOptions{PID: pid})
	check(err)
	defer l1.Close()

	check(os.WriteFile(f2, []byte("x\n"), 0))
	check(c.Wait())

	var h0, h1 uint64
	check(m.Lookup(uint32(0), &h0))
	check(m.Lookup(uint32(1), &h1))
	fmt.Printf("pid=%d libc before exec=%s after exec=%s forks_after_exec=2 hits_link_before_exec=%d hits_link_after_exec=%d\n",
		pid, v1, v2, h0, h1)
	if h0 > 0 {
		fmt.Println("RESULT: the pre-exec link still fires after exec; a second Attach double-counts every event")
	} else {
		fmt.Println("RESULT: the pre-exec link does not fire after exec")
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
