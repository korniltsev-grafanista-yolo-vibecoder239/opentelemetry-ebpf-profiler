// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Command execdup checks what happens to uprobe links on libc _Fork when the
// process they were attached for calls execve (same PID, new mm). Run as root.
//
// The child is a bash that waits on a fifo, execs a second bash, which waits on
// another fifo and then forks /bin/true twice (two _Fork calls). A BPF program
// counts hits per link in an array map.
//
// Modes:
//
//	dup       link 0 for the PID before exec, link 1 for the PID after exec, both on
//	          the system libc. This is what probes/uprobe did before the fix.
//	dedupe    link 0 only, kept across the exec (what the fixed probe does because
//	          the PID already has a link for that file).
//	difffile  link 0 on the system libc before exec; the exec'd bash loads a copy of
//	          libc (different inode, via LD_LIBRARY_PATH); link 1 on the copy. Shows
//	          whether a link for a file the new image no longer maps keeps firing.
//	global    one system-wide link without PID filter, as the kprobe probe in uprobe
//	          mode attaches it.
package main

import (
	"flag"
	"fmt"
	"io"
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

const systemLibc = "/usr/lib/x86_64-linux-gnu/libc.so.6"

// counterProg counts hits in slot. If tgid is not 0, it only counts hits in
// that process (used for the system-wide link, which fires in every process).
func counterProg(m *ebpf.Map, slot int32, tgid int) *ebpf.Program {
	var ins asm.Instructions
	if tgid != 0 {
		ins = append(ins,
			asm.FnGetCurrentPidTgid.Call(),
			asm.RSh.Imm(asm.R0, 32),
			asm.JNE.Imm(asm.R0, int32(tgid), "out"),
		)
	}
	ins = append(ins,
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
	)
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.Kprobe, Instructions: ins, License: "GPL"})
	check(err)
	return p
}

// libcMapping returns the start address and path of the executable libc mapping.
func libcMapping(pid int) (string, string) {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 6 && strings.Contains(f[1], "x") && filepath.Base(f[5]) == "libc.so.6" {
			return strings.SplitN(f[0], "-", 2)[0], f[5]
		}
	}
	return "", ""
}

func waitMapping(pid int, not string) (string, string) {
	for i := 0; i < 5000; i++ {
		if v, p := libcMapping(pid); v != "" && v != not {
			return v, p
		}
		time.Sleep(time.Millisecond)
	}
	check(fmt.Errorf("pid %d: libc never (re)mapped", pid))
	return "", ""
}

func copyFile(src, dst string) {
	in, err := os.Open(src)
	check(err)
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	check(err)
	_, err = io.Copy(out, in)
	check(err)
	check(out.Close())
}

func main() {
	mode := flag.String("mode", "dup", "dup | dedupe | difffile | global")
	flag.Parse()

	dir, err := os.MkdirTemp(os.Getenv("SCRATCH"), "execdup")
	check(err)
	defer os.RemoveAll(dir)
	f1, f2 := filepath.Join(dir, "f1"), filepath.Join(dir, "f2")
	check(syscall.Mkfifo(f1, 0o600))
	check(syscall.Mkfifo(f2, 0o600))

	env := ""
	copyLibc := filepath.Join(dir, "lib", "libc.so.6")
	if *mode == "difffile" {
		check(os.MkdirAll(filepath.Dir(copyLibc), 0o755))
		copyFile(systemLibc, copyLibc)
		env = "LD_LIBRARY_PATH=" + filepath.Dir(copyLibc) + " "
	}

	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 2})
	check(err)
	sysEx, err := link.OpenExecutable(systemLibc)
	check(err)

	var l0 link.Link
	script := fmt.Sprintf(`read a < %s; exec %s/bin/bash -c 'read b < %s; /bin/true; /bin/true; :'`,
		f1, strings.Replace(env, "LD_LIBRARY_PATH=", "/usr/bin/env LD_LIBRARY_PATH=", 1), f2)
	c := exec.Command("/bin/bash", "-c", script)
	check(c.Start())
	pid := c.Process.Pid
	v1, p1 := waitMapping(pid, "")

	if *mode == "global" {
		// One link for the file, no PID filter in the kernel.
		l0, err = sysEx.Uprobe("_Fork", counterProg(m, 0, pid), nil)
	} else {
		// Link 0: attached for the PID before exec.
		l0, err = sysEx.Uprobe("_Fork", counterProg(m, 0, 0), &link.UprobeOptions{PID: pid})
	}
	check(err)
	defer l0.Close()

	check(os.WriteFile(f1, []byte("x\n"), 0))
	// With env(1) in between there is one more exec; wait for the final image.
	v2, p2 := waitMapping(pid, v1)
	if *mode == "difffile" {
		for p2 != copyLibc {
			v2, p2 = waitMapping(pid, v2)
		}
	}

	switch *mode {
	case "dup":
		l1, err := sysEx.Uprobe("_Fork", counterProg(m, 1, 0), &link.UprobeOptions{PID: pid})
		check(err)
		defer l1.Close()
	case "difffile":
		copyEx, err := link.OpenExecutable(copyLibc)
		check(err)
		l1, err := copyEx.Uprobe("_Fork", counterProg(m, 1, 0), &link.UprobeOptions{PID: pid})
		check(err)
		defer l1.Close()
	}

	check(os.WriteFile(f2, []byte("x\n"), 0))
	check(c.Wait())

	var h0, h1 uint64
	check(m.Lookup(uint32(0), &h0))
	check(m.Lookup(uint32(1), &h1))
	fmt.Printf("mode=%s pid=%d libc_before_exec=%s@%s libc_after_exec=%s@%s forks_after_exec=2 hits_link0=%d hits_link1=%d\n",
		*mode, pid, p1, v1, p2, v2, h0, h1)
	switch {
	case h0+h1 == 2:
		fmt.Println("RESULT: each fork after exec counted once")
	default:
		fmt.Printf("RESULT: %d hits for 2 forks after exec\n", h0+h1)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
