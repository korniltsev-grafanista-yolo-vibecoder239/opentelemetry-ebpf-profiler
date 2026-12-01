// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Command bench measures the cost of attaching and closing per-PID uprobe links
// the same way probes/uprobe does (one PID-filtered perf uprobe per process that
// maps the target), and compares it with alternatives.
//
// It starts N child processes that map libc (sleep), attaches one link per child
// to libc _Fork, optionally lets the children exit, then closes all links and
// reports timings. Run as root.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
)

func main() {
	n := flag.Int("n", 100, "number of child processes / per-PID links")
	mode := flag.String("mode", "perpid", "perpid | multi (per-PID uprobe_multi links) | global (one link, no PID filter)")
	par := flag.Int("par", 1, "number of goroutines closing links in parallel")
	exited := flag.Bool("exited", false, "let the children exit before closing the links")
	target := flag.String("target", "/usr/lib/x86_64-linux-gnu/libc.so.6", "target binary")
	symbol := flag.String("symbol", "_Fork", "target symbol")
	child := flag.String("child", "/usr/bin/sleep", "child binary (must map target)")
	label := flag.String("label", "", "free-form label printed in the result line")
	flag.Parse()

	ins := asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.Kprobe, Instructions: ins, License: "GPL"})
	check(err)
	defer prog.Close()
	var mprog *ebpf.Program
	if *mode == "multi" {
		mprog, err = ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.Kprobe,
			AttachType: ebpf.AttachTraceUprobeMulti, Instructions: ins, License: "GPL"})
		check(err)
		defer mprog.Close()
	}

	ex, err := link.OpenExecutable(*target)
	check(err)

	// Start children.
	t0 := time.Now()
	cmds := make([]*exec.Cmd, 0, *n)
	for i := 0; i < *n; i++ {
		c := exec.Command(*child, "3600")
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
		check(c.Start())
		cmds = append(cmds, c)
	}
	killAll := func() {
		for _, c := range cmds {
			if c.ProcessState == nil {
				_ = c.Process.Kill()
				_ = c.Wait()
			}
		}
	}
	defer killAll()
	// Wait until every child has exec'ed and mapped the target.
	for _, c := range cmds {
		waitMapped(c.Process.Pid, *target)
	}
	spawn := time.Since(t0)

	// Attach.
	links := make([]link.Link, 0, *n)
	attachLat := make([]time.Duration, 0, *n)
	t0 = time.Now()
	switch *mode {
	case "perpid", "multi":
		for _, c := range cmds {
			s := time.Now()
			var l link.Link
			if *mode == "perpid" {
				l, err = ex.Uprobe(*symbol, prog, &link.UprobeOptions{PID: c.Process.Pid})
			} else {
				l, err = ex.UprobeMulti([]string{*symbol}, mprog, &link.UprobeMultiOptions{PID: uint32(c.Process.Pid)})
			}
			check(err)
			attachLat = append(attachLat, time.Since(s))
			links = append(links, l)
		}
	case "global":
		s := time.Now()
		l, err := ex.Uprobe(*symbol, prog, nil)
		check(err)
		attachLat = append(attachLat, time.Since(s))
		links = append(links, l)
	default:
		check(fmt.Errorf("unknown mode %q", *mode))
	}
	attach := time.Since(t0)

	if *exited {
		killAll()
	}

	// Close.
	closeLat := make([]time.Duration, len(links))
	t0 = time.Now()
	var wg sync.WaitGroup
	next := make(chan int, len(links))
	for i := range links {
		next <- i
	}
	close(next)
	for w := 0; w < *par; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				s := time.Now()
				_ = links[i].Close()
				closeLat[i] = time.Since(s)
			}
		}()
	}
	wg.Wait()
	closeTotal := time.Since(t0)

	fmt.Printf("label=%s mode=%s n=%d exited=%v par=%d links=%d spawn=%.2fs attach_total=%.3fs attach_p50=%s attach_p99=%s close_total=%.3fs close_p50=%s close_p99=%s close_max=%s\n",
		*label, *mode, *n, *exited, *par, len(links), spawn.Seconds(),
		attach.Seconds(), pct(attachLat, 50), pct(attachLat, 99),
		closeTotal.Seconds(), pct(closeLat, 50), pct(closeLat, 99), pct(closeLat, 100))
}

func waitMapped(pid int, target string) {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
		if err == nil && containsPath(string(b), target) {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	check(fmt.Errorf("pid %d never mapped %s", pid, target))
}

func containsPath(maps, target string) bool {
	for i := 0; i+len(target) <= len(maps); i++ {
		if maps[i:i+len(target)] == target {
			return true
		}
	}
	return false
}

func pct(d []time.Duration, p int) time.Duration {
	if len(d) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	idx := (len(s) - 1) * p / 100
	return s[idx].Round(time.Microsecond)
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
