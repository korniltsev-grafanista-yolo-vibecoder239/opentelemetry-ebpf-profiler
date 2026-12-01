// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

// kerneltest checks how PID-filtered uprobe perf events behave for a process
// whose thread-group leader has exited (issue 120). It attaches a tiny BPF
// program that counts hits per thread (key = bpf_get_current_pid_tgid()) with
// cilium/ebpf link.Uprobe, exactly like probes/uprobe and probes/heap do, but
// with different values of UprobeOptions.PID, and reports per-thread hit
// counts in time windows.
//
// Run as root:
//
//	kerneltest -zl path/to/zl [-run regexp]
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/usdt"
)

var (
	zlPath  = flag.String("zl", "", "path to the zl workload binary")
	runExpr = flag.String("run", ".", "regexp selecting scenarios")
)

// counter is the BPF program and per-thread hit map.
type counter struct {
	m         *cebpf.Map
	prog      *cebpf.Program
	multiProg *cebpf.Program
}

func newCounter() (*counter, error) {
	m, err := cebpf.NewMap(&cebpf.MapSpec{
		Name: "hits", Type: cebpf.Hash, KeySize: 8, ValueSize: 8, MaxEntries: 4096,
	})
	if err != nil {
		return nil, err
	}
	insns := asm.Instructions{
		asm.FnGetCurrentPidTgid.Call(),
		asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
		asm.LoadMapPtr(asm.R1, m.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -8),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "init"),
		asm.Mov.Imm(asm.R1, 1),
		asm.StoreXAdd(asm.R0, asm.R1, asm.DWord),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
		asm.Mov.Imm(asm.R1, 1).WithSymbol("init"),
		asm.StoreMem(asm.RFP, -16, asm.R1, asm.DWord),
		asm.LoadMapPtr(asm.R1, m.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -8),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, -16),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnMapUpdateElem.Call(),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}
	prog, err := cebpf.NewProgram(&cebpf.ProgramSpec{
		Name: "zl_count", Type: cebpf.Kprobe, License: "GPL", Instructions: insns,
	})
	if err != nil {
		return nil, fmt.Errorf("load prog: %w", err)
	}
	c := &counter{m: m, prog: prog}
	// Optional: the same program as a uprobe_multi program.
	if mp, err := cebpf.NewProgram(&cebpf.ProgramSpec{
		Name: "zl_count_multi", Type: cebpf.Kprobe, AttachType: cebpf.AttachTraceUprobeMulti,
		License: "GPL", Instructions: insns,
	}); err == nil {
		c.multiProg = mp
	} else {
		fmt.Printf("note: uprobe_multi program not available: %v\n", err)
	}
	return c, nil
}

// snapshot returns hits per TID for the given TGID.
func (c *counter) snapshot(tgid int) map[int]uint64 {
	out := map[int]uint64{}
	var k, v uint64
	it := c.m.Iterate()
	for it.Next(&k, &v) {
		if int(k>>32) == tgid {
			out[int(uint32(k))] = v
		}
	}
	return out
}

func diff(a, b map[int]uint64) map[int]uint64 {
	out := map[int]uint64{}
	for tid, v := range b {
		if d := v - a[tid]; d > 0 {
			out[tid] = d
		}
	}
	return out
}

// zl is a running workload instance.
type zl struct {
	cmd      *exec.Cmd
	pid      int
	reporter int
	workers  []int
	start    time.Time
	lines    chan string
	log      []string
}

func startZL(args ...string) (*zl, error) {
	cmd := exec.Command(*zlPath, args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	z := &zl{cmd: cmd, start: time.Now(), lines: make(chan string, 1024)}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	z.pid = cmd.Process.Pid
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			z.lines <- sc.Text()
		}
		close(z.lines)
	}()
	for l := range z.lines {
		z.log = append(z.log, l)
		if !strings.HasPrefix(l, "TIDS ") {
			continue
		}
		for _, f := range strings.Fields(l)[1:] {
			kv := strings.SplitN(f, "=", 2)
			switch kv[0] {
			case "reporter":
				z.reporter, _ = strconv.Atoi(kv[1])
			case "workers":
				for _, s := range strings.Split(kv[1], ",") {
					t, _ := strconv.Atoi(s)
					z.workers = append(z.workers, t)
				}
			}
		}
		return z, nil
	}
	return nil, errors.New("zl exited before printing TIDS")
}

func (z *zl) wait() []string {
	for l := range z.lines {
		z.log = append(z.log, l)
	}
	_ = z.cmd.Wait()
	return z.log
}

func (z *zl) at(sec float64) {
	if d := time.Until(z.start.Add(time.Duration(sec * float64(time.Second)))); d > 0 {
		time.Sleep(d)
	}
}

func leaderState(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "gone"
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 >= len(s) {
		return "?"
	}
	return s[i+2 : i+3]
}

func (z *zl) name(tid int) string {
	switch {
	case tid == z.pid:
		return "leader"
	case tid == z.reporter:
		return "reporter"
	}
	for i, w := range z.workers {
		if w == tid {
			return fmt.Sprintf("w%d", i)
		}
	}
	return "?"
}

func (z *zl) fmtHits(h map[int]uint64) string {
	if len(h) == 0 {
		return "none"
	}
	tids := make([]int, 0, len(h))
	for t := range h {
		tids = append(tids, t)
	}
	sort.Ints(tids)
	var parts []string
	for _, t := range tids {
		parts = append(parts, fmt.Sprintf("%s(%d)=%d", z.name(t), t, h[t]))
	}
	return strings.Join(parts, " ")
}

// pollState reports poll(2) revents of the link's perf event fd, if it has one.
// This checks whether poll could tell the profiler that the target task has
// exited. It cannot: without an mmap'ed ring buffer perf_poll reports EPOLLHUP
// all the time, also while the target is alive.
func pollState(lnk link.Link) string {
	pe, ok := lnk.(interface{ PerfEvent() (*os.File, error) })
	if lnk == nil || !ok {
		return ""
	}
	f, err := pe.PerfEvent()
	if err != nil {
		return fmt.Sprintf("; perf fd: %v", err)
	}
	defer f.Close()
	fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN | unix.POLLHUP}}
	n, err := unix.Poll(fds, 0)
	if err != nil {
		return fmt.Sprintf("; poll: %v", err)
	}
	var flags []string
	if fds[0].Revents&unix.POLLHUP != 0 {
		flags = append(flags, "HUP")
	}
	if fds[0].Revents&unix.POLLIN != 0 {
		flags = append(flags, "IN")
	}
	if n == 0 || len(flags) == 0 {
		return "; perf fd poll: -"
	}
	return "; perf fd poll: " + strings.Join(flags, "|")
}

func errnoName(err error) string {
	var en syscall.Errno
	if errors.As(err, &en) {
		return unix.ErrnoName(en)
	}
	return "-"
}

type env struct {
	c         *counter
	ex        *link.Executable
	usdtPoint usdt.AttachmentPoint
}

// attachKind selects which kernel attachment the scenario uses.
type attachKind int

const (
	symUprobe   attachKind = iota // ex.Uprobe("zl_tick", PID) like probes/uprobe
	usdtUprobe                    // ex.Uprobe("", Address+RefCtrOffset, PID) like probes/heap
	multiUprobe                   // ex.UprobeMulti("zl_tick", PID)
)

func (e *env) attach(kind attachKind, pid int) (link.Link, error) {
	switch kind {
	case usdtUprobe:
		return e.ex.Uprobe("", e.c.prog, &link.UprobeOptions{
			PID: pid, Address: e.usdtPoint.Location, RefCtrOffset: e.usdtPoint.SemaphoreOffset,
		})
	case multiUprobe:
		if e.c.multiProg == nil {
			return nil, errors.New("uprobe_multi not supported")
		}
		return e.ex.UprobeMulti([]string{"zl_tick"}, e.c.multiProg,
			&link.UprobeMultiOptions{PID: uint32(pid)})
	default:
		return e.ex.Uprobe("zl_tick", e.c.prog, &link.UprobeOptions{PID: pid})
	}
}

func (k attachKind) String() string {
	return [...]string{"uprobe zl_tick", "usdt otel_memory:alloc (ref_ctr)", "uprobe_multi zl_tick"}[k]
}

// target picks the PID value to pass to perf_event_open.
type target func(z *zl) int

func tgid(z *zl) int    { return z.pid }
func worker0(z *zl) int { return z.workers[0] }
func worker1(z *zl) int { return z.workers[1] }

type scenario struct {
	name     string
	desc     string
	args     []string
	kind     attachKind
	target   target
	attachAt float64
	windows  [][2]float64 // [from, to) seconds since start
	// Optional: at reopenAt, open a new event for reopenTarget and then close
	// the old one, as threadgroup.Link.Refresh does.
	reopenAt     float64
	reopenTarget target
}

func (e *env) run(s scenario) {
	fmt.Printf("\n=== %s: %s\n", s.name, s.desc)
	fmt.Printf("    zl %s; attach %s at t=%.1fs\n", strings.Join(s.args, " "), s.kind, s.attachAt)
	z, err := startZL(s.args...)
	if err != nil {
		fmt.Printf("    start: %v\n", err)
		return
	}
	defer func() {
		_ = z.cmd.Process.Kill()
		z.wait()
	}()
	fmt.Printf("    pid=%d workers=%v reporter=%d\n", z.pid, z.workers, z.reporter)
	z.at(s.attachAt)
	pid := s.target(z)
	st := leaderState(z.pid)
	lnk, err := e.attach(s.kind, pid)
	if err != nil {
		fmt.Printf("    attach PID=%d (%s, leader state %s): FAILED errno=%s: %v\n",
			pid, z.name(pid), st, errnoName(err), err)
	} else {
		fmt.Printf("    attach PID=%d (%s, leader state %s): ok\n", pid, z.name(pid), st)
		defer func() { lnk.Close() }()
	}
	for _, w := range s.windows {
		if s.reopenTarget != nil && lnk != nil && w[0] > s.reopenAt {
			z.at(s.reopenAt)
			tid := s.reopenTarget(z)
			nl, err := e.attach(s.kind, tid)
			if err != nil {
				fmt.Printf("    reopen at t=%.1f PID=%d (%s): FAILED errno=%s: %v\n",
					s.reopenAt, tid, z.name(tid), errnoName(err), err)
			} else {
				lnk.Close()
				lnk = nl
				fmt.Printf("    reopen at t=%.1f PID=%d (%s): ok, old event closed\n",
					s.reopenAt, tid, z.name(tid))
			}
			s.reopenTarget = nil
		}
		z.at(w[0])
		a := e.c.snapshot(z.pid)
		z.at(w[1])
		b := e.c.snapshot(z.pid)
		fmt.Printf("    t=[%.1f,%.1f) leader=%s hits: %s%s\n", w[0], w[1], leaderState(z.pid),
			z.fmtHits(diff(a, b)), pollState(lnk))
	}
	if lnk != nil {
		lnk.Close()
	}
	for _, l := range z.wait() {
		if strings.HasPrefix(l, "T ") || strings.HasPrefix(l, "EXIT") ||
			strings.HasPrefix(l, "LEADER_EXIT") || strings.HasPrefix(l, "SUMMARY") {
			fmt.Printf("    | %s\n", l)
		}
	}
}

func main() {
	flag.Parse()
	if *zlPath == "" {
		fmt.Fprintln(os.Stderr, "-zl is required")
		os.Exit(2)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	c, err := newCounter()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ex, err := link.OpenExecutable(*zlPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	e := &env{c: c, ex: ex}
	fid, err := libpf.FileIDFromExecutableFile(*zlPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ref := pfelf.NewReference(strings.TrimPrefix(*zlPath, "/"), os.DirFS("/"))
	d, err := usdt.NewDiscoverer()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	pts, err := d.Discover(ref, fid)
	if err != nil || len(pts) == 0 {
		fmt.Fprintf(os.Stderr, "usdt discovery: %v (%d points)\n", err, len(pts))
		os.Exit(1)
	}
	e.usdtPoint = pts[0]
	fmt.Printf("kernel %s; zl %s; zl_tick uprobe; USDT %s:%s at file offset %#x, semaphore %#x\n",
		uname(), *zlPath, pts[0].Provider, pts[0].Name, pts[0].Location, pts[0].SemaphoreOffset)

	two := [][2]float64{{1.5, 3.5}, {5, 8}}
	scenarios := []scenario{
		{"S1-keep-tgid", "control: leader alive, PID=TGID",
			[]string{"-m", "keep", "-s", "9", "-q"}, symUprobe, tgid, 1, two, 0, nil},
		{"S2-zombie-tgid", "leader exited before attach, PID=TGID (what the profiler does today)",
			[]string{"-m", "exit", "-s", "9", "-q"}, symUprobe, tgid, 1, two, 0, nil},
		{"S3-zombie-tid", "leader exited before attach, PID=TID of worker 1",
			[]string{"-m", "exit", "-s", "9", "-q"}, symUprobe, worker1, 1, two, 0, nil},
		{"S4-zombie-tid-target-exits", "leader exited, PID=TID of worker 0, worker 0 exits at t=4",
			[]string{"-m", "exit", "-s", "9", "-x", "4"}, symUprobe, worker0, 1, two, 0, nil},
		{"S5-zombie-tid-other-exits", "leader exited, PID=TID of worker 1, worker 0 exits at t=4",
			[]string{"-m", "exit", "-s", "9", "-x", "4", "-q"}, symUprobe, worker1, 1, two, 0, nil},
		{"S6-late-leader-exit", "leader alive at attach (PID=TGID), leader exits at t=4",
			[]string{"-m", "late", "-L", "4", "-s", "9"}, symUprobe, tgid, 1, two, 0, nil},
		{"S7-usdt-zombie-tgid", "heap-style USDT attach, leader exited, PID=TGID",
			[]string{"-m", "exit", "-s", "9"}, usdtUprobe, tgid, 1, two, 0, nil},
		{"S8-usdt-zombie-tid", "heap-style USDT attach, leader exited, PID=TID of worker 1",
			[]string{"-m", "exit", "-s", "9"}, usdtUprobe, worker1, 1, two, 0, nil},
		{"S9-usdt-late-leader-exit", "heap-style USDT attach, PID=TGID, leader exits at t=4",
			[]string{"-m", "late", "-L", "4", "-s", "9"}, usdtUprobe, tgid, 1, two, 0, nil},
		{"S10-multi-zombie-tgid", "uprobe_multi with PID=TGID, leader exited",
			[]string{"-m", "exit", "-s", "9", "-q"}, multiUprobe, tgid, 1, two, 0, nil},
		{"S11-multi-zombie-tid", "uprobe_multi with PID=TID of worker 1, leader exited",
			[]string{"-m", "exit", "-s", "9", "-q"}, multiUprobe, worker1, 1, two, 0, nil},
		{"S12-multi-late-leader-exit", "uprobe_multi with PID=TGID, leader exits at t=4",
			[]string{"-m", "late", "-L", "4", "-s", "9", "-q"}, multiUprobe, tgid, 1, two, 0, nil},
	}
	three := [][2]float64{{1.5, 3.5}, {4.5, 5.5}, {6.5, 9.5}}
	scenarios = append(scenarios,
		scenario{name: "S13-usdt-reopen-after-leader-exit",
			desc: "heap-style USDT, PID=TGID, leader exits at t=4, reopen for worker 1 at t=5.8",
			args: []string{"-m", "late", "-L", "4", "-s", "10"}, kind: usdtUprobe, target: tgid,
			attachAt: 1, windows: three, reopenAt: 5.8, reopenTarget: worker1},
		scenario{name: "S14-reopen-after-target-exit",
			desc: "leader exited, PID=TID of worker 0, worker 0 exits at t=4, reopen for worker 1 at t=5.8",
			args: []string{"-m", "exit", "-s", "10", "-x", "4"}, kind: symUprobe, target: worker0,
			attachAt: 1, windows: three, reopenAt: 5.8, reopenTarget: worker1},
	)
	re := regexp.MustCompile(*runExpr)
	for _, s := range scenarios {
		if re.MatchString(s.name) {
			e.run(s)
		}
	}
}

func uname() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "?"
	}
	return unix.ByteSliceToString(u.Release[:])
}
