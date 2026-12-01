//go:build ignore

// fanodrv makes a profiler's /proc/PID/maps read fail deterministically
// after SynchronizeProcess has taken executable references.
//
// For every victim it copies the template binary to a unique file (unique
// FileID), starts it pinned to one CPU, and puts a fanotify FAN_OPEN_PERM
// mark on the copy. The profiler opens the victim's ELF several times in
// newFrameMapping (getELFInfo: mtime, ELF, FileID) through
// /proc/PID/map_files. fanodrv lets the first opens by the profiler through
// and holds open number -hold-open. While that open is blocked, it SIGKILLs
// the victim and reaps it, then allows the open. The profiler then finishes
// newFrameMapping (AddOrIncRef succeeds from the open fd) and its next read
// of /proc/PID/maps returns ESRCH, as long as the maps text did not fit in
// the first read (LEAK_PAD > 0). Opens by any other process are allowed at
// once.
//
// Must run as root. Usage:
//
//	fanodrv -profiler-pid N -template victim -dir out -tag pad -n 16 -pad 200 -cpu 15
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func main() {
	profPID := flag.Int("profiler-pid", 0, "TGID of the profiler under test")
	template := flag.String("template", "", "victim binary to copy")
	dir := flag.String("dir", "", "directory for the unique victim copies")
	tag := flag.String("tag", "pad", "name prefix for the copies")
	n := flag.Int("n", 16, "number of victims")
	pad := flag.Int("pad", 200, "LEAK_PAD for the victims")
	cpu := flag.String("cpu", "15", "CPU to run the victims on")
	holdOpen := flag.Int("hold-open", 3, "which open by the profiler to hold")
	timeout := flag.Duration("timeout", 20*time.Second, "per-victim wait for the profiler")
	flag.Parse()
	if *profPID == 0 || *template == "" || *dir == "" {
		flag.Usage()
		os.Exit(2)
	}
	tmpl, err := os.ReadFile(*template)
	check(err)
	check(os.MkdirAll(*dir, 0o755))

	for i := 0; i < *n; i++ {
		path := filepath.Join(*dir, fmt.Sprintf("%s%d", *tag, i))
		data := append(bytes.Clone(tmpl),
			[]byte(fmt.Sprintf("issue123-%s-%d-%d", *tag, i, time.Now().UnixNano()))...)
		check(os.WriteFile(path, data, 0o755))
		runOne(path, *profPID, *pad, *cpu, *holdOpen, *timeout)
		time.Sleep(300 * time.Millisecond)
	}
}

func runOne(path string, profPID, pad int, cpu string, holdOpen int, timeout time.Duration) {
	pr, pw, err := os.Pipe()
	check(err)
	cmd := exec.Command("taskset", "-c", cpu, path)
	cmd.Env = append(os.Environ(), "LEAK_PAD="+strconv.Itoa(pad))
	cmd.ExtraFiles = []*os.File{pw}
	check(cmd.Start())
	pw.Close()
	ready := make([]byte, 1)
	_, err = pr.Read(ready)
	pr.Close()
	check(err)
	t0 := time.Now()

	// Mark after exec and readiness: only later opens count.
	fan, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK,
		unix.O_RDONLY|unix.O_LARGEFILE)
	check(err)
	defer unix.Close(fan)
	check(unix.FanotifyMark(fan, unix.FAN_MARK_ADD, unix.FAN_OPEN_PERM, unix.AT_FDCWD, path))

	profOpens, otherOpens := 0, 0
	var killedAt time.Duration
	reaped := false
	buf := make([]byte, 4096)
	deadline := t0.Add(timeout)
	for time.Now().Before(deadline) {
		pfd := []unix.PollFd{{Fd: int32(fan), Events: unix.POLLIN}}
		if reaped {
			// Keep answering for a moment so no profiler stays blocked.
			if _, err := unix.Poll(pfd, 200); err != nil && err != unix.EINTR {
				check(err)
			}
			if pfd[0].Revents == 0 {
				break
			}
		} else if _, err := unix.Poll(pfd, 100); err != nil && err != unix.EINTR {
			check(err)
		}
		nr, err := unix.Read(fan, buf)
		if err == unix.EAGAIN {
			continue
		}
		check(err)
		for off := 0; off+int(unsafe.Sizeof(unix.FanotifyEventMetadata{})) <= nr; {
			md := (*unix.FanotifyEventMetadata)(unsafe.Pointer(&buf[off]))
			if md.Pid == int32(profPID) {
				profOpens++
				if profOpens == holdOpen && !reaped {
					// The profiler is blocked in open(): kill and reap now.
					_ = cmd.Process.Signal(syscall.SIGKILL)
					_ = cmd.Wait()
					reaped = true
					killedAt = time.Since(t0)
				}
			} else {
				otherOpens++
			}
			allow(fan, md.Fd)
			unix.Close(int(md.Fd))
			off += int(md.Event_len)
		}
	}
	state := "HELD-KILLED"
	if !reaped {
		state = "NOT-TRIGGERED"
		_ = cmd.Process.Signal(syscall.SIGKILL)
		_ = cmd.Wait()
	}
	fmt.Printf("%s %s pid=%d pad=%d profiler_opens=%d other_opens=%d killed_after=%.1fms\n",
		filepath.Base(path), state, cmd.Process.Pid, pad, profOpens, otherOpens,
		float64(killedAt.Microseconds())/1000)
}

func allow(fan int, fd int32) {
	var b [8]byte
	binary.NativeEndian.PutUint32(b[0:4], uint32(fd))
	binary.NativeEndian.PutUint32(b[4:8], unix.FAN_ALLOW)
	_, err := unix.Write(fan, b[:])
	check(err)
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fanodrv:", err)
		os.Exit(1)
	}
}
