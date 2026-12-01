// Command addcleanup-minimal reproduces, without BPF or root, the lifetime
// bug in cilium/ebpf internal/sys.FD (v0.20.0 .. v0.22.0 and main as of
// 2026-12): Disown calls cleanup.Stop() after its last use of fd, so the FD
// can become unreachable while Stop runs. If a GC cycle completes in that
// window, Stop finds the cleanup already queued and does nothing; the caller
// then closes the raw fd and the queued cleanup closes the same number again.
//
// The FDs here are fake (no syscalls). The cleanup only counts how often it
// runs for an FD that was already disowned. -fix adds runtime.KeepAlive(fd)
// after Stop, which is what the runtime.Cleanup.Stop documentation requires.
package main

import (
	"flag"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

type state struct{ disowned atomic.Bool }

type FD struct {
	raw     int
	cleanup runtime.Cleanup
	st      *state
}

type arg struct {
	raw int
	st  *state
}

var stale, cleanups atomic.Int64

func newFD(raw int) *FD {
	st := &state{}
	fd := &FD{raw: raw, st: st}
	fd.cleanup = runtime.AddCleanup(fd, func(a arg) {
		cleanups.Add(1)
		if a.st.disowned.Load() {
			stale.Add(1) // in cilium: unix.Close(a.raw) on a number already closed
		}
	}, arg{raw, st})
	return fd
}

// Disown has the same shape as cilium/ebpf v0.22.0 internal/sys.(*FD).Disown.
//
//go:noinline
func (fd *FD) Disown() int {
	value := fd.raw
	fd.raw = -1
	fd.st.disowned.Store(true)

	fd.cleanup.Stop()
	return value
}

//go:noinline
func (fd *FD) DisownFixed() int {
	value := fd.raw
	fd.raw = -1
	fd.st.disowned.Store(true)

	fd.cleanup.Stop()
	runtime.KeepAlive(fd)
	return value
}

// Close mirrors sys.(*FD).Close: unix.Close(fd.Disown()).
//
//go:noinline
func closeFD(fd *FD, fix bool) int {
	if fix {
		return fd.DisownFixed()
	}
	return fd.Disown()
}

func main() {
	fix := flag.Bool("fix", false, "keep fd alive across cleanup.Stop()")
	dur := flag.Duration("d", 10*time.Second, "duration")
	workers := flag.Int("w", 4, "closer goroutines")
	flag.Parse()

	deadline := time.Now().Add(*dur)
	var wg sync.WaitGroup
	var closes atomic.Int64
	for w := range *workers {
		wg.Go(func() {
			n := 0
			for time.Now().Before(deadline) {
				// Like ebpf.NewProgramFromID(id) ... prog.Close(): the only
				// reference to the FD is the one passed into Close.
				closeFD(newFD(w<<20|n&0xfffff), *fix)
				n++
				closes.Add(1)
			}
		})
	}
	wg.Go(func() {
		for time.Now().Before(deadline) {
			runtime.GC()
		}
	})
	wg.Wait()
	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	fmt.Printf("fix=%v closes=%d cleanups_run=%d stale_cleanups_after_disown=%d\n",
		*fix, closes.Load(), cleanups.Load(), stale.Load())
}
