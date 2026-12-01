// gospin burns CPU in a few named Go functions for -spin, then sleeps for
// -sleep. It is the Go workload of the gopclntab SIGBUS reproducer. On
// SIGUSR1 it switches to burning CPU in gopclntabSpinPhase2, whose frames the
// profiler has not symbolized yet, so the next samples need a pclntab lookup.
package main

import (
	"flag"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	sink   uint64
	phase2 atomic.Bool
)

//go:noinline
func gopclntabSpinInner(n uint64) uint64 {
	for i := uint64(0); i < n; i++ {
		sink += i * 2654435761
	}
	return sink
}

//go:noinline
func gopclntabSpinPhase2(n uint64) uint64 {
	for i := uint64(0); i < n; i++ {
		sink ^= i * 40503
	}
	return sink
}

//go:noinline
func gopclntabSpin(d time.Duration) {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if phase2.Load() {
			gopclntabSpinPhase2(100000)
		} else {
			gopclntabSpinInner(100000)
		}
	}
}

func main() {
	spin := flag.Duration("spin", 60*time.Second, "how long to burn CPU")
	sleep := flag.Duration("sleep", 0, "how long to sleep afterwards")
	flag.Parse()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)
	go func() {
		<-ch
		phase2.Store(true)
	}()
	gopclntabSpin(*spin)
	time.Sleep(*sleep)
}
