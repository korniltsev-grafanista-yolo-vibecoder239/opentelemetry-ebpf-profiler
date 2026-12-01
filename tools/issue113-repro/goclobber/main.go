// goclobber is the "other task" of the issue 113 reproducer: a Go process
// that keeps going on and off CPU. Its goroutine carries pprof labels, so a
// probe unwind of this process fills golang_label_end in the shared per-CPU
// record. Pin it to the same CPU as heapusdt so it is the task that runs when
// a heapusdt thread is preempted.
package main

import (
	"context"
	"flag"
	"runtime/pprof"
	"time"
)

var sink uint64

func spin(d time.Duration) {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		for i := 0; i < 64; i++ {
			sink += uint64(i)
		}
	}
}

func main() {
	spinFor := flag.Duration("spin", 300*time.Microsecond, "busy time per iteration")
	sleepFor := flag.Duration("sleep", time.Millisecond, "off-CPU time per iteration")
	runFor := flag.Duration("for", 0, "stop after this long (0 = forever)")
	flag.Parse()

	var deadline time.Time
	if *runFor > 0 {
		deadline = time.Now().Add(*runFor)
	}
	pprof.Do(context.Background(), pprof.Labels("issue", "113", "role", "clobber"),
		func(context.Context) {
			for deadline.IsZero() || time.Now().Before(deadline) {
				spin(*spinFor)
				time.Sleep(*sleepFor)
			}
		})
}
