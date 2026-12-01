// gospin burns CPU in a few named Go functions for -spin, then sleeps for
// -sleep. It is the Go workload of the gopclntab SIGBUS reproducer.
package main

import (
	"flag"
	"time"
)

var sink uint64

//go:noinline
func gopclntabSpinInner(n uint64) uint64 {
	for i := uint64(0); i < n; i++ {
		sink += i * 2654435761
	}
	return sink
}

//go:noinline
func gopclntabSpin(d time.Duration) {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		gopclntabSpinInner(100000)
	}
}

func main() {
	spin := flag.Duration("spin", 60*time.Second, "how long to burn CPU")
	sleep := flag.Duration("sleep", 0, "how long to sleep afterwards")
	flag.Parse()
	gopclntabSpin(*spin)
	time.Sleep(*sleep)
}
