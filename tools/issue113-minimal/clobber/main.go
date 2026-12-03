// The clobbering task: a Go program that spins for 300 us, then sleeps for
// 1 ms. Every time it parks, the Go runtime calls epoll_pwait, so the
// do_epoll_wait kprobe fires on this CPU, often while target's uprobe unwind
// is preempted.
package main

import "time"

func main() {
	for {
		end := time.Now().Add(300 * time.Microsecond)
		for time.Now().Before(end) {
		}
		time.Sleep(time.Millisecond)
	}
}
