// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Command spawner starts child processes that map libc, to give the uprobe
// probe something to attach to.
//
//	spawner -live N -rate R          start N long-lived `sleep` children at R/s and keep them
//	spawner -churn R -life L -for D  start R short-lived children per second, each living L,
//	                                 for D (exited PIDs)
//	spawner -live N -exec-after D    long-lived children that start as bash and, after D,
//	                                 exec /usr/bin/sleep in the same PID (no fork in between)
//
// Both can be combined. On SIGINT/SIGTERM it kills every child it started and
// exits; children also get SIGKILL via PR_SET_PDEATHSIG if the spawner dies.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func main() {
	live := flag.Int("live", 0, "number of long-lived children")
	rate := flag.Int("rate", 200, "start rate for long-lived children (per second)")
	churn := flag.Int("churn", 0, "short-lived children started per second")
	life := flag.Duration("life", 2*time.Second, "lifetime of short-lived children")
	dur := flag.Duration("for", 0, "how long to keep churning (0 = until signalled)")
	child := flag.String("child", "/usr/bin/sleep", "child binary")
	liveArg := flag.String("live-arg", "3600", "argument for long-lived children")
	execAfter := flag.Duration("exec-after", 0, "long-lived children start as bash and exec sleep after this long")
	flag.Parse()

	// Children in -exec-after mode wait with bash's read builtin on a pipe nobody
	// writes to, so they neither fork nor spin before the exec.
	idleR, idleW, err := os.Pipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, "pipe:", err)
		os.Exit(1)
	}
	defer idleW.Close()

	var mu sync.Mutex
	children := map[int]*exec.Cmd{}
	var started, exited atomic.Int64
	start := func(arg string) {
		c := exec.Command(*child, arg)
		if *execAfter > 0 && arg == *liveArg {
			c = exec.Command("/bin/bash", "-c",
				fmt.Sprintf("read -t %.3f; exec /usr/bin/sleep 3600", execAfter.Seconds()))
			c.Stdin = idleR
		}
		c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		if err := c.Start(); err != nil {
			fmt.Fprintln(os.Stderr, "start:", err)
			return
		}
		started.Add(1)
		mu.Lock()
		children[c.Process.Pid] = c
		mu.Unlock()
		go func() {
			_ = c.Wait()
			exited.Add(1)
			mu.Lock()
			delete(children, c.Process.Pid)
			mu.Unlock()
		}()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	stop := make(chan struct{})
	go func() { <-sig; close(stop) }()

	go func() {
		t := time.NewTicker(5 * time.Second)
		for {
			select {
			case <-t.C:
				mu.Lock()
				n := len(children)
				mu.Unlock()
				fmt.Printf("%s started=%d exited=%d alive=%d\n",
					time.Now().UTC().Format("15:04:05"), started.Load(), exited.Load(), n)
			case <-stop:
				return
			}
		}
	}()

	if *live > 0 {
		iv := time.Second / time.Duration(max(*rate, 1))
		for i := 0; i < *live; i++ {
			select {
			case <-stop:
			default:
				start(*liveArg)
				time.Sleep(iv)
				continue
			}
			break
		}
		fmt.Printf("%s live children started: %d\n", time.Now().UTC().Format("15:04:05"), started.Load())
	}
	if *churn > 0 {
		iv := time.Second / time.Duration(*churn)
		arg := strconv.FormatFloat(life.Seconds(), 'f', 3, 64)
		var end <-chan time.Time
		if *dur > 0 {
			end = time.After(*dur)
		}
		t := time.NewTicker(iv)
	loop:
		for {
			select {
			case <-t.C:
				start(arg)
			case <-end:
				break loop
			case <-stop:
				break loop
			}
		}
		t.Stop()
		fmt.Printf("%s churn done: started=%d\n", time.Now().UTC().Format("15:04:05"), started.Load())
	}
	<-stop
	mu.Lock()
	for _, c := range children {
		_ = c.Process.Kill()
	}
	mu.Unlock()
	time.Sleep(500 * time.Millisecond)
	fmt.Printf("%s spawner exit: started=%d exited=%d\n", time.Now().UTC().Format("15:04:05"), started.Load(), exited.Load())
}
