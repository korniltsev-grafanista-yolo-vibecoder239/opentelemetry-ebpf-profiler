// burngo burns about 50% CPU inside pprof.Do with the label issue115=<name> for
// -burn, then execs -exec (if set) with the remaining arguments.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"runtime/pprof"
	"syscall"
	"time"
)

// variant is set with -ldflags "-X main.variant=..." so that two builds differ.
var variant = "default"

var sink uint64

//go:noinline
func burnLeaf(d time.Duration) {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		for i := uint64(0); i < 1000; i++ {
			sink += i * i
		}
	}
}

func main() {
	name := flag.String("name", variant, "label value")
	burn := flag.Duration("burn", 4*time.Second, "how long to burn")
	next := flag.String("exec", "", "binary to exec afterwards")
	flag.Parse()
	pprof.Do(context.Background(), pprof.Labels("issue115", *name), func(context.Context) {
		end := time.Now().Add(*burn)
		for time.Now().Before(end) {
			burnLeaf(10 * time.Millisecond)
			time.Sleep(10 * time.Millisecond)
		}
	})
	if *next != "" {
		args := append([]string{*next}, flag.Args()...)
		fmt.Fprintf(os.Stderr, "EXEC %d %d\n", os.Getpid(), time.Now().UnixNano())
		if err := syscall.Exec(*next, args, os.Environ()); err != nil {
			panic(err)
		}
	}
}
