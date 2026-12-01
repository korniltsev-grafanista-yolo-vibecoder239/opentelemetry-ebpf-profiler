// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// fileid prints the 64-bit host FileID the profiler uses as the
// interpreter_offsets key for each file given on the command line (or one
// path per line on stdin), followed by the path.
package main

import (
	"bufio"
	"fmt"
	"os"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/libpf"
)

func main() {
	paths := os.Args[1:]
	if len(paths) == 0 {
		s := bufio.NewScanner(os.Stdin)
		for s.Scan() {
			paths = append(paths, s.Text())
		}
	}
	for _, p := range paths {
		id, err := libpf.FileIDFromExecutableFile(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", p, err)
			continue
		}
		fmt.Printf("%016x %s\n", uint64(host.FileIDFromLibpf(id)), p)
	}
}
