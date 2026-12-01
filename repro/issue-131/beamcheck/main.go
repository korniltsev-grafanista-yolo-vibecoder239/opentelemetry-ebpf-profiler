// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// beamcheck runs the BEAM interpreter loader on an ELF file, the same way the
// process manager does for a mapping, without a recover. It only reads the
// file and never executes it.
//
// Usage: beamcheck <path ending in beam.smp>...
package main

import (
	"fmt"
	"os"

	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/interpreter/beam"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: beamcheck <beam.smp>...")
		os.Exit(2)
	}
	loader := beam.GetLoader(beam.Config{})
	for _, path := range os.Args[1:] {
		ref := pfelf.NewReferenceWithOpenFunc(path, nil, func() (*pfelf.File, error) {
			return pfelf.Open(path)
		})
		info := interpreter.NewLoaderInfo(0, ref, nil)
		data, err := loader.Load(nil, info)
		fmt.Printf("%s: data=%v err=%v\n", path, data, err)
		ref.Close()
	}
}
