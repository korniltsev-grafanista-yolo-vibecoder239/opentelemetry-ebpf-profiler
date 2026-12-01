// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// interpcount runs every interpreter loader of the profiler on files copied
// out of container images and reports which of them take an entry in the
// interpreter_offsets eBPF map, the same way ExecutableInfoManager does when a
// process maps the file.
//
// Input on stdin, one file per line: "<image> <root> <path-in-image>", where
// <root>/<path-in-image> is the local copy. Output: one TSV line per file with
// image, path, 64-bit FileID, loader program index (or "-"), and the load
// error if any. Files that are not ELF are skipped.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	"go.opentelemetry.io/ebpf-profiler/util"

	"unsafe"
)

// recorder records interpreter_offsets updates and ignores everything else.
type recorder struct {
	progs []uint16
}

func (r *recorder) UpdateInterpreterOffsets(prog uint16, _ host.FileID, _ []util.Range) error {
	r.progs = append(r.progs, prog)
	return nil
}

func (r *recorder) UpdateProcData(libpf.InterpreterType, libpf.PID, unsafe.Pointer) error {
	return nil
}

func (r *recorder) DeleteProcData(libpf.InterpreterType, libpf.PID) error { return nil }

func (r *recorder) UpdatePidInterpreterMapping(libpf.PID, lpm.Prefix, uint8, host.FileID,
	uint64) error {
	return nil
}

func (r *recorder) DeletePidInterpreterMapping(libpf.PID, lpm.Prefix) error { return nil }

var progNames = map[uint16]string{}

func main() {
	cfg := interpreterconfig.AllInterpreters()
	loaders := cfg.Loaders()
	for _, l := range loaders {
		for _, res := range l.Resources() {
			if res.ProgName != "" {
				progNames[uint16(res.ProgID)] = res.ProgName
			}
		}
	}
	sdp := elfunwindinfo.NewStackDeltaProvider()

	s := bufio.NewScanner(os.Stdin)
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) != 3 {
			continue
		}
		image, root, path := f[0], f[1], f[2]
		local := root + path
		id, err := libpf.FileIDFromExecutableFile(local)
		if err != nil {
			continue
		}
		fsys := os.DirFS(root)
		ref := pfelf.NewReference(path, fsys)
		if _, err := ref.GetELF(); err != nil {
			ref.Close()
			continue
		}
		fileID := host.FileIDFromLibpf(id)
		intervals, err := sdp.GetIntervalDataForFile(ref)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s %s: stack deltas: %v\n", image, path, err)
			ref.Close()
			continue
		}
		info := interpreter.NewLoaderInfo(fileID, ref, intervals)
		rec := &recorder{}
		var errs []string
		for _, l := range loaders {
			if _, err := l.Load(rec, info); err != nil {
				errs = append(errs, err.Error())
			}
		}
		ref.Close()
		prog := "-"
		if len(rec.progs) > 0 {
			names := make([]string, 0, len(rec.progs))
			for _, p := range rec.progs {
				names = append(names, progNames[p])
			}
			prog = strings.Join(names, ",")
		}
		fmt.Printf("%s\t%s\t%016x\t%s\t%s\n", image, path, uint64(fileID), prog,
			strings.Join(errs, "; "))
	}
}
