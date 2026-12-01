// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package memfault turns memory faults on file backed mappings into errors.
//
// The profiler memory maps ELF files that other users can modify. When such a
// file shrinks (truncate, or cp/dd rewriting it in place), touching a mapped
// page past the new end of file raises SIGBUS. By default the Go runtime
// treats this as an unrecoverable "fatal error: fault". With
// debug.SetPanicOnFault enabled, the fault becomes a panic in the faulting
// goroutine instead, which this package recovers and converts to ErrFault.
//
// Every read of mapped file data must happen inside Copy, Do, or a function
// that defers Recover after calling Enable.
package memfault // import "go.opentelemetry.io/ebpf-profiler/libpf/memfault"

import (
	"errors"
	"fmt"
	"runtime/debug"
)

// ErrFault is returned when a guarded access faulted.
var ErrFault = errors.New("memory fault accessing mapped file (file changed or truncated?)")

// addrError is implemented by the runtime.Error panics raised for faults
// while SetPanicOnFault is enabled.
type addrError interface {
	error
	Addr() uintptr
}

// Enable enables panics on memory faults for the calling goroutine and
// returns the previous setting, which must be passed to Recover.
func Enable() bool {
	return debug.SetPanicOnFault(true)
}

// Recover must be deferred directly (defer memfault.Recover(old, &err)) after
// Enable. It restores the previous setting, and if the goroutine is panicking
// due to a memory fault, stops the panic and stores an ErrFault in *err.
// Other panics are propagated.
func Recover(old bool, err *error) {
	debug.SetPanicOnFault(old)
	if r := recover(); r != nil {
		*err = fromPanic(r)
	}
}

// minFaultAddr is the lowest address treated as a fault on mapped data. With
// SetPanicOnFault enabled, nil pointer dereferences also panic with an
// address; those are bugs and must not be turned into errors.
const minFaultAddr = 0x1000

func fromPanic(r any) error {
	if ae, ok := r.(addrError); ok && ae.Addr() >= minFaultAddr {
		return fmt.Errorf("%w (addr %#x)", ErrFault, ae.Addr())
	}
	panic(r)
}

// Do runs fn with memory faults turned into an ErrFault return value.
func Do(fn func()) (err error) {
	defer Recover(Enable(), &err)
	fn()
	return nil
}

// Copy is like the copy builtin, but returns ErrFault instead of crashing
// when reading src faults.
func Copy(dst, src []byte) (n int, err error) {
	defer Recover(Enable(), &err)
	return copy(dst, src), nil
}
