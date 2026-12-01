// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package nodev8 // import "go.opentelemetry.io/ebpf-profiler/interpreter/nodev8"

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

// node22BytecodeSizes returns kBytecodeSizes from libnode.so.127 (Node 22.22.1,
// V8 12.4.254.21): 3 x 203 opcodes.
func node22BytecodeSizes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/node22-kBytecodeSizes.hex")
	require.NoError(t, err)
	sizes, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	require.NoError(t, err)
	require.Len(t, sizes, 609)
	return sizes
}

func dataWithSizes(sizes []byte) *v8Data {
	return &v8Data{bytecodeSizes: sizes, bytecodeCount: uint8(len(sizes) / 3)}
}

// callNoPanic runs fn and turns a panic into a test failure, so every case is
// reported instead of the first panic aborting the test binary.
func callNoPanic(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panic: %v", name, r)
		}
	}()
	fn()
}

func TestReadBytecodeLength(t *testing.T) {
	d := dataWithSizes(node22BytecodeSizes(t))
	require.Equal(t, uint8(203), d.bytecodeCount)

	tests := []struct {
		name string
		code []byte
		want int
	}{
		// Valid opcodes: lengths straight from the real table.
		{"opcode 0x0b, no prefix", []byte{0x0b, 0x00}, int(d.bytecodeSizes[0x0b])},
		{"Wide prefix + valid opcode", []byte{0x00, 0x0b, 0, 0},
			1 + int(d.bytecodeSizes[203+0x0b])},
		{"ExtraWide prefix + valid opcode", []byte{0x01, 0x0b, 0, 0, 0, 0},
			1 + int(d.bytecodeSizes[2*203+0x0b])},
		// Out of range opcodes must be rejected.
		{"opcode 0xff, no prefix", []byte{0xff}, -1},
		{"opcode == count, no prefix", []byte{203}, -1},
		{"Wide prefix + opcode 0xff", []byte{0x00, 0xff}, -1},
		{"ExtraWide prefix + opcode 0xff", []byte{0x01, 0xff}, -1},
		{"DebugBreakExtraWide + opcode == count", []byte{0x03, 203}, -1},
		{"ExtraWide prefix, truncated", []byte{0x01}, -1},
	}
	for _, tc := range tests {
		callNoPanic(t, tc.name, func() {
			got := d.readBytecodeLength(bytes.NewReader(tc.code))
			assert.Equal(t, tc.want, got, tc.name)
		})
	}
}

// TestMapBaselineCodeOffsetToBytecode drives the function that
// symbolizeBaselineCode calls, with a position table that walks over a crafted
// first bytecode.
func TestMapBaselineCodeOffsetToBytecode(t *testing.T) {
	// Two baseline pc entries of 4 bytes each, so a pcDelta of 8 decodes the
	// first two bytecodes.
	posTable := []byte{4, 4, 4}
	newInst := func(sizes []byte) *v8Instance {
		return &v8Instance{d: dataWithSizes(sizes)}
	}
	code := func(bc []byte) *v8Code {
		return &v8Code{sfi: &v8SFI{bytecode: bc}, codePositionTable: posTable}
	}
	sizes := node22BytecodeSizes(t)

	callNoPanic(t, "valid bytecode", func() {
		// Two single byte opcodes with no operands (first table entries of size 1).
		got := newInst(sizes).mapBaselineCodeOffsetToBytecode(code([]byte{0x04, 0x04, 0x04}), 8)
		assert.Equal(t, uint32(2), got)
	})
	callNoPanic(t, "ExtraWide + 0xff (issue 134, real table)", func() {
		got := newInst(sizes).mapBaselineCodeOffsetToBytecode(code([]byte{0x01, 0xff, 0x04}), 8)
		assert.Equal(t, uint32(0), got)
	})
	callNoPanic(t, "zero-size kBytecodeSizes (issue 134)", func() {
		got := newInst([]byte{}).mapBaselineCodeOffsetToBytecode(code([]byte{0x10, 0x04}), 8)
		assert.Equal(t, uint32(0), got)
	})
}

// TestInliningPositionsLoop feeds symbolizeCode an inlining table whose entry
// points back to its own inlining ID. Before the fix the loop never ends and
// appends a frame on every pass.
func TestInliningPositionsLoop(t *testing.T) {
	i := &v8Instance{d: &v8Data{}}
	sfi := &v8SFI{source: unknownSource, funcName: libpf.Intern("f")}

	// codePositionTable: one entry (code pos 0, source pos with inlining ID 1).
	// sourcePosition: script offset bits 1..30, inlining id bits 31..46.
	pos := uint64(1) << 31
	enc := func(v int64) []byte {
		u := uint64(v<<1) ^ uint64(v>>63) // zigzag
		var out []byte
		for {
			b := byte(u & 0x7f)
			u >>= 7
			if u != 0 {
				out = append(out, b|0x80)
				continue
			}
			return append(out, b)
		}
	}
	posTable := append(enc(1), enc(int64(pos))...)

	// InliningPosition[0] = {position: inlining ID 1 again, inlined_function_id: -1}
	inl := make([]byte, 16)
	for b := 0; b < 8; b++ {
		inl[b] = byte(pos >> (8 * b))
	}
	for b := 8; b < 12; b++ {
		inl[b] = 0xff
	}
	code := &v8Code{
		codeDeltaToPosition: make(map[uint32]sourcePosition),
		sfi:                 sfi,
		codePositionTable:   posTable,
		inliningPositions:   inl,
	}

	done := make(chan error, 1)
	var frames libpf.Frames
	go func() { done <- i.symbolizeCode(code, 0, false, &frames) }()
	select {
	case err := <-done:
		assert.Error(t, err)
	case <-time.After(300 * time.Millisecond):
		// The goroutine cannot be stopped and keeps allocating; end the binary.
		panic("symbolizeCode did not return within 300ms: inlining loop does not terminate")
	}
}
