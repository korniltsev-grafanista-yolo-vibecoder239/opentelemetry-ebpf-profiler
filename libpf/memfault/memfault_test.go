// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package memfault

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mapTruncated returns a shared mapping of a two page file that has been
// truncated to zero bytes after mapping it, so reading it raises SIGBUS.
func mapTruncated(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "f")
	pageSize := os.Getpagesize()
	require.NoError(t, os.WriteFile(path, make([]byte, 2*pageSize), 0o600))
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	data, err := syscall.Mmap(int(f.Fd()), 0, 2*pageSize, syscall.PROT_READ, syscall.MAP_SHARED)
	require.NoError(t, err)
	t.Cleanup(func() { _ = syscall.Munmap(data) })
	require.NoError(t, os.Truncate(path, 0))
	return data
}

func TestCopy(t *testing.T) {
	data := mapTruncated(t)
	buf := make([]byte, 16)
	n, err := Copy(buf, data)
	require.ErrorIs(t, err, ErrFault)
	assert.Equal(t, 0, n)

	// The goroutine setting is restored, and copies of good memory work.
	n, err = Copy(buf, []byte("hello"))
	require.NoError(t, err)
	assert.Equal(t, 5, n)
}

func TestDo(t *testing.T) {
	data := mapTruncated(t)
	var sum byte
	err := Do(func() {
		for _, b := range data {
			sum += b
		}
	})
	require.ErrorIs(t, err, ErrFault)

	// Panics that are not memory faults on mapped data are propagated.
	assert.PanicsWithValue(t, "boom", func() {
		_ = Do(func() { panic("boom") })
	})
	assert.Panics(t, func() {
		var p *struct{ a, b int }
		_ = Do(func() { benchSink += p.b })
	})
}

var benchSink int

func BenchmarkCopy64(b *testing.B) {
	src, dst := make([]byte, 64), make([]byte, 64)
	b.Run("builtin", func(b *testing.B) {
		for b.Loop() {
			benchSink += copy(dst, src)
		}
	})
	b.Run("memfault", func(b *testing.B) {
		for b.Loop() {
			n, _ := Copy(dst, src)
			benchSink += n
		}
	})
}
