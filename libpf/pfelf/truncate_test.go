// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package pfelf

import (
	"debug/elf"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The ELF files the profiler opens are memory mapped with MAP_SHARED. Any
// local user that can write such a file (their own binary or shared library)
// can shrink it while the profiler holds the mapping. Touching a page past the
// new end of file raises SIGBUS, which the Go runtime turns into an
// unrecoverable "fatal error: fault" unless the access is guarded. The tests
// below run the faulting part in a child process so that a crash is reported
// as a test failure instead of killing the test binary.

const truncateChildEnv = "PFELF_TRUNCATE_CHILD"

// runTruncateChild re-executes the test binary to run only the calling test
// with truncateChildEnv set, and fails if the child crashed.
func runTruncateChild(t *testing.T) bool {
	t.Helper()
	if os.Getenv(truncateChildEnv) == t.Name() {
		return false
	}
	parts := strings.Split(t.Name(), "/")
	for i := range parts {
		parts[i] = "^" + regexp.QuoteMeta(parts[i]) + "$"
	}
	cmd := exec.Command(os.Args[0], "-test.run="+strings.Join(parts, "/"), "-test.v")
	cmd.Env = append(os.Environ(), truncateChildEnv+"="+t.Name())
	out, err := cmd.CombinedOutput()
	if strings.Contains(string(out), "fatal error: fault") || err != nil {
		t.Fatalf("child process crashed (%v):\n%s", err, firstLines(string(out), 30))
	}
	return true
}

func firstLines(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

// copyFile copies src to a new file in dir and returns its path.
func copyFile(t *testing.T, src, dir string) string {
	t.Helper()
	in, err := os.Open(src)
	require.NoError(t, err)
	defer in.Close()
	dst := filepath.Join(dir, filepath.Base(src))
	out, err := os.Create(dst)
	require.NoError(t, err)
	_, err = io.Copy(out, in)
	require.NoError(t, err)
	require.NoError(t, out.Close())
	return dst
}

func touch(b []byte) (sum byte) {
	for _, v := range b {
		sum += v
	}
	return sum
}

// TestReadAfterTruncate opens an ELF file, shrinks it to zero bytes, and then
// reads segment data through the File. This is what happens when a user
// truncates or rewrites (cp, dd) a binary or library that the profiler is
// parsing or keeps open.
func TestReadAfterTruncate(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)

	cases := map[string]struct {
		file string
		read func(t *testing.T, ef *File)
	}{
		"ReadAt": {
			file: exe,
			read: func(t *testing.T, ef *File) {
				buf := make([]byte, 64)
				_, err := ef.ReadAt(buf, int64(ef.Entry))
				t.Logf("ReadAt after truncate: %v", err)
			},
		},
		"VirtualMemory": {
			file: exe,
			read: func(t *testing.T, ef *File) {
				data, err := ef.VirtualMemory(int64(ef.Entry), 128, 128)
				if err == nil {
					t.Logf("VirtualMemory after truncate: sum %d", touch(data))
				} else {
					t.Logf("VirtualMemory after truncate: %v", err)
				}
			},
		},
		// Same path as the race hunt crash: DynString reads the dynamic
		// string table through File.ReadAt and the mapping.
		"DynString": {
			file: "/usr/lib/x86_64-linux-gnu/libc.so.6",
			read: func(t *testing.T, ef *File) {
				s, err := ef.DynString(elf.DT_SONAME)
				t.Logf("DynString after truncate: %q %v", s, err)
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := os.Stat(tc.file); err != nil {
				t.Skipf("%s not available: %v", tc.file, err)
			}
			if runTruncateChild(t) {
				return
			}
			path := copyFile(t, tc.file, t.TempDir())
			ef, err := Open(path)
			require.NoError(t, err)
			defer ef.Close()
			require.NoError(t, os.Truncate(path, 0))
			tc.read(t, ef)
		})
	}
}
