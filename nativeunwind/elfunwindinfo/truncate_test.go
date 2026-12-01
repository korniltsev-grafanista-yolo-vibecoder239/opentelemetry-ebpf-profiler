// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package elfunwindinfo

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
)

// The profiler memory maps the ELF files it parses (MAP_SHARED), and the Go
// interpreter keeps the .gopclntab mapping of the first file seen for a
// FileID for as long as any process uses that FileID. Shrinking the file
// (truncate, or cp/dd over it once nothing executes it) makes any later
// access to the mapping raise SIGBUS, which kills the Go runtime with
// "fatal error: fault". The faulting part runs in a child process so that a
// crash shows up as a test failure.

const truncateChildEnv = "ELFUNWINDINFO_TRUNCATE_CHILD"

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
		lines := strings.SplitN(string(out), "\n", 31)
		t.Fatalf("child process crashed (%v):\n%s", err,
			strings.Join(lines[:min(len(lines), 30)], "\n"))
	}
	t.Logf("child output:\n%s", out)
	return true
}

func copyToTemp(t *testing.T, src string) string {
	t.Helper()
	in, err := os.Open(src)
	require.NoError(t, err)
	defer in.Close()
	dst := filepath.Join(t.TempDir(), filepath.Base(src))
	out, err := os.Create(dst)
	require.NoError(t, err)
	_, err = io.Copy(out, in)
	require.NoError(t, err)
	require.NoError(t, out.Close())
	return dst
}

// TestGopclntabSymbolizeAfterTruncate mirrors the race hunt crash in
// goInstance.Symbolize: the pclntab outlives the pfelf.File, the file is
// truncated, and a Go frame of another process with the same FileID is
// symbolized.
func TestGopclntabSymbolizeAfterTruncate(t *testing.T) {
	if runTruncateChild(t) {
		return
	}
	exe, err := os.Executable()
	require.NoError(t, err)
	path := copyToTemp(t, exe)

	ef, err := pfelf.Open(path)
	require.NoError(t, err)
	g, err := NewGopclntab(ef)
	require.NoError(t, err)
	require.NoError(t, ef.Close())
	defer g.Close()

	sym, err := g.LookupSymbol("runtime.main")
	require.NoError(t, err)
	pc := uintptr(sym.Address) + 1
	file, line, fn := g.Symbolize(pc)
	require.Equal(t, "runtime.main", fn.String())
	t.Logf("before truncate: %s %s:%d", fn, file, line)

	require.NoError(t, os.Truncate(path, 0))
	file, line, fn = g.Symbolize(pc)
	t.Logf("after truncate: %q %q:%d", fn, file, line)
	require.Equal(t, libpf.NullString, fn)
	_, _, fn = g.Symbolize(pc)
	require.Equal(t, libpf.NullString, fn)
}

// TestParseAfterTruncate shrinks the file after pfelf.Open (which creates
// the mapping) and before the parsing that newFrameMapping does for a new
// FileID: Go pclntab loading and stack delta extraction. The second race hunt
// crash was in ExtractELF -> isLibGenericRegsAllowed -> DynString.
func TestParseAfterTruncate(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	cases := map[string]struct {
		file    string
		parse   func(ef *pfelf.File) error
		wantErr bool
	}{
		"NewGopclntab": {
			file:    exe,
			wantErr: true,
			parse: func(ef *pfelf.File) error {
				g, err := NewGopclntab(ef)
				if err == nil {
					g.Close()
				}
				return err
			},
		},
		"ExtractELF/go": {
			file:    exe,
			parse:   extractOpened,
			wantErr: true,
		},
		// Without a fault this ends with empty stack deltas and no error,
		// as for any unreadable .eh_frame. Only the crash matters here.
		"ExtractELF/libc": {
			file:  "/usr/lib/x86_64-linux-gnu/libc.so.6",
			parse: extractOpened,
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
			path := copyToTemp(t, tc.file)
			ef, err := pfelf.Open(path)
			require.NoError(t, err)
			defer ef.Close()
			// Load the section headers as the loaders do before reading data.
			require.NoError(t, ef.LoadSections())
			require.NoError(t, os.Truncate(path, 0))
			err = tc.parse(ef)
			t.Logf("parse after truncate: %v", err)
			if tc.wantErr {
				require.Error(t, err)
			}
		})
	}
}

func extractOpened(ef *pfelf.File) error {
	ref := pfelf.NewReferenceWithOpenFunc("/nonexistent/x", os.DirFS("/"), func() (*pfelf.File, error) {
		return ef, nil
	})
	_, err := ExtractELF(ref)
	return err
}
