// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

// Reproducer for the second source of "Failed to delete mappings for PID N:
// batch delete: key does not exist": processNewMapping stops at the first
// pid_page_to_mapping_info insert that fails (map full, unencodable bias, ...),
// but SynchronizeProcess still records the mapping as synchronized. The missing
// prefixes are never retried while the mapping lives (later syncs see an
// unchanged mapping), and when the mapping goes away the delete of the
// never-inserted keys fails.

import (
	"debug/elf"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	"go.opentelemetry.io/ebpf-profiler/process"
)

type cappedKey struct {
	pid    libpf.PID
	prefix lpm.Prefix
}

// cappedLPM models pid_page_to_mapping_info with a capacity: inserts of new keys
// fail with ENOSPC once it is full, like the kernel LPM trie at max_entries.
type cappedLPM struct {
	testEbpfHandler
	capacity   int
	m          map[cappedKey]uint64
	deleteErrs []error
}

func (h *cappedLPM) UpdatePidPageMappingInfo(pid libpf.PID, prefix lpm.Prefix,
	fileID, _ uint64,
) error {
	k := cappedKey{pid, prefix}
	if _, ok := h.m[k]; !ok && len(h.m) >= h.capacity {
		return fmt.Errorf("update: %w", syscall.ENOSPC)
	}
	h.m[k] = fileID
	return nil
}

func (h *cappedLPM) DeletePidPageMappingInfo(pid libpf.PID, prefixes []lpm.Prefix) (uint64,
	error,
) {
	var deleted uint64
	var errs error
	for _, p := range prefixes {
		k := cappedKey{pid, p}
		if _, ok := h.m[k]; !ok {
			errs = errors.Join(errs, fmt.Errorf("batch delete: %w", cebpf.ErrKeyNotExist))
			continue
		}
		delete(h.m, k)
		deleted++
	}
	if errs != nil {
		h.deleteErrs = append(h.deleteErrs, errs)
	}
	return deleted, errs
}

func (h *cappedLPM) covered(pid libpf.PID, prefixes []lpm.Prefix) int {
	n := 0
	for _, p := range prefixes {
		if _, ok := h.m[cappedKey{pid, p}]; ok {
			n++
		}
	}
	return n
}

// diskProcess is a fake process whose file-backed mappings are real files.
type diskProcess struct {
	testProcess
}

func (dp *diskProcess) OpenMappingFile(m *process.RawMapping) (fs.File, error) {
	return os.Open(m.Path)
}

func (dp *diskProcess) CalculateMappingFileID(m *process.RawMapping) (libpf.FileID, error) {
	return libpf.FileIDFromExecutableFile(m.Path)
}

func (dp *diskProcess) GetMappingFileLastModified(m *process.RawMapping) int64 {
	st, err := os.Stat(m.Path)
	if err != nil {
		return 0
	}
	return st.ModTime().UnixNano()
}

// firstExecMapping returns a RawMapping of the first executable PT_LOAD of path
// at vaddr.
func firstExecMapping(t *testing.T, path string, vaddr uint64) process.RawMapping {
	t.Helper()
	ef, err := elf.Open(path)
	require.NoError(t, err)
	defer ef.Close()
	var st syscall.Stat_t
	require.NoError(t, syscall.Stat(path, &st))
	for _, p := range ef.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
			continue
		}
		off := p.Off &^ 0xfff
		length := (p.Off + p.Filesz - off + 0xfff) &^ 0xfff
		return process.RawMapping{
			Vaddr:      vaddr,
			Length:     length,
			Flags:      elf.PF_R | elf.PF_X,
			FileOffset: off,
			Device:     st.Dev,
			Inode:      st.Ino,
			Path:       path,
		}
	}
	t.Fatalf("no executable PT_LOAD in %s", path)
	return process.RawMapping{}
}

func TestNativeLPMInsertFailureIsRetriedAndNotDeletedTwice(t *testing.T) {
	lib := ""
	for _, p := range []string{
		"/usr/lib/x86_64-linux-gnu/libz.so.1",
		"/lib/x86_64-linux-gnu/libz.so.1",
		"/usr/lib/aarch64-linux-gnu/libz.so.1",
	} {
		if _, err := os.Stat(p); err == nil {
			lib = p
			break
		}
	}
	if lib == "" {
		t.Skip("libz.so.1 not found")
	}

	const pid = libpf.PID(5151)
	// Start one page past a 64 KiB boundary so the mapping needs several prefixes.
	m := firstExecMapping(t, lib, 0x7f3000001000)
	prefixes, err := lpm.CalculatePrefixList(m.Vaddr, m.Vaddr+m.Length)
	require.NoError(t, err)
	require.Greater(t, len(prefixes), 2)

	// Room for the dummy entry and two prefixes: the map is "full" during sync 1.
	model := &cappedLPM{capacity: 3, m: make(map[cappedKey]uint64)}
	pm, err := New(t.Context(), Config{
		InterpretersConfig:    interpreterconfig.NoInterpreters(),
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           model,
		StackDeltaProvider:    elfunwindinfo.NewStackDeltaProvider(),
		IncludeEnvVars:        libpf.Set[string]{},
	})
	require.NoError(t, err)
	pr := &diskProcess{testProcess{pid: pid, exe: libpf.Intern("/usr/bin/true"),
		mappings: []process.RawMapping{m}}}

	pm.SynchronizeProcess(pr)
	n1 := model.covered(pid, prefixes)
	t.Logf("sync 1 (map full): %d of %d prefixes of %s inserted", n1, len(prefixes), lib)
	require.Less(t, n1, len(prefixes))

	// Space is available again; eBPF requests a resync because PCs in the
	// uncovered part have no pid_page_to_mapping_info entry.
	model.capacity = 1 << 20
	pm.SynchronizeProcess(pr)
	n2 := model.covered(pid, prefixes)
	t.Logf("sync 2 (space available, mapping unchanged): %d of %d prefixes inserted",
		n2, len(prefixes))
	assert.Equal(t, len(prefixes), n2, "missing prefixes are never retried")

	// The mapping goes away (process exit).
	pm.processPIDExit(pid)
	t.Logf("exit: delete errors %v, entries left %d", model.deleteErrs, len(model.m))
	assert.Empty(t, model.deleteErrs, "delete of never-inserted keys")
	assert.Empty(t, model.m)
}
