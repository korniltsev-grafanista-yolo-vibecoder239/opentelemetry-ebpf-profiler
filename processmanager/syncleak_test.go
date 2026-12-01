// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"debug/elf"
	"fmt"
	"io/fs"
	"math"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/process"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/times"
)

// leakEbpfHandler mirrors exe_id_to_stack_deltas and per-PID interpreter
// proc data, so a test can see what a real profiler would leave in eBPF.
type leakEbpfHandler struct {
	testEbpfHandler
	mu       sync.Mutex
	nextID   uint16
	exeIDs   map[host.FileID]uint16
	procData map[libpf.PID]int
}

func newLeakEbpfHandler() *leakEbpfHandler {
	return &leakEbpfHandler{
		exeIDs:   map[host.FileID]uint16{},
		procData: map[libpf.PID]int{},
	}
}

func (h *leakEbpfHandler) UpdateExeIDToStackDeltas(fileID host.FileID,
	_ []pmebpf.StackDelta, _ []pmebpf.StackDeltaPageDesc, _ uint64,
) (uint16, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nextID++
	h.exeIDs[fileID] = h.nextID
	return h.nextID, nil
}

func (h *leakEbpfHandler) DeleteExeIDToStackDeltas(fileID host.FileID, _ uint16) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.exeIDs[fileID]; !ok {
		return fmt.Errorf("fileID %v not loaded", fileID)
	}
	delete(h.exeIDs, fileID)
	return nil
}

func (h *leakEbpfHandler) UpdateProcData(_ libpf.InterpreterType, pid libpf.PID,
	_ unsafe.Pointer,
) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.procData[pid]++
	return nil
}

func (h *leakEbpfHandler) DeleteProcData(_ libpf.InterpreterType, pid libpf.PID) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.procData[pid]--
	if h.procData[pid] == 0 {
		delete(h.procData, pid)
	}
	return nil
}

func (h *leakEbpfHandler) loadedExecutables() []host.FileID {
	h.mu.Lock()
	defer h.mu.Unlock()
	ids := make([]host.FileID, 0, len(h.exeIDs))
	for id := range h.exeIDs {
		ids = append(ids, id)
	}
	return ids
}

// fixedSDP returns one basic block for every file, so every executable
// gets an exe_id_to_stack_deltas entry.
type fixedSDP struct{}

func (fixedSDP) GetIntervalDataForFile(*pfelf.Reference) (*sdtypes.IntervalData, error) {
	return &sdtypes.IntervalData{
		NumDeltas: 1,
		Blocks: []*sdtypes.BasicBlock{{
			Start:  0x1000,
			End:    0x2000,
			Deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: sdtypes.UnwindInfoInvalid}},
		}},
	}, nil
}

func (fixedSDP) GetAndResetStatistics() nativeunwind.Statistics {
	return nativeunwind.Statistics{}
}

// countingAttacher matches every mapping and counts per-PID attach/detach.
type countingAttacher struct {
	attached map[libpf.PID]int
	detached map[libpf.PID]int
}

func (a *countingAttacher) Match(process.Process, *process.RawMapping) bool { return true }

func (a *countingAttacher) Attach(pr process.Process, _ *process.RawMapping, _ libpf.FileID,
	_ *pfelf.Reference,
) error {
	a.attached[pr.PID()]++
	return nil
}

func (a *countingAttacher) Detach(pid libpf.PID) { a.detached[pid]++ }

// midReadFailProcess behaves like a process whose /proc/PID/maps read fails
// after the first failAfter mappings were delivered to the callback, as
// happens when the task is reaped between two read() calls.
type midReadFailProcess struct {
	testProcess
	elfPath   string
	failAfter int
	err       error
}

func (p *midReadFailProcess) IterateMappings(cb func(process.RawMapping) bool) (uint32, error) {
	for i, m := range p.mappings {
		if p.err != nil && i == p.failAfter {
			return 0, p.err
		}
		if !cb(m) {
			return 0, process.ErrCallbackStopped
		}
	}
	if p.err != nil && p.failAfter >= len(p.mappings) {
		return 0, p.err
	}
	return 0, nil
}

func (p *midReadFailProcess) OpenMappingFile(*process.RawMapping) (fs.File, error) {
	return os.Open(p.elfPath)
}

func (p *midReadFailProcess) OpenELF(string) (*pfelf.File, error) {
	return pfelf.Open(p.elfPath)
}

func (p *midReadFailProcess) CalculateMappingFileID(m *process.RawMapping) (libpf.FileID, error) {
	// Every inode is a distinct executable.
	return libpf.NewFileID(0x1230000+m.Inode, m.Inode), nil
}

// leakMapping returns an executable file-backed mapping of a distinct executable.
func leakMapping(i int) process.RawMapping {
	return process.RawMapping{
		Vaddr:      0x10000000 + uint64(i)*0x1000000,
		Length:     0x1000,
		Flags:      elf.PF_R | elf.PF_X,
		FileOffset: 0,
		Device:     0x801,
		Inode:      uint64(1000 + i),
		Path:       fmt.Sprintf("/leaktest/exe%d", i),
	}
}

func newLeakTestPM(t *testing.T) (*ProcessManager, *leakEbpfHandler, *countingAttacher) {
	t.Helper()
	// Only the Go loader: the test binary is a Go ELF, so every mapping gets
	// interpreter Data and an attached interpreter instance.
	icfg := interpreterconfig.NoInterpreters()
	icfg.Go = interpreterconfig.AllInterpreters().Go
	ebpf := newLeakEbpfHandler()
	pm, err := New(t.Context(), Config{
		InterpretersConfig:    icfg,
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           ebpf,
		StackDeltaProvider:    fixedSDP{},
		IncludeEnvVars:        libpf.Set[string]{},
	})
	require.NoError(t, err)
	attacher := &countingAttacher{
		attached: map[libpf.PID]int{},
		detached: map[libpf.PID]int{},
	}
	pm.RegisterProbeAttacher(attacher)
	return pm, ebpf, attacher
}

// finishProcess runs everything the profiler does once a process is gone:
// exit handling (CleanupPIDs / SynchronizeProcess error path), the
// ProcessedUntil sweep and a CleanupUnused tick that is past the unload delay.
func finishProcess(t *testing.T, pm *ProcessManager, pid libpf.PID) {
	t.Helper()
	pm.processPIDExit(pid)
	pm.ProcessedUntil(times.KTime(math.MaxInt64))
	require.NoError(t, pm.eim.CleanupUnused(0))
}

func requireNothingLeft(t *testing.T, pm *ProcessManager, ebpf *leakEbpfHandler,
	attacher *countingAttacher, pid libpf.PID,
) {
	t.Helper()
	assert.Empty(t, ebpf.loadedExecutables(),
		"executables still loaded in exe_id_to_stack_deltas after the process is gone")
	pm.mu.RLock()
	_, hasInterp := pm.interpreters[pid]
	_, hasInfo := pm.pidToProcessInfo[pid]
	_, hasProbes := pm.attachedProbes[pid]
	pm.mu.RUnlock()
	assert.False(t, hasInterp, "interpreter instances left for PID")
	assert.False(t, hasInfo, "processInfo left for PID")
	assert.False(t, hasProbes, "attached probes left for PID")
	assert.Empty(t, ebpf.procData, "interpreter proc data left in eBPF")
	if attacher.attached[pid] > 0 {
		assert.Positive(t, attacher.detached[pid], "probe attacher never detached")
	}
}

var midReadErrors = map[string]error{
	"ESRCH":  &os.PathError{Op: "read", Path: "/proc/4242/maps", Err: syscall.ESRCH},
	"ENOENT": &os.PathError{Op: "read", Path: "/proc/4242/maps", Err: syscall.ENOENT},
	"EACCES": &os.PathError{Op: "read", Path: "/proc/4242/maps", Err: syscall.EACCES},
	// systemProcess returns ErrNoMappings when the zombie-leader fallback
	// read of /proc/PID/task/TID/maps fails after delivering mappings.
	"ErrNoMappings": process.ErrNoMappings,
}

// TestSynchronizeProcessMidReadErrorReleasesReferences covers a first
// SynchronizeProcess whose maps read fails after some mappings were handed
// to the callback.
func TestSynchronizeProcessMidReadErrorReleasesReferences(t *testing.T) {
	elfPath, err := os.Executable()
	require.NoError(t, err)

	for name, readErr := range midReadErrors {
		t.Run(name, func(t *testing.T) {
			pm, ebpf, attacher := newLeakTestPM(t)
			pid := libpf.PID(4242)
			pr := &midReadFailProcess{
				testProcess: testProcess{pid: pid, mappings: []process.RawMapping{
					leakMapping(0), leakMapping(1), leakMapping(2),
				}},
				elfPath:   elfPath,
				failAfter: 2,
				err:       readErr,
			}
			pm.SynchronizeProcess(pr)
			// Two executables were opened and referenced before the error.
			require.Equal(t, 2, attacher.attached[pid])
			// The abandoned pass must not have inserted mapping prefixes:
			// only the dummy prefix of getOrCreateProcessInfo.
			for _, u := range ebpf.pidPageMappingInfoUpdates {
				assert.Equal(t, dummyPrefix, u.prefix,
					"pid_page_to_mapping_info entry inserted by an abandoned pass")
			}

			finishProcess(t, pm, pid)
			requireNothingLeft(t, pm, ebpf, attacher, pid)
		})
	}
}

// TestSynchronizeProcessMidReadErrorAfterGoodSync covers a resync of a known
// process (old mappings published) that sees new mappings and then fails.
func TestSynchronizeProcessMidReadErrorAfterGoodSync(t *testing.T) {
	elfPath, err := os.Executable()
	require.NoError(t, err)

	for name, readErr := range midReadErrors {
		t.Run(name, func(t *testing.T) {
			pm, ebpf, attacher := newLeakTestPM(t)
			pid := libpf.PID(4243)
			pr := &midReadFailProcess{
				testProcess: testProcess{pid: pid, mappings: []process.RawMapping{
					leakMapping(0),
				}},
				elfPath: elfPath,
			}
			pm.SynchronizeProcess(pr)
			require.Len(t, ebpf.loadedExecutables(), 1)

			// dlopen of two more libraries, then the read fails.
			pr.mappings = []process.RawMapping{leakMapping(0), leakMapping(1), leakMapping(2)}
			pr.failAfter = 2
			pr.err = readErr
			pm.SynchronizeProcess(pr)

			finishProcess(t, pm, pid)
			requireNothingLeft(t, pm, ebpf, attacher, pid)
		})
	}
}

// TestSynchronizeProcessAliveErrorThenGoodSync covers the paths that keep the
// PID (EACCES, ErrNoMappings): a later successful sync must not double count
// the mappings the failed pass already referenced.
func TestSynchronizeProcessAliveErrorThenGoodSync(t *testing.T) {
	elfPath, err := os.Executable()
	require.NoError(t, err)

	for _, name := range []string{"EACCES", "ErrNoMappings"} {
		t.Run(name, func(t *testing.T) {
			pm, ebpf, attacher := newLeakTestPM(t)
			pid := libpf.PID(4244)
			pr := &midReadFailProcess{
				testProcess: testProcess{pid: pid, mappings: []process.RawMapping{
					leakMapping(0), leakMapping(1), leakMapping(2),
				}},
				elfPath:   elfPath,
				failAfter: 2,
				err:       midReadErrors[name],
			}
			pm.SynchronizeProcess(pr)

			pr.err = nil
			pm.SynchronizeProcess(pr)
			require.Len(t, ebpf.loadedExecutables(), 3)

			finishProcess(t, pm, pid)
			requireNothingLeft(t, pm, ebpf, attacher, pid)
		})
	}
}

// TestSynchronizeProcessNoErrorControl is the control: the same process
// without a read error releases everything.
func TestSynchronizeProcessNoErrorControl(t *testing.T) {
	elfPath, err := os.Executable()
	require.NoError(t, err)

	pm, ebpf, attacher := newLeakTestPM(t)
	pid := libpf.PID(4245)
	pr := &midReadFailProcess{
		testProcess: testProcess{pid: pid, mappings: []process.RawMapping{
			leakMapping(0), leakMapping(1), leakMapping(2),
		}},
		elfPath: elfPath,
	}
	pm.SynchronizeProcess(pr)
	require.Len(t, ebpf.loadedExecutables(), 3)
	require.Equal(t, 3, attacher.attached[pid])

	finishProcess(t, pm, pid)
	requireNothingLeft(t, pm, ebpf, attacher, pid)
}

var _ interpreter.EbpfHandler = (*leakEbpfHandler)(nil)
