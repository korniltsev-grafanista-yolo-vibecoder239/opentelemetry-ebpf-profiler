// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager

import (
	"debug/elf"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/process"
	eim "go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager"
	"go.opentelemetry.io/ebpf-profiler/times"
)

type recordingProbeAttacher struct {
	matchedMapping  *process.RawMapping
	attachedMapping *process.RawMapping
	attachedFileID  libpf.FileID
	attachedELFRef  *pfelf.Reference
}

func (a *recordingProbeAttacher) Match(_ process.Process, mapping *process.RawMapping) bool {
	a.matchedMapping = mapping
	return true
}

func (a *recordingProbeAttacher) Attach(_ process.Process, mapping *process.RawMapping,
	fileID libpf.FileID, elfRef *pfelf.Reference,
) error {
	a.attachedMapping = mapping
	a.attachedFileID = fileID
	a.attachedELFRef = elfRef
	return nil
}

func (*recordingProbeAttacher) Detach(libpf.PID) {}

// TestAttachProbesForMappingForwardsMatchedMapping verifies that Attach receives
// the exact mapping accepted by Match. Per-mapping probes need this to resolve
// symbol offsets and attach against the same backing ELF.
func TestAttachProbesForMappingForwardsMatchedMapping(t *testing.T) {
	attacher := &recordingProbeAttacher{}
	pm := &ProcessManager{
		probeAttachers: []ProbeAttacher{attacher},
		attachedProbes: make(map[libpf.PID]map[ProbeAttacher]libpf.Void),
	}
	pr := &testProcess{pid: 123}
	mapping := &process.RawMapping{
		Vaddr:  0x1000,
		Length: 0x2000,
		Path:   "/usr/lib/libc.so.6",
	}

	fileID := libpf.NewFileID(1, 2)
	elfRef := pfelf.NewReference(mapping.Path, pr)
	pm.attachProbesForMapping(pr, mapping, fileID, elfRef)

	require.Same(t, attacher.matchedMapping, attacher.attachedMapping)
	require.Equal(t, fileID, attacher.attachedFileID)
	require.Same(t, elfRef, attacher.attachedELFRef)
	require.Contains(t, pm.attachedProbes[pr.pid], attacher)
}

type syncingProbeAttacher struct {
	recordingProbeAttacher
	calls [][]process.RawMapping
}

func (a *syncingProbeAttacher) SynchronizeMappings(_ libpf.PID, mappings []process.RawMapping) {
	a.calls = append(a.calls, mappings)
}

// TestSynchronizeProcessReportsRemainingMappingsToProbes verifies that probes
// tracking per-mapping state learn about removed mappings: after a mapping
// disappears, SynchronizeMappings receives the mappings that remain.
func TestSynchronizeProcessReportsRemainingMappingsToProbes(t *testing.T) {
	pid := libpf.PID(123)
	mapping := func(vaddr, fileOffset uint64, inode uint64) (process.RawMapping, Mapping) {
		raw := process.RawMapping{
			Vaddr:      vaddr,
			Length:     0x1000,
			Flags:      elf.PF_R | elf.PF_X,
			FileOffset: fileOffset,
			Device:     1,
			Inode:      inode,
			Path:       "/tmp/lib.so",
		}
		return raw, Mapping{
			Vaddr:  libpf.Address(vaddr),
			Length: raw.Length,
			Device: raw.Device,
			Inode:  raw.Inode,
			FrameMapping: libpf.NewFrameMapping(libpf.FrameMappingData{
				File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
					FileID:   libpf.NewFileID(inode, 0),
					FileName: libpf.Intern("lib.so"),
				}),
				Start:      libpf.Address(fileOffset),
				End:        libpf.Address(fileOffset + raw.Length),
				FileOffset: fileOffset,
			}),
		}
	}
	keptRaw, kept := mapping(0x10000, 0x1000, 2)
	_, removed := mapping(0x20000, 0x1000, 3)

	attacher := &syncingProbeAttacher{}
	other := &recordingProbeAttacher{}
	pm := &ProcessManager{
		ebpf:             &testEbpfHandler{},
		eim:              &eim.ExecutableInfoManager{},
		probeAttachers:   []ProbeAttacher{attacher, other},
		attachedProbes:   map[libpf.PID]map[ProbeAttacher]libpf.Void{pid: {attacher: {}, other: {}}},
		pidToProcessInfo: map[libpf.PID]*processInfo{pid: {mappings: []Mapping{kept, removed}}},
		exitEvents:       make(map[libpf.PID]times.KTime),
	}

	// Nothing removed: no call.
	pm.SynchronizeProcess(&testProcess{pid: pid,
		mappings: []process.RawMapping{keptRaw, {Vaddr: 0x20000, Length: 0x1000,
			Flags: elf.PF_R | elf.PF_X, FileOffset: 0x1000, Device: 1, Inode: 3,
			Path: "/tmp/lib.so"}}})
	require.Empty(t, attacher.calls)

	// The second mapping is gone.
	pm.SynchronizeProcess(&testProcess{pid: pid, mappings: []process.RawMapping{keptRaw}})
	require.Len(t, attacher.calls, 1)
	keptRaw.Path = ""
	require.Equal(t, []process.RawMapping{keptRaw}, attacher.calls[0])
}
