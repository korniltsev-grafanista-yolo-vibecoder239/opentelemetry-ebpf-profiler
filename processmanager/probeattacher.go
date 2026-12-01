// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/process"
)

// ProbeAttacher is implemented by probes that need to attach to individual processes.
// ProcessManager calls Match for each new executable mapping; if Match returns true,
// Attach is called for that mapping. Attach may therefore be called multiple times for
// the same PID if the process has more than one matching mapping.
// Detach is called exactly once per PID when the process exits.
//
// Implementations must not call back into ProcessManager during Attach or Detach,
// as those methods are invoked while the ProcessManager's internal lock is held.
type ProbeAttacher interface {
	// Match returns true if this probe wants to attach to a process that has the
	// given executable mapping. Must be cheap and must not block.
	Match(pr process.Process, mapping *process.RawMapping) bool

	// Attach is called for each matching mapping seen for a PID.
	// The implementation is responsible for opening and managing per-PID
	// kernel resources (e.g. a uprobe link restricted to that PID).
	// The mapping and ELF reference are valid only for the duration of the call.
	// Implementations that retain the mapping must copy it and intern mapping.Path.
	Attach(pr process.Process, mapping *process.RawMapping, fileID libpf.FileID,
		elfRef *pfelf.Reference) error

	// Detach is called when a matched process exits. The implementation must
	// close all per-process resources opened in Attach.
	Detach(pid libpf.PID)
}

// ProbeMappingSynchronizer is optionally implemented by a ProbeAttacher that
// keeps per-mapping state, such as kernel map entries keyed by runtime address.
// After SynchronizeProcess has removed one or more executable mappings of a PID
// the attacher is attached to, it calls SynchronizeMappings with every executable
// file-backed mapping the process still has. Only Vaddr, Length, Flags,
// FileOffset, Device and Inode are set.
//
// Attach has already been called for the new mappings of the same
// synchronization, which may reuse an address or a site of a removed mapping.
// Implementations must therefore release only state that no current mapping
// backs, rather than state derived from the removed mappings.
//
// SynchronizeMappings is called with the ProcessManager's internal lock held,
// with the same restrictions as Attach and Detach.
type ProbeMappingSynchronizer interface {
	SynchronizeMappings(pid libpf.PID, mappings []process.RawMapping)
}

// RegisterProbeAttacher registers a per-process probe attacher. SynchronizeProcess
// calls Match for each new executable mapping and Attach for every matching mapping.
// Detach is called on process exit.
func (pm *ProcessManager) RegisterProbeAttacher(a ProbeAttacher) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pm.probeAttachers = append(pm.probeAttachers, a)
}
