// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer // import "go.opentelemetry.io/ebpf-profiler/tracer"

import (
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
)

// TestLoadBpfTraceFrameLengths checks that loadBpfTrace rejects frame data
// whose frame headers do not tile it exactly. Such records come from a
// per-CPU record that another probe program reused mid-unwind (issue 113); the
// frame walk in ProcessManager.HandleTrace would panic.
func TestLoadBpfTraceFrameLengths(t *testing.T) {
	native := func(l uint8) uint64 { return libpf.NewEbpfFrameHeader(libpf.NativeFrame, 0, l, 7) }
	for _, tc := range []struct {
		name      string
		frames    []uint64
		wantError bool
	}{
		{name: "two native frames", frames: []uint64{native(2), 1, native(2), 2}},
		{name: "length beyond frame data", frames: []uint64{native(2), 1, native(15), 2},
			wantError: true},
		{name: "zero length", frames: []uint64{native(2), 1, 0x5678}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &Tracer{tracePool: newTracePool(), origins: &originRegistry{}}
			origin, err := tr.origins.Register(&OriginEntry{
				Meta: &samples.TypeMetadata{
					SampleTypes:  []samples.SampleType{{Type: "samples", Unit: "count"}},
					AppendValues: samples.AppendFirstContextValue,
				},
			})
			require.NoError(t, err)

			end := uint16(8 * len(tc.frames))
			header := support.Trace{
				Pid:               123,
				Origin:            origin,
				Frame_data_end:    end,
				Variable_data_end: end,
				Num_frames:        2,
			}
			raw := append(pfunsafe.FromPointer(&header), pfunsafe.FromSlice(tc.frames)...)

			trace, err := tr.loadBpfTrace(raw)
			if tc.wantError {
				require.ErrorIs(t, err, errRecordUnexpectedSize)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.frames, trace.FrameData)
		})
	}
}
