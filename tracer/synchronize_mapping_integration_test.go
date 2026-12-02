//go:build integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/process"
	pm "go.opentelemetry.io/ebpf-profiler/processmanager"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

const (
	// mmapWorkloadEnv selects the workload role of
	// TestSynchronizeMappingWorkload when the test binary re-executes itself.
	mmapWorkloadEnv = "OTEL_EBPF_PROFILER_TEST_MMAP_WORKLOAD"

	// mmapWorkloadMappings is the number of executable mappings the workload
	// adds while it is being profiled.
	mmapWorkloadMappings = 2000

	// mmapWorkloadInterval paces the mmap calls. The perf mmap event ring is
	// small, so a burst would be partially lost while the PID event
	// goroutine is busy.
	mmapWorkloadInterval = 2 * time.Millisecond

	// mmapWorkloadDone is printed by the workload once all mappings exist.
	mmapWorkloadDone = "mmap-workload-done"
)

// noopAttacher matches no mapping. Registering it is enough to make the
// tracer start the perf mmap event monitor, which feeds every new executable
// file-backed mapping into ProcessManager.SynchronizeMapping.
type noopAttacher struct{}

func (noopAttacher) Match(_ process.Process, _ *process.RawMapping) bool { return false }

func (noopAttacher) Attach(_ process.Process, _ *process.RawMapping, _ libpf.FileID,
	_ *pfelf.Reference) error {
	return nil
}

func (noopAttacher) Detach(libpf.PID) {}

var _ pm.ProbeAttacher = noopAttacher{}

// attacherProbe is a probe whose only effect is registering noopAttacher.
type attacherProbe struct{}

func (attacherProbe) Load(_ context.Context, _ tracer.ProbeRegistrar,
	probeCtx *tracer.ProbeContext) error {
	return probeCtx.AddAttacher(noopAttacher{})
}

func (attacherProbe) Unload() error { return nil }

// pidTraceReporter counts reported traces of one PID that have at least one
// frame resolved to a mapping, i.e. traces whose native frames were looked
// up in the process's mapping set.
type pidTraceReporter struct {
	pid    atomic.Int64
	traces atomic.Int64
}

func (r *pidTraceReporter) ReportTraceEvent(trace *libpf.Trace, meta *samples.TraceEventMeta) error {
	if int64(meta.PID) != r.pid.Load() {
		return nil
	}
	for _, frame := range trace.Frames {
		if frame.Value().Mapping.Valid() {
			r.traces.Add(1)
			break
		}
	}
	return nil
}

// TestSynchronizeMappingConcurrentTraceHandling runs the full tracer against a
// process that keeps adding executable mappings while it is being sampled.
//
// Each new mapping reaches ProcessManager.SynchronizeMapping on the PID event
// goroutine, which updates the process's mapping set. At the same time the
// trace handling goroutine resolves the process's native frames through
// findMappingForTrace, which binary-searches that mapping set. The test is
// meant to be run with the race detector, which reports any unsynchronized
// access between the two:
//
//	go test -c -race -tags integration -o tracer.test ./tracer/
//	sudo ./tracer.test -test.v -test.run TestSynchronizeMappingConcurrentTraceHandling
func TestSynchronizeMappingConcurrentTraceHandling(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root privileges required")
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	rep := &pidTraceReporter{}
	rep.pid.Store(-1)
	tr, err := tracer.NewTracer(ctx, &tracer.Config{
		Intervals:              &mockIntervals{},
		InterpretersConfig:     interpreterconfig.AllInterpreters(),
		SamplesPerSecond:       200,
		ProbabilisticInterval:  100,
		ProbabilisticThreshold: 100,
		TraceReporter:          rep,
		// Native frames with a known mapping are cached by address, so a
		// workload that spins in a few functions would only reach
		// findMappingForTrace once per address. A single-entry cache keeps
		// every sampled frame on the mapping lookup path.
		FrameCacheSize: 1,
	})
	require.NoError(t, err)
	defer tr.Close()

	tr.StartPIDEventProcessor(ctx)
	require.NoError(t, tr.AttachTracer(nil))
	require.NoError(t, tr.EnableProfiling())
	require.NoError(t, tr.AttachSchedMonitor())
	require.NoError(t, tr.Enable(ctx, attacherProbe{}))

	traceCh := make(chan *libpf.EbpfTrace)
	require.NoError(t, tr.StartMapMonitors(ctx, traceCh))
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		for {
			select {
			case <-ctx.Done():
				return
			case trace := <-traceCh:
				if trace != nil {
					tr.HandleTrace(trace)
				}
			}
		}
	}()

	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSynchronizeMappingWorkload$")
	cmd.Env = append(os.Environ(), mmapWorkloadEnv+"=1")
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	rep.pid.Store(int64(cmd.Process.Pid))
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	done := make(chan struct{})
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if scanner.Text() == mmapWorkloadDone {
				close(done)
				break
			}
		}
		// Keep draining so the workload never blocks on a full pipe.
		_, _ = io.Copy(io.Discard, stdout)
	}()

	// Mappings are only ingested incrementally for processes the profiler
	// already tracks, so wait until the workload's frames resolve to mappings
	// before it starts adding new ones.
	require.Eventually(t, func() bool {
		return rep.traces.Load() >= 10
	}, 60*time.Second, 50*time.Millisecond, "workload PID is not being symbolized")

	before := rep.traces.Load()
	_, err = io.WriteString(stdin, "start\n")
	require.NoError(t, err)

	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("workload did not finish creating its mappings")
	}
	during := rep.traces.Load() - before
	t.Logf("handled %d traces of workload PID %d while it added %d mappings",
		during, cmd.Process.Pid, mmapWorkloadMappings)
	require.Positive(t, during, "no workload traces handled while mappings were added")

	cancel()
	<-handlerDone
}

// TestSynchronizeMappingWorkload is the workload process of
// TestSynchronizeMappingConcurrentTraceHandling. It burns CPU so the profiler
// samples and tracks it. Once told to start on stdin, it maps the first page
// of its own executable with PROT_EXEC over and over. Every mmap creates a new
// executable, file-backed mapping at a lower address, which is delivered to
// SynchronizeMapping and sorts before the mappings added earlier.
func TestSynchronizeMappingWorkload(t *testing.T) {
	if os.Getenv(mmapWorkloadEnv) != "1" {
		t.Skip("only runs as the workload of TestSynchronizeMappingConcurrentTraceHandling")
	}

	exe, err := os.Executable()
	require.NoError(t, err)
	f, err := os.Open(exe)
	require.NoError(t, err)
	defer f.Close()

	go burnCPU()

	_, err = bufio.NewReader(os.Stdin).ReadString('\n')
	require.NoError(t, err)

	pageSize := os.Getpagesize()
	for range mmapWorkloadMappings {
		_, err := unix.Mmap(int(f.Fd()), 0, pageSize,
			unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE)
		require.NoError(t, err)
		time.Sleep(mmapWorkloadInterval)
	}
	fmt.Println(mmapWorkloadDone)

	// Keep running until the profiling side kills the process.
	select {}
}

//go:noinline
func burnCPU() {
	x := uint64(1)
	for {
		x = x*6364136223846793005 + 1442695040888963407
		if x == 0 {
			fmt.Println("unreachable")
		}
	}
}
