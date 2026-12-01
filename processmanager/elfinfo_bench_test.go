package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"os"
	"testing"

	lru "github.com/elastic/go-freelru"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// BenchmarkGetELFInfoHit measures a cache hit in getELFInfo for a real
// process (this test binary): open /proc/self/map_files/..., fstat, close and
// the LRU lookup with its validation. Opening map_files needs root, so build
// with `go test -c` and run the binary with sudo.
func BenchmarkGetELFInfoHit(b *testing.B) {
	if os.Geteuid() != 0 {
		b.Skip("needs root to open /proc/self/map_files")
	}
	pid := libpf.PID(os.Getpid())
	pr := process.New(pid, pid)
	defer pr.Close()
	exe, err := os.Executable()
	if err != nil {
		b.Fatal(err)
	}
	var m process.RawMapping
	if _, err = pr.IterateMappings(func(rm process.RawMapping) bool {
		if rm.IsExecutable() && rm.Path == exe {
			m = rm
			return false
		}
		return true
	}); err != nil && m.Path == "" {
		b.Fatal(err)
	}
	if m.Path == "" {
		b.Fatal("executable mapping not found")
	}
	cache, err := lru.New[util.OnDiskFileIdentifier, elfInfo](16, util.OnDiskFileIdentifier.Hash32)
	if err != nil {
		b.Fatal(err)
	}
	pm := &ProcessManager{elfInfoCache: cache, exeReporter: executableReporterStub{}}
	lookup := func() elfInfo {
		elfRef := pfelf.NewReferenceWithOpenFunc(m.Path, pr, func() (*pfelf.File, error) {
			f, err := pr.OpenMappingFile(&m)
			if err != nil {
				return nil, err
			}
			return pfelf.NewFileFromFS(f)
		})
		defer elfRef.Close()
		return pm.getELFInfo(pr, &m, elfRef)
	}
	if info := lookup(); info.err != nil {
		b.Fatal(info.err)
	}
	b.ResetTimer()
	for b.Loop() {
		lookup()
	}
	b.StopTimer()
	if pm.elfInfoCacheMiss.Load() != 1 {
		b.Fatalf("expected a single miss, got %d", pm.elfInfoCacheMiss.Load())
	}
}
