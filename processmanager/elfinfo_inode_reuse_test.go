package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"debug/elf"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	lru "github.com/elastic/go-freelru"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// inodeReuseProcess is a fake process whose single mapping is always reported
// with the same device and inode (as /proc/PID/maps would after the inode was
// reused), while the mapped file can be swapped for a different one. The
// file's metadata is what fstat would return for the currently mapped file.
type inodeReuseProcess struct {
	testProcess
	path  string // backing file currently mapped
	mtime int64  // st_mtim, fixed by cp -p, tar, SOURCE_DATE_EPOCH, Nix
	ctime int64  // st_ctim, set by the kernel when the inode is (re)created
}

func (p *inodeReuseProcess) OpenMappingFile(*process.RawMapping) (fs.File, error) {
	return os.Open(p.path)
}

func (p *inodeReuseProcess) GetMappingFileStamp(*process.RawMapping) process.FileStamp {
	st, err := os.Stat(p.path)
	if err != nil {
		return process.FileStamp{}
	}
	return process.FileStamp{ModTime: p.mtime, ChangeTime: p.ctime, Size: st.Size()}
}

func (p *inodeReuseProcess) CalculateMappingFileID(*process.RawMapping) (libpf.FileID, error) {
	f, err := os.Open(p.path)
	if err != nil {
		return libpf.FileID{}, err
	}
	defer f.Close()
	return libpf.FileIDFromExecutableReader(f)
}

func newELFInfoTestManager(t *testing.T) *ProcessManager {
	t.Helper()
	cache, err := lru.New[util.OnDiskFileIdentifier, elfInfo](16, util.OnDiskFileIdentifier.Hash32)
	require.NoError(t, err)
	return &ProcessManager{elfInfoCache: cache, exeReporter: executableReporterStub{}}
}

func elfInfoFor(pm *ProcessManager, pr *inodeReuseProcess, m *process.RawMapping) elfInfo {
	elfRef := pfelf.NewReferenceWithOpenFunc(m.Path, pr, func() (*pfelf.File, error) {
		f, err := pr.OpenMappingFile(m)
		if err != nil {
			return nil, err
		}
		return pfelf.NewFileFromFS(f)
	})
	defer elfRef.Close()
	return pm.getELFInfo(pr, m, elfRef)
}

func fileIDOf(t *testing.T, path string) libpf.FileID {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	id, err := libpf.FileIDFromExecutableReader(f)
	require.NoError(t, err)
	return id
}

// writeVariants writes two different, valid ELF files derived from the test
// binary: "a" is the binary with 64 extra trailing bytes, "b" has the same
// size as "a" but different trailing bytes. Different content means different
// FileIDs, so any FileID reported for "b" that equals "a"'s is stale.
func writeVariants(t *testing.T) (a, b string) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	data, err := os.ReadFile(exe)
	require.NoError(t, err)
	dir := t.TempDir()
	a = filepath.Join(dir, "a")
	b = filepath.Join(dir, "b")
	pad := make([]byte, 64)
	require.NoError(t, os.WriteFile(a, append(append([]byte{}, data...), pad...), 0o755))
	for i := range pad {
		pad[i] = 0xff
	}
	require.NoError(t, os.WriteFile(b, append(append([]byte{}, data...), pad...), 0o755))
	return a, b
}

// TestGetELFInfoInodeReuseSameMtime reproduces issue 122: the ELF info cache is
// keyed by (device, inode) and validated only by mtime, so a different file
// that gets the same inode number and the same mtime is served the previous
// file's FileID, build IDs and address mapper.
func TestGetELFInfoInodeReuseSameMtime(t *testing.T) {
	a, b := writeVariants(t)
	idA, idB := fileIDOf(t, a), fileIDOf(t, b)
	require.NotEqual(t, idA, idB)

	pm := newELFInfoTestManager(t)
	m := &process.RawMapping{
		Vaddr: 0x400000, Length: 0x1000, Flags: elf.PF_R | elf.PF_X,
		Device: 0x700, Inode: 12, Path: "/srv/app/bin/server",
	}
	const fixedMtime = 1790000000 * 1e9
	pr := &inodeReuseProcess{testProcess: testProcess{pid: 1}, path: a,
		mtime: fixedMtime, ctime: 1}

	infoA := elfInfoFor(pm, pr, m)
	require.NoError(t, infoA.err)
	require.Equal(t, idA, infoA.mappingFile.Value().FileID)

	// The file is deleted and a different build lands on the same inode with
	// the same mtime. The kernel gives the new inode a new ctime.
	pr.path, pr.ctime = b, 2
	infoB := elfInfoFor(pm, pr, m)
	require.NoError(t, infoB.err)
	require.Equal(t, idB, infoB.mappingFile.Value().FileID,
		"stale ELF info: got the FileID of the file that previously used this inode")
	require.Equal(t, uint64(2), pm.elfInfoCacheMiss.Load())
}

// TestGetELFInfoSameFileHits checks that an unchanged file is still served from
// the cache, so the validation does not turn every lookup into a miss.
func TestGetELFInfoSameFileHits(t *testing.T) {
	a, _ := writeVariants(t)
	pm := newELFInfoTestManager(t)
	m := &process.RawMapping{
		Vaddr: 0x400000, Length: 0x1000, Flags: elf.PF_R | elf.PF_X,
		Device: 0x700, Inode: 12, Path: "/srv/app/bin/server",
	}
	pr := &inodeReuseProcess{testProcess: testProcess{pid: 1}, path: a, mtime: 5, ctime: 7}
	for range 3 {
		require.NoError(t, elfInfoFor(pm, pr, m).err)
	}
	require.Equal(t, uint64(1), pm.elfInfoCacheMiss.Load())
	require.Equal(t, uint64(2), pm.elfInfoCacheHit.Load())
}
