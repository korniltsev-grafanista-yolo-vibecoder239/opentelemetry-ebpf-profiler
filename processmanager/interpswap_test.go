// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager

// Reproducer for grafana/opentelemetry-ebpf-profiler#115: when a PID switches to a
// different binary of the same interpreter type (exec, or a reused PID whose exit
// was not handled yet), SynchronizeProcess attaches the new interpreter instance
// first and processRemovedInterpreters detaches the old one afterwards. The old
// instance's Detach deletes the PID-keyed proc data the new instance just wrote.
//
// The tests drive the real ProcessManager, the real interpreter loaders and live
// child processes. Only the eBPF maps are replaced by procDataRecorder, which keeps
// the PID-keyed proc data in a Go map with the same semantics as a BPF hash map
// (update overwrites, delete of a missing key fails with ErrKeyNotExist).

import (
	"bufio"
	"bytes"
	"debug/elf"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/times"
)

const issue115HelperEnv = "ISSUE115_HELPER"

// The helper processes print "ready", then read one line from stdin and exec it
// (or exit on EOF). Leading KEY=VALUE tokens on that line are added to the
// environment of the exec'd program, the rest is its argv.

// splitExecLine splits a helper exec line into environment additions and argv.
func splitExecLine(line string) (env, argv []string) {
	argv = strings.Fields(line)
	for len(argv) > 0 && strings.Contains(argv[0], "=") && !strings.HasPrefix(argv[0], "/") {
		env = append(env, argv[0])
		argv = argv[1:]
	}
	return env, argv
}

// TestIssue115Helper is not a test. With ISSUE115_HELPER=1 it turns a copy of the
// test binary into the Go helper process. A copy that it execs runs it again.
func TestIssue115Helper(_ *testing.T) {
	if os.Getenv(issue115HelperEnv) != "1" {
		return
	}
	fmt.Println("ready")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	env, argv := splitExecLine(line)
	if len(argv) == 0 {
		os.Exit(0)
	}
	err := syscall.Exec(argv[0], argv, append(os.Environ(), env...))
	fmt.Fprintln(os.Stderr, "exec:", err)
	os.Exit(1)
}

const pythonHelper = `import os, sys
print("ready", flush=True)
l = sys.stdin.readline().split()
env = dict(os.environ)
while l and "=" in l[0] and not l[0].startswith("/"):
    k, v = l.pop(0).split("=", 1)
    env[k] = v
if l:
    os.execve(l[0], l, env)
`

const nodeHelper = `console.log("ready");
let buf = "";
process.stdin.on("data", (d) => {
  buf += d;
  const i = buf.indexOf("\n");
  if (i < 0) return;
  const t = buf.slice(0, i).trim().split(/\s+/).filter(Boolean);
  const env = { ...process.env };
  while (t.length && t[0].includes("=") && !t[0].startsWith("/")) {
    const kv = t.shift();
    const j = kv.indexOf("=");
    env[kv.slice(0, j)] = kv.slice(j + 1);
  }
  if (!t.length) process.exit(0);
  process.execve(t[0], t, env);
});
process.stdin.on("end", () => process.exit(0));
`

const perlHelper = `$| = 1;
print "ready\n";
my $l = <STDIN>;
exit 0 unless defined $l;
my @a = split ' ', $l;
while (@a && $a[0] =~ /^([^\/=][^=]*)=(.*)$/) { $ENV{$1} = $2; shift @a; }
exit 0 unless @a;
exec { $a[0] } @a or die "exec: $!";
`

type procDataKey struct {
	typ libpf.InterpreterType
	pid libpf.PID
}

type procDataOp struct {
	op  string
	typ libpf.InterpreterType
	pid libpf.PID
	err error
}

func (o procDataOp) String() string {
	s := fmt.Sprintf("%s(%v, %d)", o.op, o.typ, o.pid)
	if o.err != nil {
		s += " -> " + o.err.Error()
	}
	return s
}

// procDataRecorder models the PID-keyed interpreter proc data maps.
type procDataRecorder struct {
	testEbpfHandler
	mu   sync.Mutex
	live map[procDataKey]uint64 // value: first 8 bytes of the proc data
	ops  []procDataOp
}

func newProcDataRecorder() *procDataRecorder {
	return &procDataRecorder{live: make(map[procDataKey]uint64)}
}

func (r *procDataRecorder) UpdateProcData(typ libpf.InterpreterType, pid libpf.PID,
	data unsafe.Pointer,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	// All proc data structs are larger than 8 bytes. For Python the first field
	// is PyProcInfo.AutoTLSKeyAddr.
	r.live[procDataKey{typ, pid}] = *(*uint64)(data)
	r.ops = append(r.ops, procDataOp{op: "UpdateProcData", typ: typ, pid: pid})
	return nil
}

func (r *procDataRecorder) DeleteProcData(typ libpf.InterpreterType, pid libpf.PID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := procDataKey{typ, pid}
	var err error
	if _, ok := r.live[k]; ok {
		delete(r.live, k)
	} else {
		// Same wrapping as processmanager/ebpf.DeleteProcData.
		err = fmt.Errorf("failed to remove info: delete: %w", cebpf.ErrKeyNotExist)
	}
	r.ops = append(r.ops, procDataOp{op: "DeleteProcData", typ: typ, pid: pid, err: err})
	return err
}

func (r *procDataRecorder) get(typ libpf.InterpreterType, pid libpf.PID) (uint64, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.live[procDataKey{typ, pid}]
	return v, ok
}

// opsFor returns the recorded operations on typ and the number of failed deletes.
func (r *procDataRecorder) opsFor(typ libpf.InterpreterType) (ops []string, failed int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range r.ops {
		if o.typ != typ {
			continue
		}
		ops = append(ops, o.String())
		if o.err != nil {
			failed++
		}
	}
	return ops, failed
}

// aliasProcess presents a live process under another PID. This is what the
// process manager sees when a PID is reused: the same PID, a different process.
type aliasProcess struct {
	process.Process
	pid libpf.PID
}

func (a *aliasProcess) PID() libpf.PID { return a.pid }

type helperChild struct {
	t     *testing.T
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Reader
	pid   libpf.PID
}

// variant is one side of a swap: the interpreter ELF file that must be mapped,
// and the environment additions and argv that run the helper with it.
type variant struct {
	file string
	env  []string
	argv []string
}

func (v variant) execLine() string {
	return strings.Join(append(append([]string{}, v.env...), v.argv...), " ")
}

func startHelper(t *testing.T, v variant) *helperChild {
	t.Helper()
	cmd := exec.Command(v.argv[0], v.argv[1:]...)
	cmd.Env = append(append(os.Environ(), issue115HelperEnv+"=1"), v.env...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	c := &helperChild{t: t, cmd: cmd, stdin: stdin, out: bufio.NewReader(stdout),
		pid: libpf.PID(cmd.Process.Pid)}
	t.Cleanup(c.kill)
	c.waitReady(v.file)
	return c
}

// waitReady waits for the helper's "ready" line and checks that file is mapped.
func (c *helperChild) waitReady(file string) {
	c.t.Helper()
	done := make(chan error, 1)
	go func() {
		line, err := c.out.ReadString('\n')
		if err == nil && strings.TrimSpace(line) != "ready" {
			err = fmt.Errorf("unexpected helper output %q", line)
		}
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(c.t, err)
	case <-time.After(30 * time.Second):
		c.t.Fatalf("helper %d did not become ready", c.pid)
	}
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", c.pid))
	require.NoError(c.t, err)
	require.Contains(c.t, string(maps), file, "helper %d does not map %s", c.pid, file)
}

func (c *helperChild) execInto(v variant) {
	c.t.Helper()
	_, err := io.WriteString(c.stdin, v.execLine()+"\n")
	require.NoError(c.t, err)
	c.waitReady(v.file)
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", c.pid))
	require.NoError(c.t, err)
	require.Equal(c.t, v.argv[0], exe)
}

func (c *helperChild) kill() {
	if c.cmd.ProcessState != nil {
		return
	}
	_ = c.cmd.Process.Kill()
	_ = c.cmd.Wait()
}

// swapCase describes two different files of the same interpreter type.
type swapCase struct {
	typ      libpf.InterpreterType
	old, new variant
}

// requireRoot skips the test unless it runs as root: the process manager opens
// the mapped files through /proc/PID/map_files, which needs CAP_SYS_ADMIN.
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to open /proc/PID/map_files (see repro/issue-115/README.md)")
	}
}

func newSwapTestPM(t *testing.T) (*ProcessManager, *procDataRecorder) {
	t.Helper()
	rec := newProcDataRecorder()
	pm, err := New(t.Context(), Config{
		InterpretersConfig:    interpreterconfig.AllInterpreters(),
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           rec,
		StackDeltaProvider:    elfunwindinfo.NewStackDeltaProvider(),
		IncludeEnvVars:        libpf.Set[string]{},
	})
	require.NoError(t, err)
	return pm, rec
}

func (pm *ProcessManager) numInterpreters(pid libpf.PID) int {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return len(pm.interpreters[pid])
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(dst, data, 0o755))
}

func writeScript(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	return p
}

// goSwapCase returns two copies of the test binary. They have the same content
// (so the same FileID) but different inodes, which is all that is needed to get
// two interpreter instances: pm.interpreters is keyed by OnDiskFileIdentifier.
func goSwapCase(t *testing.T) swapCase {
	t.Helper()
	requireRoot(t)
	self, err := os.Executable()
	require.NoError(t, err)
	dir := t.TempDir()
	a, b := filepath.Join(dir, "go-a"), filepath.Join(dir, "go-b")
	copyFile(t, self, a)
	copyFile(t, self, b)
	v := func(bin string) variant {
		return variant{file: bin, argv: []string{bin, "-test.run=^TestIssue115Helper$"}}
	}
	return swapCase{typ: libpf.Go, old: v(a), new: v(b)}
}

// findPython locates pythonX.Y: $ISSUE115_PYTHON<X><Y>, PATH, then uv's install dir.
func findPython(version string) string {
	if p := os.Getenv("ISSUE115_PYTHON" + strings.ReplaceAll(version, ".", "")); p != "" {
		return p
	}
	if p, err := exec.LookPath("python" + version); err == nil {
		return p
	}
	home, _ := os.UserHomeDir()
	matches, _ := filepath.Glob(filepath.Join(home, ".local/share/uv/python",
		"cpython-"+version+".*-linux-*", "bin", "python"+version))
	if len(matches) > 0 {
		return matches[len(matches)-1]
	}
	return ""
}

func pythonSwapCase(t *testing.T, oldVersion, newVersion string) swapCase {
	t.Helper()
	requireRoot(t)
	oldBin, newBin := findPython(oldVersion), findPython(newVersion)
	if oldBin == "" || newBin == "" {
		t.Skipf("python%s or python%s not found (set ISSUE115_PYTHON%s/%s)",
			oldVersion, newVersion, strings.ReplaceAll(oldVersion, ".", ""),
			strings.ReplaceAll(newVersion, ".", ""))
	}
	var err error
	oldBin, err = filepath.EvalSymlinks(oldBin)
	require.NoError(t, err)
	newBin, err = filepath.EvalSymlinks(newBin)
	require.NoError(t, err)
	script := writeScript(t, "helper.py", pythonHelper)
	v := func(bin string) variant {
		return variant{file: bin, argv: []string{bin, "-I", script}}
	}
	return swapCase{typ: libpf.Python, old: v(oldBin), new: v(newBin)}
}

var libDirs = []string{"/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
	"/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/usr/lib64", "/usr/lib", "/lib"}

// copiedInterpreterCase gets a second file of the same interpreter type by copying
// the interpreter ELF: the shared library starting with libPrefix if binName links
// one (the copy is loaded via LD_LIBRARY_PATH), otherwise the executable itself.
func copiedInterpreterCase(t *testing.T, typ libpf.InterpreterType, binName, libPrefix,
	scriptName, script string,
) swapCase {
	t.Helper()
	requireRoot(t)
	bin, err := exec.LookPath(binName)
	if err != nil {
		t.Skipf("%s not found", binName)
	}
	bin, err = filepath.EvalSymlinks(bin)
	require.NoError(t, err)
	scriptPath := writeScript(t, scriptName, script)
	dir := t.TempDir()

	ef, err := elf.Open(bin)
	require.NoError(t, err)
	libs, _ := ef.ImportedLibraries()
	_ = ef.Close()
	for _, lib := range libs {
		if !strings.HasPrefix(lib, libPrefix) {
			continue
		}
		for _, d := range libDirs {
			src, err := filepath.EvalSymlinks(filepath.Join(d, lib))
			if err != nil {
				continue
			}
			copyFile(t, src, filepath.Join(dir, lib))
			return swapCase{typ: typ,
				old: variant{file: src, argv: []string{bin, scriptPath}},
				new: variant{file: filepath.Join(dir, lib),
					env: []string{"LD_LIBRARY_PATH=" + dir}, argv: []string{bin, scriptPath}},
			}
		}
		t.Skipf("%s needs %s, which was not found", bin, lib)
	}
	cp := filepath.Join(dir, filepath.Base(bin))
	copyFile(t, bin, cp)
	return swapCase{typ: typ,
		old: variant{file: bin, argv: []string{bin, scriptPath}},
		new: variant{file: cp, argv: []string{cp, scriptPath}},
	}
}

// tctxHelper is the C helper for the thread-context case. With -DTCTX_IN_EXE the
// executable defines and exports otel_thread_ctx_v1, otherwise it uses the one
// from libtctx.so.
const tctxHelper = `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef TCTX_IN_EXE
__attribute__((visibility("default"))) __thread void *otel_thread_ctx_v1;
#define tctx_set(p) (otel_thread_ctx_v1 = (p))
#else
void tctx_set(void *p);
#endif
extern char **environ;
int main(void) {
  tctx_set(0);
  printf("ready\n");
  fflush(stdout);
  char line[4096];
  if (!fgets(line, sizeof(line), stdin))
    return 0;
  char *tok[64];
  int n = 0;
  for (char *t = strtok(line, " \t\n"); t && n < 63; t = strtok(NULL, " \t\n"))
    tok[n++] = t;
  int i = 0;
  while (i < n && strchr(tok[i], '=') && tok[i][0] != '/')
    putenv(tok[i++]);
  if (i == n)
    return 0;
  tok[n] = NULL;
  execve(tok[i], &tok[i], environ);
  perror("execve");
  return 1;
}
`

// tctxLib defines the variable and accesses it, so the library carries the TLS
// relocation the profiler resolves the access model from.
const tctxLib = `__attribute__((visibility("default"))) __thread void *otel_thread_ctx_v1;
void tctx_set(void *p) { otel_thread_ctx_v1 = p; }
`

// threadContextSwapCase builds two programs whose otel_thread_ctx_v1 lives in
// different modules: tctx-exe defines it in the executable, tctx-lib gets it
// from libtctx.so. The race hunt hit this with an exec from a worker thread.
func threadContextSwapCase(t *testing.T) swapCase {
	t.Helper()
	requireRoot(t)
	var cc string
	for _, c := range []string{"cc", "gcc", "clang", "clang-22"} {
		if p, err := exec.LookPath(c); err == nil {
			cc = p
			break
		}
	}
	if cc == "" {
		t.Skip("no C compiler found")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "tctx.c")
	require.NoError(t, os.WriteFile(src, []byte(tctxHelper), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "libtctx.c"), []byte(tctxLib), 0o644))
	run := func(args ...string) {
		out, err := exec.Command(cc, args...).CombinedOutput()
		require.NoError(t, err, "%s %v: %s", cc, args, out)
	}
	exe, lib, libExe := filepath.Join(dir, "tctx-exe"), filepath.Join(dir, "libtctx.so"),
		filepath.Join(dir, "tctx-lib")
	run("-O1", "-DTCTX_IN_EXE", "-rdynamic", "-o", exe, src)
	// TLSDESC, so the profiler can locate the variable in the library.
	run("-O1", "-shared", "-fPIC", "-mtls-dialect=gnu2", "-o", lib,
		filepath.Join(dir, "libtctx.c"))
	run("-O1", "-mtls-dialect=gnu2", "-o", libExe, src, "-L"+dir, "-ltctx",
		"-Wl,-rpath,"+dir)
	return swapCase{typ: libpf.ThreadContext,
		old: variant{file: exe, argv: []string{exe}},
		new: variant{file: lib, argv: []string{libExe}},
	}
}

func swapCases() map[string]func(*testing.T) swapCase {
	return map[string]func(*testing.T) swapCase{
		"go": goSwapCase,
		"python3.11-to-3.12": func(t *testing.T) swapCase {
			return pythonSwapCase(t, "3.11", "3.12")
		},
		"node-copy": func(t *testing.T) swapCase {
			return copiedInterpreterCase(t, libpf.V8, "node", "libnode.so", "helper.js",
				nodeHelper)
		},
		"threadcontext-exe-to-lib": threadContextSwapCase,
		"perl-copy": func(t *testing.T) swapCase {
			return copiedInterpreterCase(t, libpf.Perl, "perl", "libperl.so", "helper.pl",
				perlHelper)
		},
	}
}

// requireOldAttached checks that the first sync attached the old variant. Builds
// where the thread-context loader is a stub never attach it, so that case skips.
func requireOldAttached(t *testing.T, rec *procDataRecorder, c swapCase, pid libpf.PID) {
	t.Helper()
	if _, ok := rec.get(c.typ, pid); ok {
		return
	}
	if c.typ == libpf.ThreadContext {
		t.Skip("the thread-context loader did not attach (stub loader on this build?)")
	}
	t.Fatalf("precondition: %v proc data for %s", c.typ, c.old.file)
}

// checkExit kills the process behind pid and lets the process manager handle the
// exit. Before the fix, the new instance's Detach fails with ErrKeyNotExist here,
// which is the "Failed to unload interpreter" error from the issue.
func checkExit(t *testing.T, pm *ProcessManager, rec *procDataRecorder, c swapCase,
	child *helperChild, pr process.Process,
) {
	t.Helper()
	child.kill()
	pm.SynchronizeProcess(pr) // /proc/PID is gone: processPIDExit
	pm.ProcessedUntil(times.GetKTime())
	ops, failed := rec.opsFor(c.typ)
	t.Logf("%v proc data operations: %s", c.typ, strings.Join(ops, ", "))
	assert.Zero(t, failed, "a Detach found no proc data to delete")
	_, ok := rec.get(c.typ, pr.PID())
	assert.False(t, ok, "proc data left behind after exit")
}

// TestIssue115ExecSameTypeKeepsProcData: a process execs another binary of the
// same interpreter type and keeps its PID.
func TestIssue115ExecSameTypeKeepsProcData(t *testing.T) {
	for name, mk := range swapCases() {
		t.Run(name, func(t *testing.T) {
			c := mk(t)
			pm, rec := newSwapTestPM(t)
			child := startHelper(t, c.old)
			pid := child.pid

			pm.SynchronizeProcess(process.New(pid, pid))
			requireOldAttached(t, rec, c, pid)

			child.execInto(c.new)
			pm.SynchronizeProcess(process.New(pid, pid))

			_, ok := rec.get(c.typ, pid)
			assert.True(t, ok, "%v proc data of PID %d missing after exec %s -> %s",
				c.typ, pid, c.old.file, c.new.file)
			assert.Equal(t, 1, pm.numInterpreters(pid))

			checkExit(t, pm, rec, c, child, process.New(pid, pid))
		})
	}
}

// TestIssue115PIDReuseSameTypeKeepsProcData: a PID is reused by another binary of
// the same interpreter type before the profiler handled the old process's exit.
func TestIssue115PIDReuseSameTypeKeepsProcData(t *testing.T) {
	for name, mk := range swapCases() {
		t.Run(name, func(t *testing.T) {
			c := mk(t)
			pm, rec := newSwapTestPM(t)
			oldChild := startHelper(t, c.old)
			newChild := startHelper(t, c.new)
			pid := oldChild.pid

			pm.SynchronizeProcess(process.New(pid, pid))
			requireOldAttached(t, rec, c, pid)

			// The old process is gone and its PID now belongs to newChild.
			oldChild.kill()
			reused := &aliasProcess{Process: process.New(newChild.pid, newChild.pid), pid: pid}
			pm.SynchronizeProcess(reused)

			_, ok := rec.get(c.typ, pid)
			assert.True(t, ok, "%v proc data of reused PID %d missing (%s -> %s)",
				c.typ, pid, c.old.file, c.new.file)
			assert.Equal(t, 1, pm.numInterpreters(pid))

			checkExit(t, pm, rec, c, newChild, reused)
		})
	}
}

// TestIssue115PIDReuseAfterHandledExit is the control: when the exit is handled
// (and ProcessedUntil ran) before the PID is resynchronized, the reused PID starts
// from a clean state and keeps its proc data, with or without the fix.
func TestIssue115PIDReuseAfterHandledExit(t *testing.T) {
	for name, mk := range swapCases() {
		t.Run(name, func(t *testing.T) {
			c := mk(t)
			pm, rec := newSwapTestPM(t)
			oldChild := startHelper(t, c.old)
			newChild := startHelper(t, c.new)
			pid := oldChild.pid

			pm.SynchronizeProcess(process.New(pid, pid))
			requireOldAttached(t, rec, c, pid)
			oldChild.kill()
			pm.SynchronizeProcess(process.New(pid, pid)) // exit seen
			pm.ProcessedUntil(times.GetKTime())

			reused := &aliasProcess{Process: process.New(newChild.pid, newChild.pid), pid: pid}
			pm.SynchronizeProcess(reused)
			_, ok := rec.get(c.typ, pid)
			assert.True(t, ok, "%v proc data of reused PID %d missing", c.typ, pid)

			checkExit(t, pm, rec, c, newChild, reused)
		})
	}
}

// mappedRange returns the lowest start and highest end address of bin's mappings.
func mappedRange(t *testing.T, pid libpf.PID, bin string) (lo, hi uint64) {
	t.Helper()
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	require.NoError(t, err)
	lo = ^uint64(0)
	for line := range bytes.Lines(maps) {
		f := strings.Fields(string(line))
		if len(f) < 6 || f[5] != bin {
			continue
		}
		se := strings.SplitN(f[0], "-", 2)
		s, _ := strconv.ParseUint(se[0], 16, 64)
		e, _ := strconv.ParseUint(se[1], 16, 64)
		lo, hi = min(lo, s), max(hi, e)
	}
	require.NotZero(t, hi, "%s not mapped in %d", bin, pid)
	return lo, hi
}

// TestIssue115SameBinaryRefreshesProcData covers the related same-binary case: a
// PIE python execs the same python binary, or a reused PID runs it again. The
// OnDiskFileIdentifier matches, so the old instance used to be kept and the proc
// data written at Attach was not refreshed. PyProcInfo.AutoTLSKeyAddr is
// bias-relative, so for a PIE binary it must move to the new load address; with
// the old instance kept it keeps pointing into the old (now unmapped) image.
func TestIssue115SameBinaryRefreshesProcData(t *testing.T) {
	version := os.Getenv("ISSUE115_PIE_PYTHON")
	if version == "" {
		version = "3.11"
	}
	for _, mode := range []string{"exec", "pid-reuse"} {
		t.Run(mode, func(t *testing.T) {
			c := pythonSwapCase(t, version, version)
			pm, rec := newSwapTestPM(t)
			child := startHelper(t, c.old)
			pid := child.pid

			pm.SynchronizeProcess(process.New(pid, pid))
			oldKey, ok := rec.get(libpf.Python, pid)
			require.True(t, ok, "precondition: python proc data")
			lo, hi := mappedRange(t, pid, c.old.file)
			if lo < 0x5000_0000_0000 {
				t.Skipf("%s does not look like a PIE binary at a random base (%#x)",
					c.old.file, lo)
			}
			require.True(t, oldKey >= lo && oldKey < hi,
				"precondition: AutoTLSKeyAddr %#x inside the image [%#x, %#x)", oldKey, lo, hi)

			var pr process.Process
			var newPID libpf.PID
			if mode == "exec" {
				child.execInto(c.new)
				pr, newPID = process.New(pid, pid), pid
			} else {
				newChild := startHelper(t, c.new)
				child.kill()
				newPID = newChild.pid
				pr = &aliasProcess{Process: process.New(newPID, newPID), pid: pid}
			}
			pm.SynchronizeProcess(pr)

			newKey, ok := rec.get(libpf.Python, pid)
			require.True(t, ok, "python proc data missing after same-binary %s", mode)
			lo, hi = mappedRange(t, newPID, c.new.file)
			t.Logf("AutoTLSKeyAddr before %s %#x, after %#x, new image [%#x, %#x)",
				mode, oldKey, newKey, lo, hi)
			assert.True(t, newKey >= lo && newKey < hi,
				"AutoTLSKeyAddr %#x is outside the new image [%#x, %#x): stale proc data",
				newKey, lo, hi)
		})
	}
}

const coexistHelper = `import ctypes, _ctypes, sys
print("ready", flush=True)
h = None
for line in sys.stdin:
    cmd = line.split()
    if cmd and cmd[0] == "load":
        h = ctypes.CDLL(cmd[1], mode=ctypes.RTLD_LOCAL)
    elif cmd and cmd[0] == "unload":
        _ctypes.dlclose(h._handle)
        h = None
    print("ready", flush=True)
`

// TestIssue115CoexistingSameTypeInstances documents a related case that the
// reordering does not cover: two instances of the same interpreter type alive in
// one process at the same time. python3.12 dlopens libpython3.11 (as an embedding
// application might) and later dlcloses it. The proc data map holds one entry per
// PID and type, so the last instance attached owns it, and the Detach of the
// unloaded library deletes it while the python3.12 instance stays attached.
// It fails with and without the fix, so it only runs with ISSUE115_KNOWN_GAPS=1.
func TestIssue115CoexistingSameTypeInstances(t *testing.T) {
	if os.Getenv("ISSUE115_KNOWN_GAPS") != "1" {
		t.Skip("documents a known remaining gap; set ISSUE115_KNOWN_GAPS=1")
	}
	requireRoot(t)
	py312 := findPython("3.12")
	py311 := findPython("3.11")
	if py312 == "" || py311 == "" {
		t.Skip("python3.12 or python3.11 not found")
	}
	py312, _ = filepath.EvalSymlinks(py312)
	py311, _ = filepath.EvalSymlinks(py311)
	lib, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(py311), "..", "lib",
		"libpython3.11.so.1.0"))
	if err != nil {
		t.Skipf("libpython3.11.so.1.0 not found next to %s", py311)
	}
	script := writeScript(t, "coexist.py", coexistHelper)
	child := startHelper(t, variant{file: py312, argv: []string{py312, "-I", script}})
	pid := child.pid
	cmd := func(line, mustMap string) {
		_, err := io.WriteString(child.stdin, line+"\n")
		require.NoError(t, err)
		child.waitReady(mustMap)
	}
	pm, rec := newSwapTestPM(t)

	pm.SynchronizeProcess(process.New(pid, pid))
	own, ok := rec.get(libpf.Python, pid)
	require.True(t, ok, "precondition: python3.12 proc data")
	lo, hi := mappedRange(t, pid, py312)
	require.True(t, own >= lo && own < hi, "precondition: proc data of python3.12")

	cmd("load "+lib, lib)
	pm.SynchronizeProcess(process.New(pid, pid))
	both, _ := rec.get(libpf.Python, pid)
	llo, lhi := mappedRange(t, pid, lib)
	t.Logf("with both loaded: %d instances, AutoTLSKeyAddr %#x (python3.12 image "+
		"[%#x, %#x), libpython3.11 image [%#x, %#x))", pm.numInterpreters(pid), both,
		lo, hi, llo, lhi)

	cmd("unload", py312)
	pm.SynchronizeProcess(process.New(pid, pid))
	ops, _ := rec.opsFor(libpf.Python)
	t.Logf("cpython proc data operations: %s", strings.Join(ops, ", "))
	after, ok := rec.get(libpf.Python, pid)
	assert.True(t, ok, "python3.12 proc data deleted by the Detach of libpython3.11")
	assert.True(t, after >= lo && after < hi,
		"AutoTLSKeyAddr %#x does not belong to python3.12", after)
}
