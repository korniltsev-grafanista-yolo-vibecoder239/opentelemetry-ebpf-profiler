// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package uprobe

import (
	"sync/atomic"
	"testing"

	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/ebpf-profiler/util"
)

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "valid",
			cfg:  Config{Target: "/usr/lib/libc.so.6", Symbol: "malloc"},
		},
		{
			name:    "missing target",
			cfg:     Config{Symbol: "malloc"},
			wantErr: true,
		},
		{
			name:    "missing symbol",
			cfg:     Config{Target: "/usr/lib/libc.so.6"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Errorf("Config.Validate(%+v): wantErr=%v, got err=%v", tc.cfg, tc.wantErr, err)
			}
		})
	}
}

func TestNewFactory(t *testing.T) {
	if factory := NewFactory(); factory == nil {
		t.Fatal("NewFactory returned nil")
	}
}

// fakeLink counts Close calls. Embedding link.Link satisfies the interface's
// unexported method; only Close is used by the probe.
type fakeLink struct {
	link.Link
	closed atomic.Int32
}

func (f *fakeLink) Close() error {
	f.closed.Add(1)
	return nil
}

func TestSharedFileLinkRefcount(t *testing.T) {
	tp, err := New(Config{Target: "/usr/lib/libc.so.6", Symbol: "malloc"})
	if err != nil {
		t.Fatal(err)
	}
	p := tp.(*probe)
	libcA := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 10}
	libcB := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 20}

	la, lb, extra := &fakeLink{}, &fakeLink{}, &fakeLink{}
	if p.addPID(1, libcA, nil) {
		t.Fatal("PID covered before any link exists")
	}
	if !p.addPID(1, libcA, la) || !p.addPID(2, libcA, nil) || !p.addPID(3, libcB, lb) {
		t.Fatal("addPID failed")
	}
	// A second link for a file that already has one is closed, not stored.
	if !p.addPID(2, libcA, extra) {
		t.Fatal("addPID with a redundant link failed")
	}
	// Re-adding the same PID (e.g. after exec) must not double count it.
	p.addPID(1, libcA, nil)

	p.Detach(1)
	p.closing.Wait()
	if la.closed.Load() != 0 {
		t.Fatal("link closed while PID 2 still maps the file")
	}
	p.Detach(2)
	p.closing.Wait()
	if la.closed.Load() != 1 || extra.closed.Load() != 1 {
		t.Fatalf("closes: shared=%d redundant=%d, want 1 and 1", la.closed.Load(), extra.closed.Load())
	}
	if err := p.Unload(); err != nil {
		t.Fatal(err)
	}
	if lb.closed.Load() != 1 {
		t.Fatalf("Unload closed libcB link %d times, want 1", lb.closed.Load())
	}
	if p.addPID(4, libcB, nil) {
		t.Fatal("addPID succeeded after Unload")
	}
}
