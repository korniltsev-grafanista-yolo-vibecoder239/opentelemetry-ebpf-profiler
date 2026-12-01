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

// TestOneLinkPerPIDAndFile covers issue 116: after a fork+exec the process
// manager reports the target again for the same PID, and a second link for the
// same file would report every event twice.
func TestOneLinkPerPIDAndFile(t *testing.T) {
	tp, err := New(Config{Target: "/usr/lib/libc.so.6", Symbol: "malloc"})
	if err != nil {
		t.Fatal(err)
	}
	p := tp.(*probe)
	libc := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 10}
	otherLibc := util.OnDiskFileIdentifier{DeviceID: 2, InodeNum: 10}

	first, again, other, pid2 := &fakeLink{}, &fakeLink{}, &fakeLink{}, &fakeLink{}
	if p.hasLink(1, libc) {
		t.Fatal("hasLink before any Attach")
	}
	if !p.addLink(1, libc, first) {
		t.Fatal("first link for PID 1 rejected")
	}
	if !p.hasLink(1, libc) {
		t.Fatal("hasLink false after addLink")
	}
	// Exec into the same file: no second link.
	if p.addLink(1, libc, again) {
		t.Fatal("second link for the same PID and file accepted")
	}
	// Exec into a different file with the same path (e.g. another mount
	// namespace): a new link is needed, the old one stops firing.
	if !p.addLink(1, otherLibc, other) {
		t.Fatal("link for a different file rejected")
	}
	if !p.addLink(2, libc, pid2) {
		t.Fatal("link for another PID rejected")
	}

	p.Detach(1)
	if first.closed.Load() != 1 || other.closed.Load() != 1 {
		t.Fatalf("Detach closed first=%d other=%d, want 1 and 1",
			first.closed.Load(), other.closed.Load())
	}
	if again.closed.Load() != 0 {
		t.Fatal("rejected link was closed by the probe; the caller owns it")
	}
	if p.hasLink(1, libc) {
		t.Fatal("PID 1 still has a link after Detach")
	}
	if err := p.Unload(); err != nil {
		t.Fatal(err)
	}
	if pid2.closed.Load() != 1 {
		t.Fatalf("Unload closed PID 2 link %d times, want 1", pid2.closed.Load())
	}
	if p.addLink(3, libc, &fakeLink{}) {
		t.Fatal("addLink accepted after Unload")
	}
}
