// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package interpreter

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
)

func TestLoaderLoadRecoversPanic(t *testing.T) {
	loader := NewLoader(func(EbpfHandler, *LoaderInfo) (Data, error) {
		var b []byte
		_ = b[:len(b)-1] // slice bounds out of range [:-1]
		return nil, nil
	}, nil)
	info := NewLoaderInfo(0, pfelf.NewReference("/bin/beam.smp", nil), nil)

	var (
		data Data
		err  error
	)
	require.NotPanics(t, func() { data, err = loader.Load(nil, info) })
	assert.Nil(t, data)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrLoaderPanic))
	assert.Contains(t, err.Error(), "slice bounds out of range")
}

func TestLoaderLoadPassesResult(t *testing.T) {
	want := errors.New("not this interpreter")
	loader := NewLoader(func(EbpfHandler, *LoaderInfo) (Data, error) {
		return nil, want
	}, nil)
	info := NewLoaderInfo(0, pfelf.NewReference("/bin/true", nil), nil)
	data, err := loader.Load(nil, info)
	assert.Nil(t, data)
	assert.Same(t, want, err)
}
