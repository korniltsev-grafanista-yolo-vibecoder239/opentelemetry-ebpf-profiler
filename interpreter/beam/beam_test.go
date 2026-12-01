// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package beam

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
)

// testSymbol describes one dynamic symbol of a synthetic ELF built by
// buildTestELF. The symbol value points at data, and its st_size is size,
// which may differ from len(data).
type testSymbol struct {
	name string
	data []byte
	size uint64
}

// buildTestELF returns a minimal x86-64 ELF shared object with a single
// PT_LOAD segment mapping the whole file at virtual address 0 and a
// PT_DYNAMIC segment with a SysV DT_HASH table, so pfelf.File.LookupSymbol
// and SymbolData find the given symbols. The same symbol table is also
// described by a .symtab section, so pfelf.File.VisitSymbols finds them too.
func buildTestELF(t *testing.T, syms []testSymbol) []byte {
	t.Helper()

	const (
		ehdrSize = 64
		phdrSize = 56
		numPhdrs = 2
		shdrSize = 64
		numShdrs = 4
		symSize  = 24
		dynSize  = 16
	)

	// String table: index 0 is the empty name.
	strtab := []byte{0}
	nameOff := make([]uint32, len(syms))
	for i, s := range syms {
		nameOff[i] = uint32(len(strtab))
		strtab = append(strtab, s.name...)
		strtab = append(strtab, 0)
	}
	shstrtab := []byte("\x00.symtab\x00.strtab\x00.shstrtab\x00")

	numSyms := uint32(len(syms) + 1) // plus the null symbol
	dynamicOff := uint64(ehdrSize + numPhdrs*phdrSize)
	numDyn := uint64(6)
	hashOff := dynamicOff + numDyn*dynSize
	// nbucket, nchain, one bucket, nchain chain entries
	hashSize := uint64(4 * (2 + 1 + numSyms))
	symtabOff := (hashOff + hashSize + 7) &^ 7
	strtabOff := symtabOff + uint64(numSyms)*symSize
	shstrtabOff := strtabOff + uint64(len(strtab))
	dataOff := (shstrtabOff + uint64(len(shstrtab)) + 7) &^ 7

	dataAddr := make([]uint64, len(syms))
	end := dataOff
	for i, s := range syms {
		dataAddr[i] = end
		end += (uint64(len(s.data)) + 7) &^ 7
	}
	// Keep the file larger than any symbol value so reads stay in the segment.
	end += 8
	shOff := end
	loadSize := end
	end += numShdrs * shdrSize

	buf := make([]byte, end)
	le := binary.LittleEndian

	// ELF header
	copy(buf, elf.ELFMAG)
	buf[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	buf[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	buf[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	le.PutUint16(buf[16:], uint16(elf.ET_DYN))
	le.PutUint16(buf[18:], uint16(elf.EM_X86_64))
	le.PutUint32(buf[20:], uint32(elf.EV_CURRENT))
	le.PutUint64(buf[32:], ehdrSize) // e_phoff
	le.PutUint64(buf[40:], shOff)    // e_shoff
	le.PutUint16(buf[52:], ehdrSize) // e_ehsize
	le.PutUint16(buf[54:], phdrSize) // e_phentsize
	le.PutUint16(buf[56:], numPhdrs) // e_phnum
	le.PutUint16(buf[58:], shdrSize) // e_shentsize
	le.PutUint16(buf[60:], numShdrs) // e_shnum
	le.PutUint16(buf[62:], 3)        // e_shstrndx

	putPhdr := func(idx int, typ elf.ProgType, flags elf.ProgFlag, off, size uint64) {
		p := buf[ehdrSize+idx*phdrSize:]
		le.PutUint32(p[0:], uint32(typ))
		le.PutUint32(p[4:], uint32(flags))
		le.PutUint64(p[8:], off)   // p_offset
		le.PutUint64(p[16:], off)  // p_vaddr
		le.PutUint64(p[24:], off)  // p_paddr
		le.PutUint64(p[32:], size) // p_filesz
		le.PutUint64(p[40:], size) // p_memsz
		le.PutUint64(p[48:], 8)    // p_align
	}
	putPhdr(0, elf.PT_LOAD, elf.PF_R|elf.PF_W, 0, loadSize)
	putPhdr(1, elf.PT_DYNAMIC, elf.PF_R|elf.PF_W, dynamicOff, numDyn*dynSize)

	putShdr := func(idx int, name uint32, typ elf.SectionType, off, size uint64,
		link uint32, entsize uint64) {
		p := buf[shOff+uint64(idx)*shdrSize:]
		le.PutUint32(p[0:], name)
		le.PutUint32(p[4:], uint32(typ))
		le.PutUint64(p[16:], off) // sh_addr
		le.PutUint64(p[24:], off) // sh_offset
		le.PutUint64(p[32:], size)
		le.PutUint32(p[40:], link)
		le.PutUint64(p[48:], 1) // sh_addralign
		le.PutUint64(p[56:], entsize)
	}
	putShdr(1, 1, elf.SHT_SYMTAB, symtabOff, uint64(numSyms)*symSize, 2, symSize)
	putShdr(2, 9, elf.SHT_STRTAB, strtabOff, uint64(len(strtab)), 0, 0)
	putShdr(3, 17, elf.SHT_STRTAB, shstrtabOff, uint64(len(shstrtab)), 0, 0)

	// Dynamic section
	dyn := buf[dynamicOff:]
	for i, d := range []struct {
		tag elf.DynTag
		val uint64
	}{
		{elf.DT_HASH, hashOff},
		{elf.DT_STRTAB, strtabOff},
		{elf.DT_SYMTAB, symtabOff},
		{elf.DT_STRSZ, uint64(len(strtab))},
		{elf.DT_SYMENT, symSize},
		{elf.DT_NULL, 0},
	} {
		le.PutUint64(dyn[i*dynSize:], uint64(d.tag))
		le.PutUint64(dyn[i*dynSize+8:], d.val)
	}

	// SysV hash table with a single bucket holding every symbol in order.
	h := buf[hashOff:]
	le.PutUint32(h[0:], 1)       // nbucket
	le.PutUint32(h[4:], numSyms) // nchain
	le.PutUint32(h[8:], 1)       // bucket[0] -> first real symbol
	for i := uint32(0); i < numSyms; i++ {
		next := i + 1
		if i == 0 || next == numSyms {
			next = 0
		}
		le.PutUint32(h[12+4*i:], next)
	}

	// Symbol table, entry 0 is the null symbol.
	for i, s := range syms {
		e := buf[symtabOff+uint64(i+1)*symSize:]
		le.PutUint32(e[0:], nameOff[i])
		e[4] = byte(elf.ST_INFO(elf.STB_GLOBAL, elf.STT_OBJECT))
		le.PutUint16(e[6:], uint16(elf.SHN_ABS))
		le.PutUint64(e[8:], dataAddr[i])
		le.PutUint64(e[16:], s.size)
		copy(buf[dataAddr[i]:], s.data)
	}
	copy(buf[strtabOff:], strtab)
	copy(buf[shstrtabOff:], shstrtab)

	return buf
}

// loadTestELF runs the BEAM loader on a synthetic ELF named beam.smp.
func loadTestELF(t *testing.T, syms []testSymbol) (interpreter.Data, error) {
	t.Helper()
	img := buildTestELF(t, syms)
	const name = "/usr/lib/erlang/erts-15.0/bin/beam.smp"
	ref := pfelf.NewReferenceWithOpenFunc(name, nil, func() (*pfelf.File, error) {
		return pfelf.NewFile(bytes.NewReader(img), 0, false)
	})
	defer ref.Close()
	info := interpreter.NewLoaderInfo(0, ref, nil)
	return GetLoader(Config{}).Load(nil, info)
}

func sym(name, data string) testSymbol {
	return testSymbol{name: name, data: []byte(data), size: uint64(len(data))}
}

// beamSymbols returns the symbols the BEAM loader needs for an OTP 27 binary,
// with entries in override replacing the default of the same name.
func beamSymbols(override ...testSymbol) []testSymbol {
	u64 := func(name string, v uint64) testSymbol {
		return sym(name, string(binary.LittleEndian.AppendUint64(nil, v)))
	}
	syms := []testSymbol{
		sym("etp_otp_release", "27\x00"),
		sym("etp_erts_version", "15.0\x00"),
		u64("r", 0),
		sym("the_active_code_index", "\x00\x00\x00\x00"),
		{name: "erts_atom_table", data: make([]byte, 128), size: 128},
		u64("etp_ptr_mask", 0xfffffffffffffffc),
		u64("etp_header_subtag_mask", 0x3f),
		u64("etp_heap_bits_subtag", 0x24),
		u64("beam_normal_exit", 0),
	}
	for _, o := range override {
		for i := range syms {
			if syms[i].name == o.name {
				syms[i] = o
			}
		}
	}
	return syms
}

func TestBuildTestELF(t *testing.T) {
	img := buildTestELF(t, beamSymbols())
	ef, err := pfelf.NewFile(bytes.NewReader(img), 0, false)
	require.NoError(t, err)
	defer ef.Close()

	s, data, err := ef.SymbolData("etp_otp_release", 4)
	require.NoError(t, err)
	assert.Equal(t, uint64(3), s.Size)
	assert.Equal(t, []byte("27\x00"), data)

	_, data, err = ef.SymbolData("etp_erts_version", 64)
	require.NoError(t, err)
	assert.Equal(t, []byte("15.0\x00"), data)

	found := false
	require.NoError(t, ef.VisitSymbols(func(s libpf.Symbol) bool {
		found = s.Name == "r"
		return !found
	}))
	assert.True(t, found, "symbol r not visible in .symtab")
}

// TestLoaderValid checks that the synthetic ELF is accepted as OTP 27.
func TestLoaderValid(t *testing.T) {
	data, err := loadTestELF(t, beamSymbols())
	require.NoError(t, err)
	d, ok := data.(*beamData)
	require.True(t, ok)
	assert.Equal(t, uint8(27), d.otpRelease)
	assert.Equal(t, "15.0", d.ertsVersion)
	assert.Equal(t, "BEAM OTP 27, ERTS 15.0", d.String())
}

// TestLoaderMalformedVersionSymbols checks that malformed etp_otp_release and
// etp_erts_version symbols make the loader return an error instead of
// panicking or silently using a truncated value
// (grafana/opentelemetry-ebpf-profiler#131).
func TestLoaderMalformedVersionSymbols(t *testing.T) {
	tests := map[string]struct {
		override testSymbol
		// errContains is a substring of the expected loader error.
		errContains string
	}{
		"zero-size etp_otp_release": {
			override:    testSymbol{name: "etp_otp_release", data: []byte("27\x00"), size: 0},
			errContains: "etp_otp_release",
		},
		"zero-size etp_erts_version": {
			override:    testSymbol{name: "etp_erts_version", data: []byte("15.0\x00"), size: 0},
			errContains: "etp_erts_version",
		},
		"etp_otp_release without NUL terminator": {
			override:    sym("etp_otp_release", "27"),
			errContains: "etp_otp_release",
		},
		"etp_erts_version without NUL terminator": {
			override:    sym("etp_erts_version", "15.0"),
			errContains: "etp_erts_version",
		},
		"etp_otp_release not terminated within the 4 byte read": {
			override:    sym("etp_otp_release", "0027\x00"),
			errContains: "etp_otp_release",
		},
		"etp_erts_version not terminated within the 64 byte read": {
			override:    sym("etp_erts_version", strings.Repeat("1", 64)+"\x00"),
			errContains: "etp_erts_version",
		},
		"empty etp_otp_release string": {
			override:    sym("etp_otp_release", "\x00"),
			errContains: "etp_otp_release",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var (
				data interpreter.Data
				err  error
			)
			require.NotPanics(t, func() {
				data, err = loadTestELF(t, beamSymbols(tc.override))
			})
			assert.Nil(t, data)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.errContains)
		})
	}
}

// TestLoaderHugeSymbolSize checks that a version symbol whose st_size does not
// fit in an int is read up to the loader's cap instead of failing or panicking.
func TestLoaderHugeSymbolSize(t *testing.T) {
	for _, name := range []string{"etp_otp_release", "etp_erts_version"} {
		t.Run(name, func(t *testing.T) {
			s := sym(name, map[string]string{
				"etp_otp_release":  "27\x00",
				"etp_erts_version": "15.0\x00",
			}[name])
			s.size = 1 << 63
			var (
				data interpreter.Data
				err  error
			)
			require.NotPanics(t, func() {
				data, err = loadTestELF(t, beamSymbols(s))
			})
			require.NoError(t, err)
			assert.Equal(t, "BEAM OTP 27, ERTS 15.0", data.(*beamData).String())
		})
	}
}
