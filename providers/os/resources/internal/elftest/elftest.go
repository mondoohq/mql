// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package elftest builds minimal ELF files for tests.
package elftest

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// Build writes a minimal little-endian ELF64 executable whose dynamic section
// lists needed as DT_NEEDED entries, the shape `readelf -d` shows for a
// dynamically linked binary such as useradd.
func Build(t testing.TB, needed ...string) []byte {
	t.Helper()
	return BuildFile(t, File{Needed: needed})
}

// File describes the parts of a shared object that BuildFile writes.
type File struct {
	// Needed are the DT_NEEDED entries of the dynamic section.
	Needed []string
	// Exports are the names of the functions the dynamic symbol table
	// defines, as `nm -D --defined-only` lists them.
	Exports []string
	// Rodata are the NUL-terminated strings of the .rodata section.
	Rodata []string
}

// BuildFile writes a minimal little-endian ELF64 shared object with the
// dynamic section, dynamic symbols and read-only strings of f.
func BuildFile(t testing.TB, f File) []byte {
	t.Helper()
	dynstr := []byte{0}
	addStr := func(s string) uint32 {
		off := uint32(len(dynstr))
		dynstr = append(append(dynstr, s...), 0)
		return off
	}

	var dyn []elf.Dyn64
	for _, lib := range f.Needed {
		dyn = append(dyn, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: uint64(addStr(lib))})
	}
	dyn = append(dyn, elf.Dyn64{Tag: int64(elf.DT_NULL)})

	// section indexes: 1 .dynstr, 2 .dynamic, 3 .dynsym, 4 .rodata, 5 .shstrtab
	const rodataIndex = 4
	syms := []elf.Sym64{{}}
	for _, name := range f.Exports {
		syms = append(syms, elf.Sym64{
			Name:  addStr(name),
			Info:  elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC),
			Shndx: rodataIndex,
		})
	}

	var rodata []byte
	for _, s := range f.Rodata {
		rodata = append(append(rodata, s...), 0)
	}

	shstr := []byte("\x00.dynstr\x00.dynamic\x00.dynsym\x00.rodata\x00.shstrtab\x00")

	var dynBuf, symBuf bytes.Buffer
	require.NoError(t, binary.Write(&dynBuf, binary.LittleEndian, dyn))
	require.NoError(t, binary.Write(&symBuf, binary.LittleEndian, syms))

	const ehsize, shentsize = 64, 64
	dynstrOff := uint64(ehsize)
	dynOff := dynstrOff + uint64(len(dynstr))
	symOff := dynOff + uint64(dynBuf.Len())
	rodataOff := symOff + uint64(symBuf.Len())
	shstrOff := rodataOff + uint64(len(rodata))
	shOff := shstrOff + uint64(len(shstr))

	hdr := elf.Header64{
		Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_X86_64), Version: uint32(elf.EV_CURRENT),
		Shoff: shOff, Ehsize: ehsize, Shentsize: shentsize, Shnum: 6, Shstrndx: 5,
	}
	copy(hdr.Ident[:], elf.ELFMAG)
	hdr.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	hdr.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	hdr.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)

	sections := []elf.Section64{
		{},
		{Name: 1, Type: uint32(elf.SHT_STRTAB), Off: dynstrOff, Size: uint64(len(dynstr)), Addralign: 1},
		{Name: 9, Type: uint32(elf.SHT_DYNAMIC), Off: dynOff, Size: uint64(dynBuf.Len()), Link: 1, Entsize: 16, Addralign: 8},
		{Name: 18, Type: uint32(elf.SHT_DYNSYM), Off: symOff, Size: uint64(symBuf.Len()), Link: 1, Info: 1, Entsize: elf.Sym64Size, Addralign: 8},
		{Name: 26, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Off: rodataOff, Size: uint64(len(rodata)), Addralign: 1},
		{Name: 34, Type: uint32(elf.SHT_STRTAB), Off: shstrOff, Size: uint64(len(shstr)), Addralign: 1},
	}

	var out bytes.Buffer
	require.NoError(t, binary.Write(&out, binary.LittleEndian, hdr))
	out.Write(dynstr)
	out.Write(dynBuf.Bytes())
	out.Write(symBuf.Bytes())
	out.Write(rodata)
	out.Write(shstr)
	require.NoError(t, binary.Write(&out, binary.LittleEndian, sections))
	return out.Bytes()
}
