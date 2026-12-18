// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"debug/elf"
	"encoding/binary"
	"io"
	"regexp"
	"slices"
)

const (
	// mongodVersionFunc is the method MongoDB's version_impl.cpp answers
	// version() from. Through 8.0.4 its body loads the address of the
	// version string.
	mongodVersionFunc = "_ZNK5mongo12_GLOBAL__N_123InterpolatedVersionInfo7versionEv"
	// mongodVersionInit is the static initializer of the same file. Later
	// 8.0 builds load the string there, with about 25 others, and version()
	// only reads a field the initializer filled.
	mongodVersionInit = "_GLOBAL__sub_I_version_impl.cpp"

	// maxSymbolFuncSize bounds the function body that is decoded.
	maxSymbolFuncSize = 64 << 10
	// maxVersionStringLen bounds how far a referenced string is read.
	maxVersionStringLen = 32
)

// symbolVersionShape is what a released mongod's version looks like.
var symbolVersionShape = regexp.MustCompile(`^\d+\.\d+\.\d+(-rc\d+)?$`)

// mongodSymbolVersion reads the version of a mongod from its ELF symbol
// table, which works for 4.4 to 8.0 where the byte pattern only finds 4.2 to
// 6.0. MongoDB's released binaries keep .symtab. Two functions are looked
// at, the version() method first, the initializer only when version() has
// no reference to a version-shaped string. The result is taken only when
// exactly one distinct such string is referenced: a wrong version is worse
// than none, so anything unexpected gives none.
//
// Symbols() loads the whole table, about 7 MB and 280k symbols, which is
// acceptable only because this runs solely for files named mongod.
func mongodSymbolVersion(r io.ReaderAt) (string, bool) {
	f, err := elf.NewFile(r)
	if err != nil {
		return "", false
	}
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return "", false
	}
	if f.Machine != elf.EM_X86_64 && f.Machine != elf.EM_AARCH64 {
		return "", false
	}
	syms, err := f.Symbols()
	if err != nil {
		return "", false
	}
	var versionFn, initFn *elf.Symbol
	for i := range syms {
		switch syms[i].Name {
		case mongodVersionFunc:
			versionFn = &syms[i]
		case mongodVersionInit:
			initFn = &syms[i]
		}
	}
	for _, fn := range []*elf.Symbol{versionFn, initFn} {
		if fn == nil || elf.ST_TYPE(fn.Info) != elf.STT_FUNC {
			continue
		}
		versions, ok := referencedVersions(f, *fn)
		if !ok {
			return "", false
		}
		switch len(versions) {
		case 0:
			continue
		case 1:
			return versions[0], true
		}
		return "", false
	}
	return "", false
}

// referencedVersions returns the distinct version-shaped strings the
// address-loading instructions of fn point at.
func referencedVersions(f *elf.File, fn elf.Symbol) ([]string, bool) {
	if fn.Size == 0 || fn.Size > maxSymbolFuncSize {
		return nil, false
	}
	body, ok := readAt(f, fn.Value, int(fn.Size), true)
	if !ok {
		return nil, false
	}
	var targets []uint64
	switch f.Machine {
	case elf.EM_X86_64:
		targets = leaTargets(body, fn.Value)
	case elf.EM_AARCH64:
		targets = adrpAddTargets(body, fn.Value)
	}
	var versions []string
	for _, t := range targets {
		s, ok := readCString(f, t)
		if !ok || !symbolVersionShape.MatchString(s) {
			continue
		}
		if !slices.Contains(versions, s) {
			versions = append(versions, s)
		}
	}
	return versions, true
}

// leaTargets decodes the x86-64 form lea reg,[rip+disp32]: opcode 0x8d, a
// ModRM byte with mod 00 and r/m 101, and a displacement relative to the end
// of the six-byte instruction without its REX prefix.
func leaTargets(body []byte, addr uint64) []uint64 {
	var out []uint64
	for j := 0; j+6 <= len(body); j++ {
		if body[j] == 0x8d && body[j+1]&0xc7 == 0x05 {
			disp := int32(binary.LittleEndian.Uint32(body[j+2:]))
			out = append(out, addr+uint64(j)+6+uint64(int64(disp)))
		}
	}
	return out
}

// adrpAddTargets decodes the aarch64 pair adrp xN, page / add xM, xN, #imm12
// that builds an address, tracking the page each register holds.
func adrpAddTargets(body []byte, addr uint64) []uint64 {
	var out []uint64
	var page [32]uint64
	var have [32]bool
	for j := 0; j+4 <= len(body); j += 4 {
		w := binary.LittleEndian.Uint32(body[j:])
		switch {
		case w&0x9f000000 == 0x90000000: // adrp
			imm := int64(w>>5&0x7ffff)<<2 | int64(w>>29&3)
			if imm&(1<<20) != 0 {
				imm -= 1 << 21
			}
			rd := w & 31
			page[rd] = (addr+uint64(j))&^0xfff + uint64(imm<<12)
			have[rd] = true
		case w&0xffc00000 == 0x91000000: // add xd, xn, #imm12
			if rn := w >> 5 & 31; have[rn] {
				out = append(out, page[rn]+uint64(w>>10&0xfff))
			}
		}
	}
	return out
}

// readAt reads n bytes at virtual address addr from the allocated section
// that holds it, all of them from that one section. With exact false, fewer
// are returned at the end of the section.
func readAt(f *elf.File, addr uint64, n int, exact bool) ([]byte, bool) {
	for _, s := range f.Sections {
		if s.Flags&elf.SHF_ALLOC == 0 || s.Type == elf.SHT_NOBITS || s.Flags&elf.SHF_COMPRESSED != 0 {
			continue
		}
		if addr < s.Addr || addr >= s.Addr+s.Size {
			continue
		}
		off := addr - s.Addr
		if avail := s.Size - off; uint64(n) > avail {
			if exact {
				return nil, false
			}
			n = int(avail)
		}
		buf := make([]byte, n)
		if _, err := s.ReadAt(buf, int64(off)); err != nil {
			return nil, false
		}
		return buf, true
	}
	return nil, false
}

// readCString reads the NUL-terminated string at addr, which has to end
// within maxVersionStringLen bytes.
func readCString(f *elf.File, addr uint64) (string, bool) {
	buf, ok := readAt(f, addr, maxVersionStringLen+1, false)
	if !ok {
		return "", false
	}
	for i, c := range buf {
		if c == 0 {
			return string(buf[:i]), true
		}
	}
	return "", false
}
