// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The ELF files below are synthetic: a header, .text, .rodata, .symtab,
// .strtab and .shstrtab, laid out at the fixed addresses here. The function
// bodies are the real ones of released mongod binaries; only the
// displacements of the address-loading instructions are re-encoded, to
// point at the strings placed in .rodata.
const (
	synTextAddr   = 0x1000
	synRodataAddr = 0x2000
	synVersionFn  = synTextAddr
	synInitFn     = synTextAddr + 0x100
)

type synSymbol struct {
	name string
	addr uint64
	size uint64
	typ  elf.SymType
}

type synELF struct {
	machine elf.Machine
	text    []byte
	rodata  []byte
	symbols []synSymbol
	noSyms  bool
	// hostile: repeated function symbols whose names all point at one long
	// string without a NUL, and section sizes the headers claim
	repeatSyms   int
	longString   int
	symtabClaim  uint64
	strtabClaim  uint64
	symtabLinkTo uint32
}

func (s synELF) bytes() []byte {
	text := make([]byte, 0x200)
	copy(text, s.text)

	strtab := []byte{0}
	var symtab bytes.Buffer
	symtab.Write(make([]byte, 24))
	for _, sym := range s.symbols {
		name := uint32(len(strtab))
		strtab = append(strtab, sym.name...)
		strtab = append(strtab, 0)
		_ = binary.Write(&symtab, binary.LittleEndian, struct {
			Name  uint32
			Info  uint8
			Other uint8
			Shndx uint16
			Value uint64
			Size  uint64
		}{name, uint8(sym.typ), 0, 1, sym.addr, sym.size})
	}
	if s.repeatSyms > 0 {
		off := uint32(len(strtab))
		strtab = append(strtab, bytes.Repeat([]byte("A"), s.longString)...)
		for range s.repeatSyms {
			_ = binary.Write(&symtab, binary.LittleEndian, struct {
				Name  uint32
				Info  uint8
				Other uint8
				Shndx uint16
				Value uint64
				Size  uint64
			}{off, uint8(elf.STT_FUNC), 0, 1, synTextAddr, 16})
		}
	}
	shstr := []byte("\x00.text\x00.rodata\x00.symtab\x00.strtab\x00.shstrtab\x00")
	nameOf := func(n string) uint32 { return uint32(bytes.Index(shstr, []byte("\x00"+n+"\x00")) + 1) }

	var body bytes.Buffer
	body.Write(make([]byte, 64))
	place := func(b []byte) uint64 { off := uint64(body.Len()); body.Write(b); return off }
	textOff := place(text)
	rodataOff := place(s.rodata)
	symOff := place(symtab.Bytes())
	strOff := place(strtab)
	shstrOff := place(shstr)
	for body.Len()%8 != 0 {
		body.WriteByte(0)
	}
	shoff := uint64(body.Len())

	type shdr struct {
		Name, Type uint32
		Flags      uint64
		Addr, Off  uint64
		Size       uint64
		Link, Info uint32
		Align, Ent uint64
	}
	hdrs := []shdr{
		{},
		{nameOf(".text"), uint32(elf.SHT_PROGBITS), uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR), synTextAddr, textOff, uint64(len(text)), 0, 0, 16, 0},
		{nameOf(".rodata"), uint32(elf.SHT_PROGBITS), uint64(elf.SHF_ALLOC), synRodataAddr, rodataOff, uint64(len(s.rodata)), 0, 0, 1, 0},
		{nameOf(".symtab"), uint32(elf.SHT_SYMTAB), 0, 0, symOff, uint64(symtab.Len()), 4, 1, 8, 24},
		{nameOf(".strtab"), uint32(elf.SHT_STRTAB), 0, 0, strOff, uint64(len(strtab)), 0, 0, 1, 0},
		{nameOf(".shstrtab"), uint32(elf.SHT_STRTAB), 0, 0, shstrOff, uint64(len(shstr)), 0, 0, 1, 0},
	}
	if s.noSyms {
		// without the symbol table the section is a plain one of no meaning
		hdrs[3].Type = uint32(elf.SHT_PROGBITS)
	}
	if s.symtabClaim != 0 {
		hdrs[3].Size = s.symtabClaim
	}
	if s.strtabClaim != 0 {
		hdrs[4].Size = s.strtabClaim
	}
	if s.symtabLinkTo != 0 {
		hdrs[3].Link = s.symtabLinkTo
	}
	for _, h := range hdrs {
		_ = binary.Write(&body, binary.LittleEndian, h)
	}

	out := body.Bytes()
	copy(out, []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1})
	le := binary.LittleEndian
	le.PutUint16(out[16:], uint16(elf.ET_EXEC))
	le.PutUint16(out[18:], uint16(s.machine))
	le.PutUint32(out[20:], 1)
	le.PutUint64(out[40:], shoff)
	le.PutUint16(out[52:], 64)
	le.PutUint16(out[58:], 64)
	le.PutUint16(out[60:], uint16(len(hdrs)))
	le.PutUint16(out[62:], 5)
	return out
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// withLea re-encodes the displacement of the lea at body[at] (the 0x8d
// byte) to load target when the body starts at addr.
func withLea(body []byte, at int, addr, target uint64) []byte {
	b := bytes.Clone(body)
	binary.LittleEndian.PutUint32(b[at+2:], uint32(int32(int64(target)-int64(addr)-int64(at)-6)))
	return b
}

// withAdrpAdd re-encodes the adrp at word i and the add at word j of body
// to load target when the body starts at addr.
func withAdrpAdd(body []byte, i, j int, addr, target uint64) []byte {
	b := bytes.Clone(body)
	adrp := binary.LittleEndian.Uint32(b[4*i:])
	pages := int64(target&^0xfff) - int64((addr+uint64(4*i))&^0xfff)
	imm := uint32(pages >> 12)
	adrp = adrp&^(3<<29|0x7ffff<<5) | (imm&3)<<29 | (imm>>2&0x7ffff)<<5
	binary.LittleEndian.PutUint32(b[4*i:], adrp)
	add := binary.LittleEndian.Uint32(b[4*j:])
	add = add&^(0xfff<<10) | uint32(target&0xfff)<<10
	binary.LittleEndian.PutUint32(b[4*j:], add)
	return b
}

func identifySyn(t *testing.T, s synELF) Identity {
	t.Helper()
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/usr/bin/mongod", s.bytes(), 0o755))
	return Identify(fs, Binary{Path: "/usr/bin/mongod"})
}

func TestMongodSymbolsVersionFuncX86(t *testing.T) {
	// 7.0.14's version(), as in the released binary
	real := mustHex("488d05aada87feba06000000c3")
	// 8.0.4's version()
	real804 := mustHex("b805000000488d15498263fec3")
	for name, tc := range map[string]struct {
		body    []byte
		at      int
		version string
	}{
		"7.0.14": {real, 1, "7.0.14"},
		"8.0.4":  {real804, 6, "8.0.4"},
	} {
		t.Run(name, func(t *testing.T) {
			id := identifySyn(t, synELF{
				machine: elf.EM_X86_64,
				text:    withLea(tc.body, tc.at, synVersionFn, synRodataAddr+8),
				rodata:  append(make([]byte, 8), []byte(tc.version+"\x00")...),
				symbols: []synSymbol{{mongodVersionFunc, synVersionFn, uint64(len(tc.body)), elf.STT_FUNC}},
			})
			assert.Equal(t, Identity{Name: "mongodb", Version: tc.version, VersionSource: SourceSymbolTable}, id)
		})
	}
}

func TestMongodSymbolsVersionFuncAarch64(t *testing.T) {
	// 7.0.2's version(): adrp x0, movz x1, add x0
	body := mustHex("e04ffff0a10080d200002991c0035fd6")
	id := identifySyn(t, synELF{
		machine: elf.EM_AARCH64,
		text:    withAdrpAdd(body, 0, 2, synVersionFn, synRodataAddr+0x40),
		rodata:  append(make([]byte, 0x40), []byte("7.0.2\x00")...),
		symbols: []synSymbol{{mongodVersionFunc, synVersionFn, uint64(len(body)), elf.STT_FUNC}},
	})
	assert.Equal(t, Identity{Name: "mongodb", Version: "7.0.2", VersionSource: SourceSymbolTable}, id)
}

// initBody is a static initializer loading the strings at the offsets, with
// the lea of x86-64.
func initBodyX86(offsets ...uint64) []byte {
	var b []byte
	for _, o := range offsets {
		b = append(b, withLea(mustHex("488d0500000000"), 1, synInitFn+uint64(len(b)), synRodataAddr+o)...)
	}
	return append(b, 0xc3)
}

func TestMongodSymbolsInitializer(t *testing.T) {
	// 8.0.13's version() only reads a field
	versionBody := mustHex("488b4708488b5710c3")
	rodata := []byte("tcmalloc\x00" + "8.0.13\x00" + "0123456789abcdef\x00" + "8.5.0-rc1x\x00" + "7.81.0\x00")
	off := func(s string) uint64 { return uint64(bytes.Index(rodata, []byte(s))) }
	run := func(offsets ...uint64) Identity {
		init := initBodyX86(offsets...)
		return identifySyn(t, synELF{
			machine: elf.EM_X86_64,
			text:    append(append(bytes.Clone(versionBody), make([]byte, 0x100-len(versionBody))...), init...),
			rodata:  rodata,
			symbols: []synSymbol{
				{mongodVersionFunc, synVersionFn, uint64(len(versionBody)), elf.STT_FUNC},
				{mongodVersionInit, synInitFn, uint64(len(init)), elf.STT_FUNC},
			},
		})
	}

	t.Run("one version-shaped string among others", func(t *testing.T) {
		id := run(off("tcmalloc"), off("8.0.13"), off("0123456789abcdef"), off("8.5.0-rc1x"))
		assert.Equal(t, Identity{Name: "mongodb", Version: "8.0.13", VersionSource: SourceSymbolTable}, id)
	})
	t.Run("two different version-shaped strings", func(t *testing.T) {
		assert.Equal(t, Identity{Name: "mongodb"}, run(off("8.0.13"), off("7.81.0")))
	})
	t.Run("the same string twice is one version", func(t *testing.T) {
		id := run(off("8.0.13"), off("8.0.13"))
		assert.Equal(t, "8.0.13", id.Version)
	})
	t.Run("no version-shaped string", func(t *testing.T) {
		assert.Equal(t, Identity{Name: "mongodb"}, run(off("tcmalloc")))
	})
}

func TestMongodSymbolsRejected(t *testing.T) {
	body := withLea(mustHex("488d05aada87feba06000000c3"), 1, synVersionFn, synRodataAddr)
	good := synELF{
		machine: elf.EM_X86_64,
		text:    body,
		rodata:  []byte("7.0.14\x00"),
		symbols: []synSymbol{{mongodVersionFunc, synVersionFn, uint64(len(body)), elf.STT_FUNC}},
	}
	require.Equal(t, "7.0.14", identifySyn(t, good).Version)

	for name, mutate := range map[string]func(s *synELF){
		"other machine":  func(s *synELF) { s.machine = elf.EM_386 },
		"symbol missing": func(s *synELF) { s.symbols = nil },
		"size zero":      func(s *synELF) { s.symbols = []synSymbol{{mongodVersionFunc, synVersionFn, 0, elf.STT_FUNC}} },
		"size too large": func(s *synELF) {
			s.symbols = []synSymbol{{mongodVersionFunc, synVersionFn, maxSymbolFuncSize + 1, elf.STT_FUNC}}
		},
		"not a function": func(s *synELF) {
			s.symbols = []synSymbol{{mongodVersionFunc, synVersionFn, uint64(len(body)), elf.STT_OBJECT}}
		},
		"target outside sections": func(s *synELF) { s.text = withLea(body, 1, synVersionFn, 0x900000) },
		"string not terminated":   func(s *synELF) { s.rodata = bytes.Repeat([]byte("7.0.14"), 20) },
	} {
		t.Run(name, func(t *testing.T) {
			s := good
			mutate(&s)
			assert.Equal(t, Identity{Name: "mongodb"}, identifySyn(t, s))
		})
	}
}

func TestMongodWithoutSymbolsFallsBackToPattern(t *testing.T) {
	// 6.0.19's strings in an ELF whose symbol table is gone
	rodata := []byte("tConfig\x00outputConfig\x006.0.19\x00tcmalloc\x00mozjs\x00EnableVersionInfo\x00")
	id := identifySyn(t, synELF{machine: elf.EM_X86_64, rodata: rodata, noSyms: true})
	assert.Equal(t, Identity{Name: "mongodb", Version: "6.0.19", VersionSource: SourceVersionString}, id)

	// and a file that is no ELF at all, already covered by the pattern tests
	fs := memFS(t, map[string]string{"/usr/bin/mongod": string(rodata)})
	assert.Equal(t, "6.0.19", Identify(fs, Binary{Path: "/usr/bin/mongod"}).Version)
}

func TestMongodSymbolsInitializerNeedsVersionFunc(t *testing.T) {
	rodata := []byte("8.0.13\x00")
	init := initBodyX86(0)
	text := append(make([]byte, 0x100), init...)
	s := synELF{
		machine: elf.EM_X86_64,
		text:    text,
		rodata:  rodata,
		symbols: []synSymbol{{mongodVersionInit, synInitFn, uint64(len(init)), elf.STT_FUNC}},
	}
	assert.Equal(t, Identity{Name: "mongodb"}, identifySyn(t, s))

	// with version() present the same initializer is read
	s.symbols = append(s.symbols, synSymbol{mongodVersionFunc, synVersionFn, 9, elf.STT_FUNC})
	assert.Equal(t, "8.0.13", identifySyn(t, s).Version)
}

func TestMongodSymbolsHostileTables(t *testing.T) {
	body := withLea(mustHex("488d05aada87feba06000000c3"), 1, synVersionFn, synRodataAddr)
	good := synELF{
		machine: elf.EM_X86_64,
		text:    body,
		rodata:  []byte("7.0.14\x00"),
		symbols: []synSymbol{{mongodVersionFunc, synVersionFn, uint64(len(body)), elf.STT_FUNC}},
	}
	require.Equal(t, "7.0.14", identifySyn(t, good).Version)

	t.Run("many symbols on one long string", func(t *testing.T) {
		s := good
		s.symbols = nil
		s.repeatSyms = 100_000
		s.longString = 8 << 20
		start := time.Now()
		id := identifySyn(t, s)
		assert.Less(t, time.Since(start), 5*time.Second)
		assert.Equal(t, Identity{Name: "mongodb"}, id)
	})
	t.Run("symtab over the cap", func(t *testing.T) {
		s := good
		s.symtabClaim = maxSymtabSize + elfSymSize
		assert.Equal(t, Identity{Name: "mongodb"}, identifySyn(t, s))
	})
	t.Run("strtab over the cap", func(t *testing.T) {
		s := good
		s.strtabClaim = maxStrtabSize + 1
		assert.Equal(t, Identity{Name: "mongodb"}, identifySyn(t, s))
	})
	t.Run("symtab size not a multiple of an entry", func(t *testing.T) {
		s := good
		s.symtabClaim = 25
		assert.Equal(t, Identity{Name: "mongodb"}, identifySyn(t, s))
	})
	t.Run("link out of range", func(t *testing.T) {
		s := good
		s.symtabLinkTo = 99
		assert.Equal(t, Identity{Name: "mongodb"}, identifySyn(t, s))
	})
	t.Run("link to a section that is no string table", func(t *testing.T) {
		s := good
		s.symtabLinkTo = 1
		assert.Equal(t, Identity{Name: "mongodb"}, identifySyn(t, s))
	})
}

func TestAdrpAddTargetsStalePage(t *testing.T) {
	adrpX0 := mustHex("e04ffff0") // adrp x0, page
	bl := make([]byte, 4)
	binary.LittleEndian.PutUint32(bl, 0x94000010)
	add16 := mustHex("00402091") // add x0, x0, #16
	body := slices.Concat(adrpX0, bl, add16)
	assert.Empty(t, adrpAddTargets(body, synVersionFn))
	// without the call the pair is decoded
	assert.Len(t, adrpAddTargets(slices.Concat(adrpX0, add16), synVersionFn), 1)
	// the sum is not a page: a second add on it gives nothing
	assert.Len(t, adrpAddTargets(slices.Concat(adrpX0, add16, add16), synVersionFn), 1)
}

func TestMongodSymbolsRejectsRelocatableType(t *testing.T) {
	body := withLea(mustHex("488d05aada87feba06000000c3"), 1, synVersionFn, synRodataAddr)
	data := synELF{
		machine: elf.EM_X86_64,
		text:    body,
		rodata:  []byte("7.0.14\x00"),
		symbols: []synSymbol{{mongodVersionFunc, synVersionFn, uint64(len(body)), elf.STT_FUNC}},
	}.bytes()
	binary.LittleEndian.PutUint16(data[16:], uint16(elf.ET_REL))
	_, ok := mongodSymbolVersion(bytes.NewReader(data))
	assert.False(t, ok)
}

func TestPerconaMongodSymbols(t *testing.T) {
	// 8.0.40-17 of Percona's tarball: the initializer loads the release
	// string, version() only reads a field
	versionBody := mustHex("488b4708488b5710c3")
	rodata := []byte("tcmalloc\x00" + "8.0.40-17\x00" + "7.81.0\x00")
	off := func(s string) uint64 { return uint64(bytes.Index(rodata, []byte(s))) }
	run := func(offsets ...uint64) Identity {
		init := initBodyX86(offsets...)
		return identifySyn(t, synELF{
			machine: elf.EM_X86_64,
			text:    append(append(bytes.Clone(versionBody), make([]byte, 0x100-len(versionBody))...), init...),
			rodata:  rodata,
			symbols: []synSymbol{
				{mongodVersionFunc, synVersionFn, uint64(len(versionBody)), elf.STT_FUNC},
				{mongodVersionInit, synInitFn, uint64(len(init)), elf.STT_FUNC},
			},
		})
	}
	assert.Equal(t, Identity{Name: "percona-server-mongodb", Version: "8.0.40-17", VersionSource: SourceSymbolTable},
		run(off("tcmalloc"), off("8.0.40-17")))
	// still exactly one distinct accepted string
	assert.Equal(t, Identity{Name: "mongodb"}, run(off("8.0.40-17"), off("7.81.0")))
}

func TestSymbolVersionShape(t *testing.T) {
	for v, want := range map[string]bool{
		"8.0.40": true, "8.0.0-rc3": true, "8.0.40-17": true,
		"8.0.40-": false, "8.0.40-17-1": false, "8.0.40-rc": false, "8.0": false, "8.5.0-rc1x": false,
	} {
		assert.Equal(t, want, symbolVersionShape.MatchString(v), v)
	}
}
