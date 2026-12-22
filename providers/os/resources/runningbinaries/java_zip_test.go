// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The archives below are built by the tests. What matters is how much of the
// file is read and allocated, which a recording ReaderAt says.

type readRange struct{ off, n int64 }

type recordingReaderAt struct {
	ra    io.ReaderAt
	mu    sync.Mutex
	reads []readRange
}

func (c *recordingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.ra.ReadAt(p, off)
	c.mu.Lock()
	c.reads = append(c.reads, readRange{off, int64(n)})
	c.mu.Unlock()
	return n, err
}

func (c *recordingReaderAt) total() int64 {
	var t int64
	for _, r := range c.reads {
		t += r.n
	}
	return t
}

// overlapping is the number of reads that touch [off, off+n).
func (c *recordingReaderAt) overlapping(off, n int64) int {
	k := 0
	for _, r := range c.reads {
		if r.off < off+n && off < r.off+r.n {
			k++
		}
	}
	return k
}

func le16(b []byte, v uint16) []byte { return binary.LittleEndian.AppendUint16(b, v) }
func le32(b []byte, v uint32) []byte { return binary.LittleEndian.AppendUint32(b, v) }

// centralHeader is a directory header of an entry whose local header is at off.
func centralHeader(name string, method uint16, csize, usize, off uint32) []byte {
	b := le32(nil, 0x02014b50)
	b = le16(b, 20)
	b = le16(b, 20)
	b = le16(b, 0)
	b = le16(b, method)
	b = le16(b, 0)
	b = le16(b, 0)
	b = le32(b, 0)
	b = le32(b, csize)
	b = le32(b, usize)
	b = le16(b, uint16(len(name)))
	b = le16(b, 0)
	b = le16(b, 0)
	b = le16(b, 0)
	b = le16(b, 0)
	b = le32(b, 0)
	b = le32(b, off)
	return append(b, name...)
}

func endRecord(records uint16, dirSize, dirOff uint32, comment string) []byte {
	b := le32(nil, 0x06054b50)
	b = le16(b, 0)
	b = le16(b, 0)
	b = le16(b, records)
	b = le16(b, records)
	b = le32(b, dirSize)
	b = le32(b, dirOff)
	b = le16(b, uint16(len(comment)))
	return append(b, comment...)
}

func clone(b []byte) []byte { return append([]byte(nil), b...) }

// withLimits sets the limits of ordinary archives for a test and puts them back.
func withLimits(t *testing.T, lim zipLimits) {
	old := ordinaryZip
	ordinaryZip = lim
	t.Cleanup(func() { ordinaryZip = old })
}

func openEntries(t *testing.T, data []byte, names ...string) (map[string][]byte, *recordingReaderAt) {
	t.Helper()
	ra := &recordingReaderAt{ra: bytes.NewReader(data)}
	zr := boundedZip(ra, int64(len(data)), ordinaryZip)
	if zr == nil {
		return nil, ra
	}
	got, _ := readZipEntries(zr, names)
	return got, ra
}

func TestBoundedZipReadsTheEntry(t *testing.T) {
	entries := map[string]string{"META-INF/MANIFEST.MF": "Main-Class: x\n", "version.properties": "project.version=1.2.3\n"}
	for i := range 3000 {
		entries["lib/a"+strconv.Itoa(i)+".class"] = strings.Repeat("c", 200)
	}
	withLimits(t, zipLimits{dir: 1 << 20, entries: 8192, slack: 4 << 20})
	data := jarBytes(t, entries)
	got, ra := openEntries(t, data, "version.properties")
	assert.Equal(t, "project.version=1.2.3\n", string(got["version.properties"]))
	assert.Less(t, ra.total(), int64(len(data))/2+zipTailWindow)
}

func TestBoundedZipRefusesALyingDirectory(t *testing.T) {
	h := centralHeader("", 0, 0, 0, 0)
	n := 5000
	// many empty-named headers, the end record claims 3 of them: archive/zip
	// alone reads every header it finds (65536*30+3 of them allocate 500 MB)
	data := append(bytes.Repeat(h, n), endRecord(3, uint32(3*len(h)), 0, "")...)
	require.Greater(t, len(data), zipTailWindow)
	got, ra := openEntries(t, data, "x")
	assert.Nil(t, got, "the directory does not end where the end record says")
	assert.LessOrEqual(t, ra.total(), int64(zipTailWindow), "only the end of the file is read")

	// an honest size and offset with a wrong count
	got, _ = openEntries(t, append(bytes.Repeat(h, n), endRecord(3, uint32(n*len(h)), 0, "")...), "x")
	assert.Nil(t, got)

	honest := append(bytes.Repeat(h, n), endRecord(uint16(n), uint32(n*len(h)), 0, "")...)
	got, _ = openEntries(t, honest, "x")
	assert.NotNil(t, got, "the same directory, with the right numbers")
	t.Run("more entries than the limit", func(t *testing.T) {
		withLimits(t, zipLimits{dir: 1 << 20, entries: 100, slack: 4 << 20})
		got, _ := openEntries(t, honest, "x")
		assert.Nil(t, got)
	})
	t.Run("a directory over the limit", func(t *testing.T) {
		withLimits(t, zipLimits{dir: int64(n*len(h)) - 1, entries: 8192, slack: 4 << 20})
		got, ra := openEntries(t, honest, "x")
		assert.Nil(t, got)
		assert.LessOrEqual(t, ra.total(), int64(zipTailWindow))
	})
}

func TestBoundedZipDirectoryThatRunsPastItsEnd(t *testing.T) {
	h := centralHeader("name", 0, 0, 0, 0)
	// the last header says its name is longer than what is left
	bad := clone(h)
	binary.LittleEndian.PutUint16(bad[28:], 500)
	dir := append(bytes.Repeat(h, 10), bad...)
	got, _ := openEntries(t, append(dir, endRecord(11, uint32(len(dir)), 0, "")...), "x")
	assert.Nil(t, got)
	// bytes that are no header inside the directory
	dir = append(bytes.Repeat(h, 10), make([]byte, 46)...)
	got, _ = openEntries(t, append(dir, endRecord(11, uint32(len(dir)), 0, "")...), "x")
	assert.Nil(t, got)
}

// emptyBlocks is the data of a deflate stream that never ends: non-final
// stored blocks of no bytes.
func emptyBlocks(n int) []byte {
	return bytes.Repeat([]byte{0x00, 0x00, 0x00, 0xff, 0xff}, n)
}

func localHeader(name string, method uint16) []byte {
	lh := le32(nil, 0x04034b50)
	lh = le16(lh, 20)
	lh = le16(lh, 0)
	lh = le16(lh, method)
	lh = le16(lh, 0)
	lh = le16(lh, 0)
	lh = le32(lh, 0)
	lh = le32(lh, 0)
	lh = le32(lh, 0)
	lh = le16(lh, uint16(len(name)))
	lh = le16(lh, 0)
	return append(lh, name...)
}

func TestReadZipEntriesTriesEachNameOnce(t *testing.T) {
	// 200 entries of one name that share one local header, whose data is a
	// deflate stream of empty blocks that never ends, and a second wanted name
	// that is not in the archive: only the first is opened
	name := "version.properties"
	var buf bytes.Buffer
	buf.Write(localHeader(name, 8))
	blocks := 20000
	buf.Write(emptyBlocks(blocks))
	csize := uint32(blocks * 5)
	dirOff := buf.Len()
	h := centralHeader(name, 8, csize, 0, 0)
	for range 200 {
		buf.Write(h)
	}
	buf.Write(endRecord(200, uint32(200*len(h)), uint32(dirOff), ""))
	data := buf.Bytes()

	old := maxJarEntry
	maxJarEntry = int64(csize) + 1
	t.Cleanup(func() { maxJarEntry = old })

	ra := &recordingReaderAt{ra: bytes.NewReader(data)}
	zr, err := zip.NewReader(ra, int64(len(data)))
	require.NoError(t, err)
	before := len(ra.reads)
	got, _ := readZipEntries(zr, []string{name, "absent"})
	assert.NotContains(t, got, name)
	// the data of one entry is read once; 200 attempts would read it 200 times
	assert.Less(t, ra.total(), int64(csize)*3, "read %d bytes in %d reads", ra.total(), len(ra.reads)-before)
}

func TestReadZipEntriesSkipsALyingCompressedSize(t *testing.T) {
	// a deflate entry of empty stored blocks whose compressed size is over the
	// cap: opened, flate would read all of it
	name := "version.properties"
	var buf bytes.Buffer
	// the entry lies before the window that the end of the file is read in
	pad := 3 * zipTailWindow
	buf.Write(make([]byte, pad))
	buf.Write(localHeader(name, 8))
	blocks := 20000
	buf.Write(emptyBlocks(blocks))
	// what lies between the entry and the directory is in the window the end
	// of the file is read in, and the entry is not
	buf.Write(make([]byte, 2*zipTailWindow))
	csize := uint32(blocks * 5)
	dirOff := buf.Len()
	h := centralHeader(name, 8, csize, 10, uint32(pad))
	buf.Write(h)
	buf.Write(endRecord(1, uint32(len(h)), uint32(dirOff), ""))
	data := buf.Bytes()

	old := maxJarEntry
	maxJarEntry = int64(csize) - 1
	t.Cleanup(func() { maxJarEntry = old })

	got, ra := openEntries(t, data, name)
	assert.Empty(t, got)
	assert.Less(t, ra.total(), int64(zipTailWindow)+int64(csize)/2, "the %d bytes of the entry are not read", csize)

	// with the cap above the size the entry is opened and read: the test above
	// is about the cap
	maxJarEntry = int64(csize) + 1
	_, ra = openEntries(t, data, name)
	assert.Greater(t, ra.total(), int64(csize)/2)
}

func TestBoundedZipTruncatedAndForgedEnds(t *testing.T) {
	good := jarBytes(t, map[string]string{"a": "b", "version.properties": "v"})
	got, _ := openEntries(t, good, "version.properties")
	require.Contains(t, got, "version.properties")

	for _, cut := range []int{1, 10, 21, 22, len(good) - 5} {
		got, _ := openEntries(t, good[:len(good)-cut], "version.properties")
		assert.Nil(t, got, "cut %d", cut)
	}
	assert.Nil(t, boundedZip(bytes.NewReader([]byte("PK")), 2, ordinaryZip))
	assert.Nil(t, boundedZip(bytes.NewReader(nil), 0, ordinaryZip))

	end := bytes.LastIndex(good, []byte("PK\x05\x06"))
	// archive/zip takes the last end record signature whose comment fits
	got, _ = openEntries(t, append(clone(good), bytes.Repeat([]byte{'z'}, 1000)...), "version.properties")
	assert.Contains(t, got, "version.properties", "trailing bytes with no signature in them")

	withComment := append(clone(good[:end+20]), le16(nil, 1000)...)
	withComment = append(withComment, bytes.Repeat([]byte{'z'}, 1000)...)
	got, _ = openEntries(t, withComment, "version.properties")
	assert.Contains(t, got, "version.properties")

	// an end record inside the comment is the one archive/zip takes
	forged := endRecord(1, 10, 0, "")
	withForged := append(clone(good[:end+20]), le16(nil, uint16(len(forged)+5))...)
	withForged = append(withForged, forged...)
	withForged = append(withForged, make([]byte, 5)...)
	got, _ = openEntries(t, withForged, "version.properties")
	assert.Nil(t, got)

	// a record whose comment is longer than the file
	got, _ = openEntries(t, append(clone(good[:end+20]), le16(nil, 2000)...), "version.properties")
	assert.Nil(t, got)
}

// zip64Archive has more entries than a 16-bit count, so that archive/zip
// writes the ZIP64 records.
func zip64Archive(t *testing.T) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := range 70000 {
		_, err := zw.Create("e/" + strconv.Itoa(i))
		require.NoError(t, err)
	}
	w, err := zw.Create("version.properties")
	require.NoError(t, err)
	_, _ = io.WriteString(w, "project.version=9.9.9\n")
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestBoundedZipZip64(t *testing.T) {
	withLimits(t, zipLimits{dir: 8 << 20, entries: 256 << 10, slack: 4 << 20})
	good := zip64Archive(t)
	got, ra := openEntries(t, good, "version.properties")
	require.Equal(t, "project.version=9.9.9\n", string(got["version.properties"]))

	end := bytes.LastIndex(good, []byte("PK\x05\x06"))
	loc := bytes.LastIndex(good[:end], []byte("PK\x06\x07"))
	rec64 := bytes.LastIndex(good[:loc], []byte("PK\x06\x06"))
	require.Greater(t, rec64, 0)
	dirOff := int64(binary.LittleEndian.Uint64(good[rec64+48:]))
	dirSize := int64(binary.LittleEndian.Uint64(good[rec64+40:]))

	t.Run("what was validated is not read again", func(t *testing.T) {
		// the ZIP64 record, its locator and the directory are each read once,
		// by the check; archive/zip then reads them from the memory they were
		// checked in, so a rewrite after the check is not seen
		assert.Equal(t, 1, ra.overlappingOnly(int64(rec64), zipEnd64Len), "ZIP64 end record")
		assert.Equal(t, 1, ra.overlappingOnly(int64(loc), zipLocatorLen), "locator")
		assert.Equal(t, 1, ra.overlappingOnly(dirOff, dirSize), "directory")
	})

	t.Run("the ZIP64 record far from the end", func(t *testing.T) {
		// the locator says where the record is: not necessarily in the window
		// that the end of the file is read in
		require.Equal(t, rec64+zipEnd64Len, loc)
		far := append(append(clone(good[:rec64+zipEnd64Len]), make([]byte, 2*zipTailWindow)...), good[loc:]...)
		got, ra := openEntries(t, far, "version.properties")
		require.Contains(t, got, "version.properties")
		assert.Equal(t, 1, ra.overlappingOnly(int64(rec64), zipEnd64Len), "read once, by the check")
	})

	mutate := func(at int, v uint64, n int) []byte {
		b := clone(good)
		if n == 8 {
			binary.LittleEndian.PutUint64(b[at:], v)
		} else {
			binary.LittleEndian.PutUint32(b[at:], uint32(v))
		}
		return b
	}
	for name, data := range map[string][]byte{
		"locator offset past the file":      mutate(loc+8, uint64(len(good))+100, 8),
		"locator offset into the directory": mutate(loc+8, 50, 8),
		"locator offset to nothing":         mutate(loc+8, uint64(rec64)-100, 8),
		"locator signature":                 mutate(loc, 0, 4),
		"locator with another disk":         mutate(loc+4, 1, 4),
		"record signature":                  mutate(rec64, 0, 4),
		"directory offset":                  mutate(rec64+48, 4, 8),
		"directory size":                    mutate(rec64+40, 1<<40, 8),
		"entry count":                       mutate(rec64+32, 69999, 8),
		"entry count over the limit":        mutate(rec64+32, 1<<40, 8),
	} {
		got, ra := openEntries(t, data, "version.properties")
		assert.Nil(t, got, name)
		assert.LessOrEqual(t, ra.total(), ordinaryZip.dir+ordinaryZip.slack, name)
	}
	// ZIP64 flagged in the end record and no locator in front of it
	got, _ = openEntries(t, append(clone(good[:loc]), good[end:]...), "version.properties")
	assert.Nil(t, got)

	withLimits(t, zipLimits{dir: 8 << 20, entries: 1000, slack: 4 << 20})
	got, _ = openEntries(t, good, "version.properties")
	assert.Nil(t, got)
}

// overlappingOnly counts the reads that touch the range and are not the read
// of the end of the file, which covers the locator as well.
func (c *recordingReaderAt) overlappingOnly(off, n int64) int {
	k := 0
	for _, r := range c.reads {
		if r.n == zipTailWindow {
			continue
		}
		if r.off < off+n && off < r.off+r.n {
			k++
		}
	}
	return k
}

func TestMappedReaderAtServesStraddlingReadsPiecewise(t *testing.T) {
	file := bytes.Repeat([]byte{'f'}, 100)
	memory := bytes.Repeat([]byte{'m'}, 20)
	ra := &recordingReaderAt{ra: bytes.NewReader(file)}
	m := &mappedReaderAt{budget: &budgetReaderAt{ra: ra, left: 1000}, parts: []mappedPart{{10, memory}}}

	p := make([]byte, 30)
	n, err := m.ReadAt(p, 5)
	require.NoError(t, err)
	assert.Equal(t, 30, n)
	assert.Equal(t, append(append(bytes.Repeat([]byte{'f'}, 5), memory...), bytes.Repeat([]byte{'f'}, 5)...), p)
	// only the bytes outside the part were read from the file
	assert.Equal(t, int64(10), ra.total())
	assert.Equal(t, 0, ra.overlapping(10, 20))

	// a read in the budget's limit fails, beyond the file is an error
	m.budget.left = 3
	_, err = m.ReadAt(make([]byte, 30), 5)
	assert.ErrorIs(t, err, errReadBudget)
	_, err = (&mappedReaderAt{budget: &budgetReaderAt{ra: bytes.NewReader(file), left: 1000}}).ReadAt(make([]byte, 10), 95)
	assert.Error(t, err)
}

// searchEngineJar is an archive shaped like the server jar of a search engine:
// n entries with names of the length of the real ones (a directory entry of
// about 110 bytes each), stored, and the manifest first.
func serverJarShape(t *testing.T, manifest string, n int) []byte {
	return paddedServerJar(t, manifest, n, 0)
}

// paddedServerJar is serverJarShape with a stored entry of pad bytes after the others.
func paddedServerJar(t *testing.T, manifest string, n, pad int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("META-INF/MANIFEST.MF")
	require.NoError(t, err)
	_, err = io.WriteString(w, manifest)
	require.NoError(t, err)
	for i := range n {
		name := "org/opensearch/internal/package" + strconv.Itoa(i%97) + "/SomeLongerClassNameOfAnInternalPackage" + strconv.Itoa(i) + ".class"
		_, err := zw.Create(name)
		require.NoError(t, err)
	}
	if pad > 0 {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: "pad.bin", Method: zip.Store})
		require.NoError(t, err)
		_, err = w.Write(make([]byte, pad))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestTheServerJarsOfTheSearchEnginesAreOrdinaryArchives(t *testing.T) {
	// measured: opensearch-2.19.9.jar 8,207 entries (904,724 bytes of directory),
	// opensearch-3.10.1.jar 9,228 (1,022,656), elasticsearch-8.19.26.jar 9,385
	// (1,063,512), elasticsearch-9.6.0.jar 12,068 (1,382,853)
	for _, tt := range []struct {
		name    string
		entries int
	}{
		{"opensearch-2.19.9", 8207},
		{"opensearch-3.10.1", 9228},
		{"elasticsearch-8.19.26", 9385},
		{"elasticsearch-9.6.0", 12068},
	} {
		t.Run(tt.name, func(t *testing.T) {
			jar := serverJarShape(t, "Manifest-Version: 1.0\nImplementation-Version: 1\n", tt.entries)
			zr, regions := boundedZipRecorded(bytes.NewReader(jar), int64(len(jar)), ordinaryZip)
			require.NotNil(t, zr)
			assert.Len(t, zr.File, tt.entries+1)
			// a bit more than the real ones, so that the headroom is shown
			assert.Less(t, regions.dirBytes()*5, ordinaryZip.dir*2+int64(zipTailWindow)*5, "the directory is under half of the limit")
		})
	}
}

func TestAnOrdinaryArchiveAtTheLimitsCostsABoundedHeap(t *testing.T) {
	// the worst case of an ordinary archive: the largest size (maxJarSize), the
	// most entries and a directory at the limit, read whole as bytes
	n := 25000 // with these long names the directory is 3.5 MB, near the 4 MiB limit
	jar := paddedServerJar(t, "Manifest-Version: 1.0\n", n, int(maxJarSize)-(10<<20))
	require.Greater(t, int64(len(jar)), maxJarSize-(8<<20)+(2<<20))
	require.LessOrEqual(t, int64(len(jar)), maxJarSize)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	zr := boundedZip(bytes.NewReader(jar), int64(len(jar)), ordinaryZip)
	require.NotNil(t, zr)
	got, _ := readZipEntries(zr, []string{"META-INF/MANIFEST.MF"})
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(zr)
	require.Contains(t, got, "META-INF/MANIFEST.MF")
	alloc := after.TotalAlloc - before.TotalAlloc
	// the bytes of the archive itself are the file (48 MiB, which the caller
	// holds); what the parsing adds is the directory and the file headers
	t.Logf("a %d MiB archive of %d entries: parsing and one entry allocate %d KiB on top of the bytes", len(jar)>>20, n+1, alloc>>10)
	assert.Less(t, alloc, uint64(24<<20))
}

func TestHashCheckedComparesTheRegionsThatWereParsed(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 200000) // 3.2 MB: several chunks
	region := func(off int64, n int) mappedPart { return mappedPart{off, slices.Clone(data[off : off+int64(n)])} }
	sum := sha256.Sum256(data)

	got, ok := hashChecked(bytes.NewReader(data), int64(len(data)), []mappedPart{region(0, 100), region(1<<20+5, 50), region(int64(len(data))-22, 22)})
	require.True(t, ok)
	assert.Equal(t, hex.EncodeToString(sum[:]), got)

	t.Run("a region that differs", func(t *testing.T) {
		bad := region(1<<20+5, 50)
		bad.data[10] ^= 1
		_, ok := hashChecked(bytes.NewReader(data), int64(len(data)), []mappedPart{region(0, 100), bad})
		assert.False(t, ok)
	})
	t.Run("a region across two chunks", func(t *testing.T) {
		bad := region(1<<20-10, 20)
		bad.data[15] ^= 1
		_, ok := hashChecked(bytes.NewReader(data), int64(len(data)), []mappedPart{bad})
		assert.False(t, ok)
		_, ok = hashChecked(bytes.NewReader(data), int64(len(data)), []mappedPart{region(1<<20-10, 20)})
		assert.True(t, ok)
	})
	t.Run("a file that is shorter than it was", func(t *testing.T) {
		_, ok := hashChecked(bytes.NewReader(data[:len(data)-1]), int64(len(data)), nil)
		assert.False(t, ok)
	})
	t.Run("a file that is longer is read to the size it had", func(t *testing.T) {
		got, ok := hashChecked(bytes.NewReader(append(slices.Clone(data), 'x')), int64(len(data)), nil)
		assert.True(t, ok)
		assert.Equal(t, hex.EncodeToString(sum[:]), got)
	})
}

func TestTheRegionsOfAnArchiveAreWhatWasValidatedAndWhatWasRead(t *testing.T) {
	// the manifest is first, far from the end of the file: it is read from the file
	jar := paddedServerJar(t, "Manifest-Version: 1.0\nImplementation-Version: 7\n", 50, 1<<20)
	zr, regions := boundedZipRecorded(bytes.NewReader(jar), int64(len(jar)), ordinaryZip)
	require.NotNil(t, zr)
	validated := len(regions.all())
	assert.GreaterOrEqual(t, validated, 2, "the end of the file and the directory")
	got, _ := readZipEntries(zr, []string{"META-INF/MANIFEST.MF"})
	require.Contains(t, got, "META-INF/MANIFEST.MF")
	all := regions.all()
	assert.Greater(t, len(all), validated, "the entry that was read is recorded")
	for _, rg := range all {
		assert.Equal(t, jar[rg.off:rg.off+int64(len(rg.data))], rg.data)
	}
}
