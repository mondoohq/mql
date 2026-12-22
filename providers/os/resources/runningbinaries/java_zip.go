// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"archive/zip"
	"encoding/binary"
	"errors"
	"io"
	"slices"
)

// zipLimits bound what an archive may make the scan allocate and read.
type zipLimits struct {
	// dir is the largest central directory, in bytes
	dir int64
	// entries is the most directory entries
	entries int
	// slack is what may be read beyond the directory: ZIP64 records, the local
	// headers and the data of the entries asked for
	slack int64
}

// ordinaryZip is for the archives that identify a product. The largest real
// ones are Tomcat's catalina.jar (1.9 MB, 844 entries, 84 KB of directory in
// 8.5.100) and TomEE's tomee-catalina (341 KB, 169 entries); the others are
// under 300 KB. The limits keep about ten times that headroom, and are far
// below what makes archive/zip allocate hundreds of MB: 8192 entries and 1 MiB
// of directory.
var ordinaryZip = zipLimits{dir: 1 << 20, entries: 8192, slack: 4 << 20}

// zipEnds say where the parts of an archive that archive/zip reads first are.
const (
	zipEndLen     = 22
	zipLocatorLen = 20
	zipEnd64Len   = 56
	zipHeaderLen  = 46
	zipTailWindow = 65 * 1024
)

// boundedZip opens an archive so that it costs at most lim.dir + lim.slack
// bytes read from ra and lim.entries entries of memory, whatever the file says,
// and returns nil for anything that does not fit.
//
// archive/zip does not bound that itself: it ignores the size and the count of
// the end record and reads directory headers from the directory offset until
// one is not a header (it compares the count modulo 65536), so a file of empty
// headers that claims 3 of them makes it allocate hundreds of MB, and a
// directory that is not where the end record says is read wherever it points.
// So the directory is checked first. The end record is found the way
// archive/zip finds it (the last signature whose comment fits in the file), its
// ZIP64 record is followed, and the directory must end exactly where that
// record begins. The directory is read with one ReadAt into memory and walked
// header by header (the count must match, none may run past the end). Only
// then is it given to zip.NewReader, from a reader that serves everything that
// was validated (the end of the file, the ZIP64 records and the directory) from
// the memory it was validated in, so that bytes that change after the check
// are never read again, and counts the rest against the budget.
func boundedZip(ra io.ReaderAt, size int64, lim zipLimits) *zip.Reader {
	budget := &budgetReaderAt{ra: ra, left: lim.dir + lim.slack}
	window := min(size, zipTailWindow)
	if window < zipEndLen {
		return nil
	}
	tail := make([]byte, window)
	if !budget.readFull(tail, size-window) {
		return nil
	}
	// the last end record signature whose comment fits in the file (archive/zip)
	pos := -1
	for i := len(tail) - zipEndLen; i >= 0; i-- {
		if string(tail[i:i+4]) == "PK\x05\x06" {
			if int(binary.LittleEndian.Uint16(tail[i+zipEndLen-2:]))+zipEndLen+i <= len(tail) {
				pos = i
			}
			break
		}
	}
	if pos < 0 {
		return nil
	}
	rec := tail[pos:]
	parts := []mappedPart{{size - window, tail}}
	end := size - window + int64(pos) // where the directory has to end
	records := uint64(binary.LittleEndian.Uint16(rec[10:]))
	dirSize := uint64(binary.LittleEndian.Uint32(rec[12:]))
	dirOff := uint64(binary.LittleEndian.Uint32(rec[16:]))
	zip64 := records == 0xffff || dirSize == 0xffffffff || dirOff == 0xffffffff
	if zip64 {
		if end < zipLocatorLen+zipEnd64Len {
			return nil
		}
		loc := make([]byte, zipLocatorLen)
		if !budget.readFull(loc, end-zipLocatorLen) ||
			string(loc[:4]) != "PK\x06\x07" || binary.LittleEndian.Uint32(loc[4:]) != 0 || binary.LittleEndian.Uint32(loc[16:]) != 1 {
			return nil
		}
		at := binary.LittleEndian.Uint64(loc[8:])
		if at > uint64(end-zipLocatorLen-zipEnd64Len) {
			return nil
		}
		r64 := make([]byte, zipEnd64Len)
		if !budget.readFull(r64, int64(at)) || string(r64[:4]) != "PK\x06\x06" {
			return nil
		}
		parts = append(parts, mappedPart{end - zipLocatorLen, loc}, mappedPart{int64(at), r64})
		records = binary.LittleEndian.Uint64(r64[32:])
		dirSize = binary.LittleEndian.Uint64(r64[40:])
		dirOff = binary.LittleEndian.Uint64(r64[48:])
		end = int64(at)
	}
	if dirSize < zipHeaderLen || dirSize > uint64(lim.dir) || records > uint64(lim.entries) ||
		dirOff > uint64(end) || dirOff+dirSize != uint64(end) {
		return nil
	}
	dir := make([]byte, dirSize)
	if !budget.readFull(dir, int64(dirOff)) {
		return nil
	}
	count := uint64(0)
	for p := 0; p < len(dir); count++ {
		if count >= uint64(lim.entries) || len(dir)-p < zipHeaderLen || string(dir[p:p+4]) != "PK\x01\x02" {
			return nil
		}
		p += zipHeaderLen + int(binary.LittleEndian.Uint16(dir[p+28:])) + int(binary.LittleEndian.Uint16(dir[p+30:])) + int(binary.LittleEndian.Uint16(dir[p+32:]))
		if p > len(dir) {
			return nil
		}
	}
	// zip.NewReader compares 16 bits of a count that a plain end record keeps in 16
	if (zip64 && count != records) || uint16(count) != uint16(records) {
		return nil
	}
	parts = append(parts, mappedPart{int64(dirOff), dir})
	zr, err := zip.NewReader(&mappedReaderAt{budget: budget, parts: parts}, size)
	if err != nil {
		return nil
	}
	return zr
}

// budgetReaderAt reads from the file until the budget is spent, then fails.
type budgetReaderAt struct {
	ra   io.ReaderAt
	left int64
}

var errReadBudget = errors.New("read budget spent")

func (b *budgetReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if int64(len(p)) > b.left {
		return 0, errReadBudget
	}
	b.left -= int64(len(p))
	return b.ra.ReadAt(p, off)
}

// readFull reads len(p) bytes at off, all of them or nothing.
func (b *budgetReaderAt) readFull(p []byte, off int64) bool {
	n, err := b.ReadAt(p, off)
	return n == len(p) && (err == nil || errors.Is(err, io.EOF))
}

type mappedPart struct {
	off  int64
	data []byte
}

// mappedReaderAt serves the bytes that were validated from memory and the rest
// from the budgeted reader. A read that straddles a part is served piecewise:
// the overlap is copied from memory, and only what is outside every part is
// read from the file.
type mappedReaderAt struct {
	budget *budgetReaderAt
	parts  []mappedPart
}

func (m *mappedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		cur := off + int64(n)
		if i := slices.IndexFunc(m.parts, func(part mappedPart) bool {
			return cur >= part.off && cur < part.off+int64(len(part.data))
		}); i >= 0 {
			n += copy(p[n:], m.parts[i].data[cur-m.parts[i].off:])
			continue
		}
		// up to the start of the next part, or the end of the request
		stop := off + int64(len(p))
		for _, part := range m.parts {
			if part.off > cur && part.off < stop {
				stop = part.off
			}
		}
		gap := p[n : n+int(stop-cur)]
		k, err := m.budget.ReadAt(gap, cur)
		n += k
		if k < len(gap) {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return n, err
		}
	}
	return n, nil
}
