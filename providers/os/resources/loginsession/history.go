// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package loginsession

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
)

// Files the login history is read from.
const (
	WtmpPath = "/var/log/wtmp"
	BtmpPath = "/var/log/btmp"
)

// Sources of a login history record.
const (
	SourceWtmp   = "wtmp"
	SourceWtmpdb = "wtmpdb"
)

// Record types of utmp(5).
const (
	utmpRunLevel     = 1
	utmpBootTime     = 2
	utmpLoginProcess = 6
	utmpUserProcess  = 7
	utmpDeadProcess  = 8
	utmpMaxType      = 9
)

// ErrNotUtmp is returned for a file that does not hold utmp records.
var ErrNotUtmp = errors.New("not a utmp record file")

// Login is one entry of the login history. Zero values mean the record did
// not say.
type Login struct {
	User       string
	TTY        string
	RemoteHost string
	LoginAt    time.Time
	// LogoutAt is set only when the log has a record of the end: a logout on
	// the terminal or a clean shutdown.
	LogoutAt time.Time
	Sources  []string
}

// utmpRecord is the part of glibc's struct utmp that is read here.
type utmpRecord struct {
	kind int16
	pid  int32
	line string
	user string
	host string
	at   time.Time
}

// utmpLayout is a memory layout of glibc's struct utmp. The offsets up to
// ut_host (76, 256 bytes) are the same everywhere. ut_session and ut_tv are
// 32-bit where the 64-bit architecture has a 32-bit sibling to stay
// compatible with (x86_64, ppc64, s390x, riscv64) and on 32-bit systems, and
// 64-bit on aarch64 (__WORDSIZE_TIME64_COMPAT32 in bits/wordsize.h).
type utmpLayout struct {
	size   int
	time   int
	time64 bool
	order  binary.ByteOrder
}

var utmpLayouts = []utmpLayout{
	{size: 384, time: 340, order: binary.LittleEndian},
	{size: 400, time: 344, time64: true, order: binary.LittleEndian},
	{size: 384, time: 340, order: binary.BigEndian},
}

const (
	utmpMaxRecordSize = 400
	// utmpProbeRecords is how many leading records decide the layout.
	utmpProbeRecords = 24
	utmpProbeSize    = utmpProbeRecords * utmpMaxRecordSize
)

func (l utmpLayout) kind(b []byte) int16 {
	return int16(l.order.Uint16(b))
}

func (l utmpLayout) decode(b []byte) utmpRecord {
	r := utmpRecord{
		kind: l.kind(b),
		pid:  int32(l.order.Uint32(b[4:])),
		line: utmpString(b[8:40]),
		user: utmpString(b[44:76]),
		host: utmpString(b[76:332]),
	}
	var sec, usec int64
	if l.time64 {
		sec, usec = int64(l.order.Uint64(b[l.time:])), int64(l.order.Uint64(b[l.time+8:]))
	} else {
		sec, usec = int64(l.order.Uint32(b[l.time:])), int64(l.order.Uint32(b[l.time+4:]))
	}
	if sec > 0 {
		r.at = time.Unix(sec, usec*1000).UTC()
	}
	return r
}

// utmpString reads a fixed-size field, which is NUL-terminated only when the
// value is shorter than the field. Remote users choose part of the content,
// so invalid UTF-8 is replaced.
func utmpString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

// detectUtmpLayout picks the layout from the start of a file. The file does
// not name the architecture that wrote it, but read with the wrong record
// size or byte order the type field soon holds something that is not a type.
// fileSize breaks the tie for a file too short to tell.
func detectUtmpLayout(head []byte, fileSize int64) (utmpLayout, bool) {
	var fits []utmpLayout
	for _, l := range utmpLayouts {
		n, ok := 0, true
		for off := 0; off+l.size <= len(head) && ok; off += l.size {
			k := l.kind(head[off:])
			ok = k >= 0 && k <= utmpMaxType
			n++
		}
		if ok && n > 0 {
			fits = append(fits, l)
		}
	}
	for _, l := range fits {
		if fileSize%int64(l.size) == 0 {
			return l, true
		}
	}
	if len(fits) > 0 {
		return fits[0], true
	}
	return utmpLayout{}, false
}

// readUtmp calls fn for the records of a utmp-format file, oldest first. At
// most the last window bytes are read; skipped reports that the file is
// longer. A record cut short at the end, which is one being written, is
// ignored.
func readUtmp(f io.Reader, size, window int64, fn func(utmpRecord)) (skipped bool, err error) {
	if size == 0 {
		return false, nil
	}
	head := make([]byte, min(size, utmpProbeSize))
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, err
	}
	layout, ok := detectUtmpLayout(head[:n], size)
	if !ok {
		return false, ErrNotUtmp
	}

	rec := int64(layout.size)
	start := int64(0)
	if size > window {
		start = (size - window + rec - 1) / rec * rec
	}
	src := io.MultiReader(bytes.NewReader(head[:n]), f)
	if start > 0 {
		if src, err = skipTo(f, src, start); err != nil {
			return false, err
		}
	}
	buf := make([]byte, layout.size*128)
	for {
		n, err := io.ReadFull(src, buf)
		for off := 0; off+layout.size <= n; off += layout.size {
			fn(layout.decode(buf[off:]))
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return start > 0, nil
		}
		if err != nil {
			return false, err
		}
	}
}

// skipTo returns a reader of f from offset start. unread reads f from its
// beginning. Files read through a command, for example in a container, cannot
// seek, and are read up to start instead.
func skipTo(f, unread io.Reader, start int64) (io.Reader, error) {
	if s, ok := f.(io.Seeker); ok {
		if _, err := s.Seek(start, io.SeekStart); err == nil {
			return f, nil
		}
	}
	_, err := io.CopyN(io.Discard, unread, start)
	return unread, err
}

// ReadWtmp reads the logins in a wtmp file, oldest first, from at most its
// last window bytes; skipped reports that older records were left out.
//
// A login ends at the DEAD_PROCESS record of its terminal, or at the
// shutdown record when the system went down cleanly. Without either there is
// no logout time: the user may still be logged in, or the service recorded
// no logout. A reboot without a shutdown record (a crash) ends every open
// login at a time nobody recorded.
func ReadWtmp(f io.Reader, size, window int64) (logins []Login, skipped bool, err error) {
	open := map[string]int{}
	skipped, err = readUtmp(f, size, window, func(r utmpRecord) {
		switch r.kind {
		case utmpUserProcess:
			if r.user == "" {
				return
			}
			logins = append(logins, Login{
				User:       r.user,
				TTY:        r.line,
				RemoteHost: remoteHost(r.host),
				LoginAt:    r.at,
				Sources:    []string{SourceWtmp},
			})
			open[r.line] = len(logins) - 1
		case utmpDeadProcess:
			if i, ok := open[r.line]; ok {
				logins[i].LogoutAt = r.at
				delete(open, r.line)
			}
		case utmpBootTime:
			clear(open)
		case utmpRunLevel:
			if r.user == "shutdown" {
				for _, i := range open {
					logins[i].LogoutAt = r.at
				}
				clear(open)
			}
		}
	})
	return logins, skipped, err
}

// ReadBtmp reads the failed logins in a btmp file, oldest first, from at
// most its last window bytes; skipped reports that older records were left
// out. login and sshd write them as LOGIN_PROCESS, other services as
// USER_PROCESS.
func ReadBtmp(f io.Reader, size, window int64) (failures []Login, skipped bool, err error) {
	skipped, err = readUtmp(f, size, window, func(r utmpRecord) {
		if r.kind != utmpLoginProcess && r.kind != utmpUserProcess {
			return
		}
		failures = append(failures, Login{
			User:       r.user,
			TTY:        r.line,
			RemoteHost: remoteHost(r.host),
			LoginAt:    r.at,
		})
	})
	return failures, skipped, err
}

// remoteHost drops an X display (`:0`), which local graphical logins record
// in place of a host.
func remoteHost(host string) string {
	if reDisplay.MatchString(host) {
		return ""
	}
	return host
}

// MergeHistory combines the logins of wtmp and wtmpdb, which record the same
// login twice on systems that write both. Two records are one login when
// user, terminal and login time agree to the second: both take the time from
// the login service, but not all writers keep the microseconds. The result
// is ordered newest first.
func MergeHistory(wtmp, wtmpdb []Login) []Login {
	type key struct {
		user, tty string
		sec       int64
	}
	keyOf := func(l Login) key { return key{l.User, l.TTY, l.LoginAt.Unix()} }

	res := slices.Clone(wtmpdb)
	index := make(map[key][]int, len(res))
	for i, l := range res {
		index[keyOf(l)] = append(index[keyOf(l)], i)
	}
	for _, l := range wtmp {
		matches := index[keyOf(l)]
		if len(matches) == 0 {
			res = append(res, l)
			continue
		}
		// each record matches one login, never two
		i := matches[0]
		index[keyOf(l)] = matches[1:]
		if res[i].LogoutAt.IsZero() {
			res[i].LogoutAt = l.LogoutAt
		}
		if res[i].RemoteHost == "" {
			res[i].RemoteHost = l.RemoteHost
		}
		res[i].Sources = append(slices.Clone(res[i].Sources), l.Sources...)
	}
	NewestFirst(res)
	return res
}

// NewestFirst orders logins by login time, latest first. Records of the same
// time keep their reverse file order.
func NewestFirst(logins []Login) {
	slices.Reverse(logins)
	slices.SortStableFunc(logins, func(a, b Login) int { return b.LoginAt.Compare(a.LoginAt) })
}

// WtmpdbLogin converts a row of the wtmpdb database, whose times are
// microseconds since the epoch. A logout of 0 is a login without a recorded
// end.
func WtmpdbLogin(user, tty, host string, loginUsec, logoutUsec int64) Login {
	l := Login{
		User:       strings.ToValidUTF8(user, "\uFFFD"),
		TTY:        strings.ToValidUTF8(tty, "\uFFFD"),
		RemoteHost: remoteHost(strings.ToValidUTF8(host, "\uFFFD")),
		LoginAt:    time.UnixMicro(loginUsec).UTC(),
		Sources:    []string{SourceWtmpdb},
	}
	if logoutUsec > 0 {
		l.LogoutAt = time.UnixMicro(logoutUsec).UTC()
	}
	return l
}
