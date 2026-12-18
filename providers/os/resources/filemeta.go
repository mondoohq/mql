// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"archive/tar"
	"os"
	"time"

	"github.com/pkg/sftp"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	winrmcat "go.mondoo.com/mql/providers/os/connection/winrm/cat"
)

// fileMeta holds the timestamps and the inode of a file, as far as the
// connection reports them. A zero time and hasInode false mean not reported.
type fileMeta struct {
	modified time.Time
	accessed time.Time
	changed  time.Time
	inode    uint64
	hasInode bool
}

// accessTimer is implemented by the stat results of connections that run a
// stat command, which report an access time beside the modification time.
type accessTimer interface {
	AccessTime() (time.Time, bool)
}

// fileMetaFromInfo reads what fi reports. Which fields it carries depends on
// the connection that produced it: the operating system's own stat reports
// all of them, a stat command the access and modification times, a tar entry
// what its header holds.
func fileMetaFromInfo(fi os.FileInfo) fileMeta {
	m := fileMeta{modified: fi.ModTime()}
	switch sys := fi.Sys().(type) {
	case *tar.Header:
		m.accessed = sys.AccessTime
		m.changed = sys.ChangeTime
	case *sftp.FileStat:
		// Atime is 0 when the server did not send the access time.
		if sys.Atime != 0 {
			m.accessed = time.Unix(int64(sys.Atime), 0)
		}
	case *winrmcat.Win32FileAttributeData:
		if sys.LastAccessTime != nil {
			m.accessed = *sys.LastAccessTime
		}
	case accessTimer:
		if t, ok := sys.AccessTime(); ok {
			m.accessed = t
		}
	default:
		sysFileMeta(sys, &m)
	}
	// A Unix time of 0 is what a connection reports when it has no time:
	// docker image layers built reproducibly carry it on every file.
	m.modified = knownTime(m.modified)
	m.accessed = knownTime(m.accessed)
	m.changed = knownTime(m.changed)
	return m
}

func knownTime(t time.Time) time.Time {
	if t.IsZero() || t.Unix() == 0 {
		return time.Time{}
	}
	return t
}

// loadMeta stats the file once for modified, accessed, changed and inode. A
// nil result means the path does not exist.
func (s *mqlFile) loadMeta(path string) (*fileMeta, error) {
	s.metaLock.Lock()
	defer s.metaLock.Unlock()
	if s.metaLoaded {
		return s.meta, s.metaErr
	}
	s.metaLoaded = true

	conn := s.MqlRuntime.Connection.(shared.Connection)
	fi, err := conn.FileSystem().Stat(path)
	if err != nil {
		if !isAbsentPath(err) {
			s.metaErr = classifyFsError(err)
		}
		return nil, s.metaErr
	}
	m := fileMetaFromInfo(fi)
	s.meta = &m
	return s.meta, nil
}

func nullTime() plugin.TValue[*time.Time] {
	return plugin.TValue[*time.Time]{State: plugin.StateIsSet | plugin.StateIsNull}
}

// metaTime returns the time pick selects from the file's metadata, and sets
// field to null when the path does not exist or the time is not reported.
func (s *mqlFile) metaTime(path string, field *plugin.TValue[*time.Time], pick func(*fileMeta) time.Time) (*time.Time, error) {
	m, err := s.loadMeta(path)
	if err != nil {
		return nil, err
	}
	if m == nil {
		*field = nullTime()
		return nil, nil
	}
	t := pick(m)
	if t.IsZero() {
		*field = nullTime()
		return nil, nil
	}
	return &t, nil
}

func (s *mqlFile) modified(path string) (*time.Time, error) {
	return s.metaTime(path, &s.Modified, func(m *fileMeta) time.Time { return m.modified })
}

func (s *mqlFile) accessed(path string) (*time.Time, error) {
	return s.metaTime(path, &s.Accessed, func(m *fileMeta) time.Time { return m.accessed })
}

func (s *mqlFile) changed(path string) (*time.Time, error) {
	return s.metaTime(path, &s.Changed, func(m *fileMeta) time.Time { return m.changed })
}

func (s *mqlFile) inode(path string) (int64, error) {
	m, err := s.loadMeta(path)
	if err != nil {
		return 0, err
	}
	if m == nil || !m.hasInode {
		s.Inode = plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}
		return 0, nil
	}
	return int64(m.inode), nil
}
