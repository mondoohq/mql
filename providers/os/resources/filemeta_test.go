// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"archive/tar"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
	winrmcat "go.mondoo.com/mql/providers/os/connection/winrm/cat"
)

// sysInfo is an os.FileInfo carrying sys as its Sys() result.
type sysInfo struct {
	os.FileInfo
	mod time.Time
	sys any
}

func (i sysInfo) ModTime() time.Time { return i.mod }
func (i sysInfo) Sys() any           { return i.sys }

func TestFileMetaFromInfo(t *testing.T) {
	mtime := time.Unix(1768471200, 0)
	atime := time.Unix(1790755200, 0)
	ctime := time.Unix(1790760000, 0)

	t.Run("tar header with PAX times", func(t *testing.T) {
		// Synthetic: GNU and PAX tar headers can carry access and change
		// times; no image layer measured here did.
		h := &tar.Header{ModTime: mtime, AccessTime: atime, ChangeTime: ctime}
		m := fileMetaFromInfo(h.FileInfo())
		assert.Equal(t, mtime, m.modified)
		assert.Equal(t, atime, m.accessed)
		assert.Equal(t, ctime, m.changed)
		assert.False(t, m.hasInode, "a tar entry has no inode")
	})

	t.Run("tar header from a reproducible build", func(t *testing.T) {
		// Synthetic: reproducible image builds set every time to the epoch,
		// which is no time at all.
		h := &tar.Header{ModTime: time.Unix(0, 0)}
		m := fileMetaFromInfo(h.FileInfo())
		assert.True(t, m.modified.IsZero())
		assert.True(t, m.accessed.IsZero())
	})

	t.Run("stat command", func(t *testing.T) {
		// Synthetic: the values the stat scripts parse are tested in statutil.
		fi := &shared.FileInfo{FModTime: mtime, FAccessTime: atime}
		m := fileMetaFromInfo(fi)
		assert.Equal(t, mtime, m.modified)
		assert.Equal(t, atime, m.accessed)
		assert.True(t, m.changed.IsZero(), "the stat scripts read no change time")
		assert.False(t, m.hasInode)
	})

	t.Run("stat command without an access time", func(t *testing.T) {
		// Synthetic: a running container's files carry only a modification time.
		m := fileMetaFromInfo(&shared.FileInfo{FModTime: mtime})
		assert.Equal(t, mtime, m.modified)
		assert.True(t, m.accessed.IsZero())
	})

	t.Run("sftp", func(t *testing.T) {
		// Synthetic: an SFTP server that sends the access time, and one that
		// does not (Atime 0).
		m := fileMetaFromInfo(sysInfo{mod: mtime, sys: &sftp.FileStat{Mtime: uint32(mtime.Unix()), Atime: uint32(atime.Unix())}})
		assert.Equal(t, atime, m.accessed)
		m = fileMetaFromInfo(sysInfo{mod: mtime, sys: &sftp.FileStat{Mtime: uint32(mtime.Unix())}})
		assert.True(t, m.accessed.IsZero())
	})
}

// Synthetic: the fields through the resource for a path that does not exist.
func TestFileMetaFieldsMissing(t *testing.T) {
	rt := memFSRuntime(t, afero.NewBasePathFs(afero.NewOsFs(), t.TempDir()))
	f, err := newFile(rt, "/missing")
	require.NoError(t, err)

	for name, v := range map[string]interface {
		IsNull() bool
	}{
		"modified": f.GetModified(),
		"accessed": f.GetAccessed(),
		"changed":  f.GetChanged(),
		"inode":    f.GetInode(),
	} {
		assert.True(t, v.IsNull(), "%s of a missing file is null", name)
	}
	assert.NoError(t, f.GetModified().Error)
	assert.NoError(t, f.GetInode().Error)
}

// Synthetic: a refused stat is an error, never a null that reads as a
// missing file.
func TestFileMetaFieldsDenied(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "secret"), []byte("x"), 0o600))
	rt := memFSRuntime(t, &denyFs{Fs: afero.NewBasePathFs(afero.NewOsFs(), dir), deny: "/secret"})
	f, err := newFile(rt, "/secret")
	require.NoError(t, err)
	assert.Error(t, f.GetModified().Error)
}

// Synthetic: WinRM's stat result, with and without an access time.
func TestFileMetaFromWinRMInfo(t *testing.T) {
	mtime := time.Unix(1768471200, 0)
	atime := time.Unix(1790755200, 0)
	m := fileMetaFromInfo(sysInfo{mod: mtime, sys: &winrmcat.Win32FileAttributeData{LastWriteTime: &mtime, LastAccessTime: &atime}})
	assert.Equal(t, atime, m.accessed)
	assert.True(t, m.changed.IsZero())
	assert.False(t, m.hasInode)
	m = fileMetaFromInfo(sysInfo{mod: mtime, sys: &winrmcat.Win32FileAttributeData{LastWriteTime: &mtime}})
	assert.True(t, m.accessed.IsZero())
}
