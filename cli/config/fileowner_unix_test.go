// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ownerOf returns the uid and gid of a file, or -1s where the platform has none.
func ownerOf(t *testing.T, info fs.FileInfo) (int, int) {
	t.Helper()
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, -1
	}
	return int(stat.Uid), int(stat.Gid)
}

// The owner is set on the open file, not on whatever has its name by then.
func TestPreserveOwnerUsesTheOpenFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing the owner of a file needs root")
	}
	dir := t.TempDir()
	like, other, path := filepath.Join(dir, "like"), filepath.Join(dir, "other"), filepath.Join(dir, "new")
	require.NoError(t, os.WriteFile(like, nil, 0o600))
	require.NoError(t, os.Chown(like, 12345, 12345))
	info, err := os.Stat(like)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(other, nil, 0o600))
	f, err := os.Create(path)
	require.NoError(t, err)
	defer f.Close()
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Symlink(other, path))

	preserveOwner(f, info)

	otherInfo, err := os.Stat(other)
	require.NoError(t, err)
	uid, _ := ownerOf(t, otherInfo)
	assert.Equal(t, 0, uid)
	fInfo, err := f.Stat()
	require.NoError(t, err)
	uid, gid := ownerOf(t, fInfo)
	assert.Equal(t, 12345, uid)
	assert.Equal(t, 12345, gid)
}

// A link is followed when it belongs to root, the current user or the owner of
// the file it points to.
func TestWritePrivateFileLinkOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing the owner of a link needs root")
	}
	for _, tc := range []struct {
		name              string
		linkUID, ownerUID int
		written           bool
	}{
		{"link of root", 0, 12345, true},
		{"link of the file's owner", 12345, 12345, true},
		{"link of another user", 12345, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, write := range map[string]func(string, []byte) error{
				"WritePrivateFile": WritePrivateFile, "WriteOwnerOnlyFile": WriteOwnerOnlyFile,
			} {
				dir := t.TempDir()
				target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
				require.NoError(t, os.WriteFile(target, []byte("old"), 0o644))
				require.NoError(t, os.Chown(target, tc.ownerUID, tc.ownerUID))
				require.NoError(t, os.Symlink(target, link))
				require.NoError(t, os.Lchown(link, tc.linkUID, tc.linkUID))

				err := write(link, []byte("new"))
				got, readErr := os.ReadFile(target)
				require.NoError(t, readErr)
				if tc.written {
					require.NoError(t, err, name)
					assert.Equal(t, "new", string(got), name)
				} else {
					require.Error(t, err, name)
					assert.Equal(t, "old", string(got), name)
				}
				info, err := os.Lstat(link)
				require.NoError(t, err)
				assert.NotZero(t, info.Mode()&os.ModeSymlink, name)
			}
		})
	}
}
