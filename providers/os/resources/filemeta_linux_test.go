// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package resources

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: times set with Chtimes on a real Linux filesystem. The expected
// values are the ones the test set, and the change time is the moment of the
// Chtimes call, which no one can set back.
func TestFileMetaFieldsLinux(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(p, []byte("x"), 0o644))
	require.NoError(t, os.Link(p, filepath.Join(dir, "hardlink")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "other"), []byte("y"), 0o644))
	mtime := time.Unix(1768471200, 0)
	atime := time.Unix(1790755200, 0)
	before := time.Now().Add(-time.Second)
	require.NoError(t, os.Chtimes(p, atime, mtime))

	rt := memFSRuntime(t, afero.NewBasePathFs(afero.NewOsFs(), dir))
	f, err := newFile(rt, "/file")
	require.NoError(t, err)

	modified := f.GetModified()
	require.NoError(t, modified.Error)
	assert.True(t, mtime.Equal(*modified.Data), "modified %v", *modified.Data)
	accessed := f.GetAccessed()
	require.NoError(t, accessed.Error)
	assert.True(t, atime.Equal(*accessed.Data), "accessed %v", *accessed.Data)
	changed := f.GetChanged()
	require.NoError(t, changed.Error)
	assert.True(t, changed.Data.After(before), "changed %v is the Chtimes call, not the set times", *changed.Data)

	inode := f.GetInode()
	require.NoError(t, inode.Error)
	link, err := newFile(rt, "/hardlink")
	require.NoError(t, err)
	other, err := newFile(rt, "/other")
	require.NoError(t, err)
	assert.Equal(t, inode.Data, link.GetInode().Data, "hard links share an inode")
	assert.NotEqual(t, inode.Data, other.GetInode().Data)
	assert.NotZero(t, inode.Data)
}
