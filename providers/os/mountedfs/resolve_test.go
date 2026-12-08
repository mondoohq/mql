// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package mountedfs

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// All cases below are Synthetic: they run on the newConfinementFixture tree,
// which models the link shapes a crafted image can ship; no target showed
// them.

func TestHasDotDot(t *testing.T) {
	for name, want := range map[string]bool{
		"..":            true,
		"/..":           true,
		"/etc/../root":  true,
		"etc/..":        true,
		"/etc/passwd":   false,
		"/etc/a..b":     false,
		"/...":          false,
		"/etc/..hidden": false,
		"":              false,
	} {
		assert.Equal(t, want, hasDotDot(name), name)
	}
}

func TestNamesLeaf(t *testing.T) {
	for name, want := range map[string]bool{
		"/etc/passwd": true,
		"etc":         true,
		"/etc/.x":     true,
		"/etc/":       false,
		"/etc/.":      false,
		"/":           false,
		".":           false,
		"":            false,
	} {
		assert.Equal(t, want, namesLeaf(name), name)
	}
}

func TestLeafPath(t *testing.T) {
	root, _ := newConfinementFixture(t)
	fs := NewMountedFs(root).(*MountedFs)

	// ".." takes the SecureJoin path
	for _, name := range []string{"/slash/../etc/passwd", "..", "/etc/.."} {
		_, ok, err := fs.leafPath(name)
		require.NoError(t, err)
		assert.False(t, ok, name)
	}

	// the root takes the SecureJoin path
	for _, name := range []string{"/", "", "."} {
		_, ok, err := fs.leafPath(name)
		require.NoError(t, err)
		assert.False(t, ok, name)
	}

	// plain path: lexical join under the prefix
	h, ok, err := fs.leafPath("etc/./passwd")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, filepath.Join(fs.prefix, "etc", "passwd"), h)

	// symlinked parent: /bin -> usr/bin is resolved, the leaf is not
	h, ok, err = fs.leafPath("/bin/tool")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, filepath.Join(fs.prefix, "usr", "bin", "tool"), h)

	// symlinked leaf stays a link: the caller decides whether to follow it
	h, ok, err = fs.leafPath("/etc/abs-escape")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, filepath.Join(fs.prefix, "etc", "abs-escape"), h)

	// parent that links onto the host resolves under the prefix
	h, ok, err = fs.leafPath("/hostdir/secret")
	require.NoError(t, err)
	require.True(t, ok)
	assert.True(t, strings.HasPrefix(h, fs.prefix+string(filepath.Separator)), h)
	_, err = os.Lstat(h)
	assert.True(t, os.IsNotExist(err), "want not-exist, got %v", err)
}

func TestResolveDirCachesParents(t *testing.T) {
	root, _ := newConfinementFixture(t)
	fs := NewMountedFs(root).(*MountedFs)

	_, err := fs.Stat("/etc/absdir/in.conf")
	require.NoError(t, err)

	h, ok := fs.cache.get("/etc")
	require.True(t, ok)
	assert.Equal(t, filepath.Join(fs.prefix, "etc"), h)
	h, ok = fs.cache.get("/etc/absdir")
	require.True(t, ok)
	assert.Equal(t, filepath.Join(fs.prefix, "etc", "real"), h)
	_, ok = fs.cache.get("/etc/absdir/in.conf")
	assert.False(t, ok, "the leaf is not a directory and must not be cached")
}

func TestDirCacheResetsWhenFull(t *testing.T) {
	root, _ := newConfinementFixture(t)
	fs := NewMountedFs(root).(*MountedFs)

	for i := 0; i < maxCachedDirs; i++ {
		fs.cache.put("/d"+strconv.Itoa(i), "x")
	}
	assert.Equal(t, maxCachedDirs, fs.cache.len())
	_, ok := fs.cache.get("/d0")
	assert.True(t, ok)

	fs.cache.put("/etc", filepath.Join(fs.prefix, "etc"))
	assert.Equal(t, 1, fs.cache.len())
	_, ok = fs.cache.get("/d0")
	assert.False(t, ok)

	// after the reset, paths resolve from scratch and stay confined
	got, err := readString(t, fs, "/bin/tool")
	require.NoError(t, err)
	assert.Equal(t, "target", got)
	_, err = fs.Stat("/hostdir/secret")
	assert.True(t, os.IsNotExist(err), "want not-exist, got %v", err)
}
