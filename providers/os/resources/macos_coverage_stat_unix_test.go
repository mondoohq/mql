// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package resources

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a file on the local disk and one in afero's MemMapFs, whose
// Sys() is a *syscall.Stat_t from v1.16 but not one os.SameFile compares.
func TestIsOSFileStat(t *testing.T) {
	p := filepath.Join(t.TempDir(), "coverage.json")
	require.NoError(t, os.WriteFile(p, []byte("{}"), 0o644))
	local, err := os.Lstat(p)
	require.NoError(t, err)
	assert.True(t, isOSFileStat(local))

	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/coverage.json", []byte("{}"), 0o644))
	virtual, err := mem.Stat("/coverage.json")
	require.NoError(t, err)
	assert.False(t, isOSFileStat(virtual))

	// the same local file, opened again, is matched by device and inode
	f, err := os.Open(p)
	require.NoError(t, err)
	defer f.Close()
	opened, err := f.Stat()
	require.NoError(t, err)
	assert.True(t, sameFile(local, opened))
}
