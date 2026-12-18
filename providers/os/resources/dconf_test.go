// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: SLES 16.1, dconf 0.40.0, 2026-12-05. `dconf update` on a db
// directory holding a.d (keyfile only), b.d (keyfile plus an empty regular
// file named locks) and c.d (keyfile plus a regular file locks holding
// "/org/x/k") compiled only a. It reported for b.d `Error opening directory
// "b.d/locks": Not a directory` and for c.d `locks: Key file contains line
// "/org/x/k" which is not a key-value pair`.
func TestDconfKeyfileArgsLocksNotADirectory(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/etc/dconf/db/a.d/00", []byte("[org/x]\nk=1\n"))
	writeMemFSFile(t, mockFS, "/etc/dconf/db/b.d/00", []byte("[org/x]\nk=2\n"))
	writeMemFSFile(t, mockFS, "/etc/dconf/db/b.d/locks", []byte(""))
	writeMemFSFile(t, mockFS, "/etc/dconf/db/c.d/00", []byte("[org/x]\nk=3\n"))
	writeMemFSFile(t, mockFS, "/etc/dconf/db/c.d/locks", []byte("/org/x/k\n"))
	runtime := memFSRuntime(t, mockFS)

	read := func(dir string) map[string]*llx.RawData {
		args := map[string]*llx.RawData{}
		require.NoError(t, dconfKeyfileArgs(runtime, mockFS, dir, nil, args))
		return args
	}

	a := read("/etc/dconf/db/a.d")
	require.NoError(t, a["keyfileSettings"].Error)
	assert.Equal(t, map[string]any{"/org/x/k": int64(1)}, a["keyfileSettings"].Value)

	b := read("/etc/dconf/db/b.d")
	require.Error(t, b["keyfileSettings"].Error)
	assert.Contains(t, b["keyfileSettings"].Error.Error(), "/etc/dconf/db/b.d/locks: not a directory")
	assert.Equal(t, false, b["upToDate"].Value)

	c := read("/etc/dconf/db/c.d")
	require.Error(t, c["keyfileSettings"].Error)
	assert.NotContains(t, c["keyfileSettings"].Error.Error(), "not a directory")
	assert.Equal(t, false, c["upToDate"].Value)
}
