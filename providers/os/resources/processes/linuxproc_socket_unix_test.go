// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package processes

import (
	"os"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: Process(pid) resolves none of the process's fd links; only
// ListSocketInodesByProcess does. procSocketInods reads the Linux /proc fd
// links and is not implemented on Windows, so this test is Unix-only.
func TestLinuxProcManager_ProcessDefersSocketEnumeration(t *testing.T) {
	root := t.TempDir()
	fs := &readlinkCountingFs{BasePathFs: afero.NewBasePathFs(afero.NewOsFs(), root).(*afero.BasePathFs)}
	require.NoError(t, os.MkdirAll(root+"/proc/42/fd", 0o755))
	writeProcEntry(t, fs, "42", "bash")
	require.NoError(t, os.Symlink("socket:[4201]", root+"/proc/42/fd/3"))
	lpm := &LinuxProcManager{conn: &fakeProcConn{fs: fs}}

	proc, err := lpm.Process(42)
	require.NoError(t, err)
	assert.Equal(t, "bash", proc.Command)
	assert.Zero(t, fs.readlinks, "reading a process resolves no fd link")

	sockets, err := lpm.ListSocketInodesByProcess()
	require.NoError(t, err)
	assert.Equal(t, []int64{4201}, sockets[42].Data)
}
