// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package selfupdate

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A long-running service runs from the bin path once it has updated itself, so
// its next update replaces the file it is executing. Linux refuses to open a
// running executable for writing (ETXTBSY); replacing the directory entry works.
// Windows swaps the running binary aside instead, see swapBinaryInPlace.
func TestExtractReplacesARunningBinary(t *testing.T) {
	sleepPath, err := exec.LookPath("sleep")
	require.NoError(t, err)
	dest := t.TempDir()
	content, err := os.ReadFile(sleepPath)
	require.NoError(t, err)
	running := filepath.Join(dest, "sleep")
	require.NoError(t, os.WriteFile(running, content, 0o755))

	cmd := exec.Command(running, "30")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	name, err := extractTarGz(bytes.NewReader(tarGz(t, map[string][]byte{"sleep": []byte("new")})), dest, "sleep", true)
	require.NoError(t, err)
	assert.Equal(t, "sleep", name)

	got, err := os.ReadFile(running)
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
	assert.Equal(t, []string{"sleep"}, dirNames(t, dest), "no temporary file is left behind")
}
