// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package runningbinaries

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
)

// shell runs a command on this machine, as the connection of a sudo scan does
// on the asset.
type shell struct{}

func (shell) RunCommand(command string) (*shared.Command, error) {
	cmd := exec.Command("sh", "-c", command)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	status := 0
	if ee, ok := err.(*exec.ExitError); ok {
		status = ee.ExitCode()
	} else if err != nil {
		return nil, err
	}
	return &shared.Command{Command: command, Stdout: &stdout, Stderr: &stderr, ExitStatus: status}, nil
}

func TestCatFileSystemReadsAtMostTheLimit(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.jar")
	require.NoError(t, os.WriteFile(big, bytes.Repeat([]byte{'a'}, 5000), 0o644))
	small := filepath.Join(dir, "small.jar")
	require.NoError(t, os.WriteFile(small, []byte("small"), 0o644))
	fifo := filepath.Join(dir, "fifo.jar")
	require.NoError(t, syscall.Mkfifo(fifo, 0o644))

	old := maxPlainFile
	maxPlainFile = 100
	defer func() { maxPlainFile = old }()

	j := newJavaFS(cat.New(shell{}))
	require.Equal(t, fsCat, j.kind)
	got := within(t, func() fileResult { b, ok := j.readFile(small); return fileResult{b, ok} })
	assert.True(t, got.ok)
	assert.Equal(t, "small", string(got.data))
	assert.Equal(t, sha([]byte("small")), j.digests[small], "the bytes that were read are the bytes that are hashed")

	// a file over the limit is not read whole: head stops at limit+1
	r := within(t, func() fileResult { b, ok := newJavaFS(cat.New(shell{})).readFile(big); return fileResult{b, ok} })
	assert.False(t, r.ok)
	for _, p := range []string{fifo, "/dev/zero", filepath.Join(dir, "missing")} {
		r := within(t, func() fileResult { b, ok := newJavaFS(cat.New(shell{})).readFile(p); return fileResult{b, ok} })
		assert.False(t, r.ok, p)
	}
}
