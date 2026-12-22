// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package cat

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// shellRunner runs the commands on this machine and keeps them.
type shellRunner struct{ commands []string }

func (s *shellRunner) RunCommand(command string) (*shared.Command, error) {
	s.commands = append(s.commands, command)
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

func TestOpenLimitedReadsNoMoreThanTheLimit(t *testing.T) {
	if _, err := exec.LookPath("head"); err != nil {
		t.Skip("no head")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "a b.jar")
	require.NoError(t, os.WriteFile(file, bytes.Repeat([]byte{'x'}, 10000), 0o644))

	for _, base64 := range []bool{false, true} {
		runner := &shellRunner{}
		fs := New(runner)
		fs.base64 = &base64
		f, err := fs.OpenLimited(file, 100)
		require.NoError(t, err)
		data, err := io.ReadAll(f)
		require.NoError(t, err)
		// one more than the limit: the caller can tell a file over its limit
		assert.Len(t, data, 101, "base64=%v", base64)
		assert.Contains(t, runner.commands[len(runner.commands)-1], "head -c 101")
	}

	// a file under the limit is read whole
	small := filepath.Join(dir, "small")
	require.NoError(t, os.WriteFile(small, []byte("small"), 0o644))
	f, err := New(&shellRunner{}).OpenLimited(small, 100)
	require.NoError(t, err)
	data, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "small", string(data))
}

func TestOpenLimitedDoesNotReadWhatTheFileWasSwappedFor(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "catalina.jar")
	require.NoError(t, os.WriteFile(file, []byte("a jar"), 0o644))
	fs := New(&shellRunner{})
	f, err := fs.OpenLimited(file, 100)
	require.NoError(t, err, "a regular file when it was opened")

	// swapped after the stat for a device that never ends
	require.NoError(t, os.Remove(file))
	require.NoError(t, os.Symlink("/dev/zero", file))
	data, err := io.ReadAll(f)
	assert.Error(t, err)
	assert.Empty(t, data)
}

func TestOpenLimitedRefusesWhatIsNoRegularFile(t *testing.T) {
	fs := New(&shellRunner{})
	_, err := fs.OpenLimited("/dev/zero", 100)
	assert.Error(t, err)
	_, err = fs.OpenLimited(t.TempDir(), 100)
	assert.Error(t, err)
	_, err = fs.OpenLimited("/does/not/exist", 100)
	assert.ErrorIs(t, err, os.ErrNotExist)
	_, err = fs.OpenLimited("/etc/hosts", -1)
	assert.Error(t, err)
}

func TestOpenLimitedRefusesARelativePath(t *testing.T) {
	// a name that starts with "#" would turn the command into a comment, and
	// one that starts with "-" into an option
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "#x"), []byte("data"), 0o644))
	runner := &shellRunner{}
	fs := New(runner)
	cwd, _ := os.Getwd()
	require.NoError(t, os.Chdir(dir))
	defer os.Chdir(cwd)
	for _, name := range []string{"#x", "-x", "x/../#x", "./#x", ""} {
		_, err := fs.OpenLimited(name, 100)
		assert.ErrorIs(t, err, os.ErrInvalid, name)
	}
	assert.Empty(t, runner.commands, "no command was run for a relative path")
}

// blockedRunner answers a stat as the real one does and blocks the read until
// it is released.
type blockedRunner struct {
	shellRunner
	release chan struct{}
}

func (b *blockedRunner) RunCommand(command string) (*shared.Command, error) {
	if strings.Contains(command, "head -c") {
		<-b.release
	}
	return b.shellRunner.RunCommand(command)
}

func TestOpenLimitedReadGivesUpAfterItsTimeout(t *testing.T) {
	if _, err := exec.LookPath("head"); err != nil {
		t.Skip("no head")
	}
	file := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(file, []byte("data"), 0o644))
	runner := &blockedRunner{release: make(chan struct{})}
	defer close(runner.release)
	old := LimitedReadTimeout
	LimitedReadTimeout = 150 * time.Millisecond
	defer func() { LimitedReadTimeout = old }()

	f, err := New(runner).OpenLimited(file, 100)
	require.NoError(t, err)
	start := time.Now()
	_, err = io.ReadAll(f)
	assert.Error(t, err)
	assert.Less(t, time.Since(start), 5*time.Second, "the read did not wait for the command")
}
