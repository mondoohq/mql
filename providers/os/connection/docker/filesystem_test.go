// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"bytes"
	"os"
	"testing"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
)

// The links in /proc/<pid>/fd name the sockets a process holds; without them
// no listening port was attributed to its process over this transport.
func TestReadlinkIfPossible(t *testing.T) {
	fs := &FS{runner: &fakeContainer{}}

	target, err := fs.ReadlinkIfPossible("/proc/71/fd/6")
	require.NoError(t, err)
	assert.Equal(t, "socket:[20845]", target)

	_, err = fs.ReadlinkIfPossible("/proc/71/fd/99")
	assert.Error(t, err, "a path that is not a link")
}

// /proc, /dev and /sys are read inside the container; a path that merely
// starts with the same letters is not.
func TestIsDockerClientSupported(t *testing.T) {
	assert.False(t, isDockerClientSupported("/proc"))
	assert.False(t, isDockerClientSupported("/proc/1/cmdline"))
	assert.False(t, isDockerClientSupported("/dev/null"))
	assert.False(t, isDockerClientSupported("/sys/class/dmi/id/product_uuid"))
	assert.True(t, isDockerClientSupported("/devops/config.yaml"))
	assert.True(t, isDockerClientSupported("/system/app"))
	assert.True(t, isDockerClientSupported("/etc/os-release"))
}

// readlinkCountingContainer is fakeContainer with one more link outside /proc, and a
// count of the commands run.
type readlinkCountingContainer struct {
	fakeContainer
	commands int
}

func (c *readlinkCountingContainer) RunCommand(command string) (*shared.Command, error) {
	c.commands++
	if command == "readlink /etc/alternatives/awk" {
		return &shared.Command{Command: command, Stdout: bytes.NewBufferString("/usr/bin/mawk\n"), Stderr: &bytes.Buffer{}}, nil
	}
	return c.fakeContainer.RunCommand(command)
}

// Synthetic: a link, and a path that is not one, are read once; the links in
// /proc are read every time, because a process's open files change.
func TestReadlinkIfPossibleKeepsAnswers(t *testing.T) {
	runner := &readlinkCountingContainer{}
	fs := &FS{runner: runner}

	for range 3 {
		target, err := fs.ReadlinkIfPossible("/etc/alternatives/awk")
		require.NoError(t, err)
		assert.Equal(t, "/usr/bin/mawk", target)
		_, err = fs.ReadlinkIfPossible("/etc/passwd")
		assert.Error(t, err)
	}
	assert.Equal(t, 2, runner.commands)

	for range 3 {
		target, err := fs.ReadlinkIfPossible("/proc/71/fd/6")
		require.NoError(t, err)
		assert.Equal(t, "socket:[20845]", target)
	}
	assert.Equal(t, 5, runner.commands)
}

// execCounter is a container shell that would answer any read, and counts the
// commands it is asked to run.
type execCounter struct{ commands []string }

func (c *execCounter) RunCommand(command string) (*shared.Command, error) {
	c.commands = append(c.commands, command)
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString("71\n"), Stderr: &bytes.Buffer{}}, nil
}

// OpenLimited reads through the archive API only. A path it does not find stays
// NotFound (a file on a tmpfs, or a path whose component is a link into
// /proc: the daemon resolves it inside the container and does not see /proc),
// even though a shell would answer, and /proc, /dev and /sys are refused
// however the path is spelled. No command is run in any of these cases.
func TestOpenLimitedRunsNoCommandInTheContainer(t *testing.T) {
	a := newLimitedArchive()
	runner := &execCounter{}
	fs := &FS{Container: "ctr", dockerClient: a, catFS: cat.New(runner)}

	// Synthetic: the archive stat of a path the daemon does not see.
	for _, p := range []string{"/x/environ", "/srv/tmpfs/a.jar"} {
		_, err := fs.OpenLimited(p, 100)
		assert.ErrorIs(t, err, cerrdefs.ErrNotFound, p)
	}
	for _, p := range []string{"/proc/1/environ", "//proc/1/environ", "/a/../proc/x", "/dev/zero", "/sys/class", "/opt/../dev/shm/a.jar"} {
		_, err := fs.OpenLimited(p, 100)
		require.Error(t, err, p)
		assert.NotErrorIs(t, err, cerrdefs.ErrNotFound, p)
	}
	_, err := fs.OpenLimited("opt/app/lib/a.jar", 100)
	assert.ErrorIs(t, err, os.ErrInvalid)

	assert.Empty(t, runner.commands, "no command is run for a read")
	assert.Equal(t, 2, a.statCalls, "only the two paths the archive API could be asked about were stat'ed")
}

// The marker the detector asks for.
func TestAnFSIsABoundedWholeRead(t *testing.T) {
	var fs any = &FS{}
	_, ok := fs.(interface{ BoundedWholeRead() })
	assert.True(t, ok)
}
