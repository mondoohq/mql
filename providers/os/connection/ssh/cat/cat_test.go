// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cat_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kballard/go-shellquote"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
)

func TestCatFs(t *testing.T) {
	filepath, _ := filepath.Abs("./testdata/cat.toml")
	p, err := mock.New(0, &inventory.Asset{}, mock.WithPath(filepath))
	require.NoError(t, err)

	flags := map[string]*llx.Primitive{
		"sudo": llx.BoolPrimitive(true),
	}

	cw := &CommandWrapper{
		commandRunner: p,
		sudo:          shared.ParseSudo(flags),
	}

	catfs := cat.New(cw)

	// get file stats
	fi, err := catfs.Stat("/etc/ssh/sshd_config")
	require.NoError(t, err)

	assert.Equal(t, int64(4317), fi.Size())
	assert.Equal(t, false, fi.IsDir())
	assert.Equal(t, os.FileMode(0x180), fi.Mode())
	assert.Equal(t, time.Unix(1590418792, 0), fi.ModTime())

	// fetch file content
	f, err := catfs.Open("/etc/ssh/sshd_config")
	require.NoError(t, err)
	defer f.Close()

	data, err := io.ReadAll(f)
	require.NoError(t, err)

	expected := `X11Forwarding no
PermitRootLogin no
PasswordAuthentication yes
MaxAuthTries 4
UsePAM yes
`
	assert.Equal(t, expected, string(data))

	dir, err := catfs.Open("/etc/ssh")
	require.NoError(t, err)
	defer dir.Close()

	stat, err := dir.Stat()
	require.NoError(t, err)
	assert.Equal(t, true, stat.IsDir())
	files, err := dir.Readdirnames(-1)
	require.NoError(t, err)
	assert.Equal(t, []string{"ssh_config", "ssh_config.d", "ssh_host_ecdsa_key", "ssh_host_ecdsa_key.pub", "ssh_host_ed25519_key", "ssh_host_ed25519_key.pub", "ssh_host_rsa_key", "ssh_host_rsa_key.pub", "sshd_config", "sshd_config.rpmnew"}, files)

	_, err = catfs.Open("/etc/not-there")
	assert.True(t, errors.Is(err, os.ErrNotExist))
}

func TestCatFsReusesStatHelper(t *testing.T) {
	filepath, _ := filepath.Abs("./testdata/cat.toml")
	p, err := mock.New(0, &inventory.Asset{}, mock.WithPath(filepath))
	require.NoError(t, err)

	flags := map[string]*llx.Primitive{
		"sudo": llx.BoolPrimitive(true),
	}

	cw := &CommandWrapper{
		commandRunner: p,
		sudo:          shared.ParseSudo(flags),
	}

	catfs := cat.New(cw)

	_, err = catfs.Stat("/etc/ssh/sshd_config")
	require.NoError(t, err)

	f, err := catfs.Open("/etc/ssh/sshd_config")
	require.NoError(t, err)
	require.NoError(t, f.Close())

	assert.Equal(t, 1, countCommands(cw.commands, "sudo uname -s"))
}

func TestCatFsReaddirnamesQuotesPath(t *testing.T) {
	fixture, _ := filepath.Abs("./testdata/cat.toml")
	p, err := mock.New(0, &inventory.Asset{}, mock.WithPath(fixture))
	require.NoError(t, err)

	cw := &CommandWrapper{
		commandRunner: p,
		sudo:          shared.ParseSudo(map[string]*llx.Primitive{"sudo": llx.BoolPrimitive(true)}),
	}

	// directory names are read off the target and fed back into the listing
	// command, so they have to survive as a single argument no matter what
	// characters they contain
	dir := `/home/vagrant/.ssh/od'd dir$(x)`

	f := cat.NewFile(cat.New(cw), dir, false)
	// the mock has no entry for this directory, only the command matters
	_, _ = f.Readdirnames(-1)

	require.Len(t, cw.commands, 1)
	args, err := shellquote.Split(cw.commands[0])
	require.NoError(t, err)
	assert.Equal(t, []string{"sudo", "ls", "-1A", dir}, args)
}

func countCommands(commands []string, target string) int {
	count := 0
	for _, command := range commands {
		if command == target {
			count++
		}
	}
	return count
}

type CommandWrapper struct {
	commandRunner cat.CommandRunner
	sudo          *inventory.Sudo
	commands      []string
}

func (cw *CommandWrapper) RunCommand(command string) (*shared.Command, error) {
	cmd := shared.BuildSudoCommand(cw.sudo, command)
	cw.commands = append(cw.commands, cmd)
	return cw.commandRunner.RunCommand(cmd)
}

// statRunner answers uname and every stat command with what SLES 16.1 prints.
type statRunner struct{ stat string }

func (r statRunner) RunCommand(command string) (*shared.Command, error) {
	out := r.stat
	if command == "uname -s" {
		out = "Linux\n"
	}
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(out), Stderr: &bytes.Buffer{}}, nil
}

// Over SSH --sudo, Stat on the dangling stock link of SLES 16.x reported it as
// existing, and the sysctl reader then failed on reading it. Stat now says it
// does not exist, as os.Stat does; Lstat and LstatIfPossible still report the
// link, so file.exists and afero.Walk keep seeing it.
func TestCatFsStatDanglingSymlink(t *testing.T) {
	// Measured: SLES 16.1 (EC2), 2026-12-05, stat script for
	// /usr/lib/sysctl.d/99-sysctl.conf -> ../../../etc/sysctl.conf (missing).
	// The device field (2049) is synthetic: the capture predates %d.
	catfs := cat.New(statRunner{stat: "1.24.a1ff.0.0.1796488080.1787130163.2049.system_u:object_r:lib_t:s0\n"})
	const p = "/usr/lib/sysctl.d/99-sysctl.conf"

	_, err := catfs.Stat(p)
	assert.True(t, errors.Is(err, os.ErrNotExist))
	_, err = catfs.Open(p)
	assert.True(t, errors.Is(err, os.ErrNotExist))

	fi, err := catfs.Lstat(p)
	require.NoError(t, err)
	assert.NotZero(t, fi.Mode()&os.ModeSymlink)

	fi, ok, err := catfs.LstatIfPossible(p)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.NotZero(t, fi.Mode()&os.ModeSymlink)
}

// readlinkRunner answers `readlink` for the links it knows and fails, as
// readlink does, for anything else.
type readlinkRunner struct {
	links    map[string]string
	commands []string
}

func (r *readlinkRunner) RunCommand(command string) (*shared.Command, error) {
	r.commands = append(r.commands, command)
	args, err := shellquote.Split(command)
	if err != nil || len(args) != 2 || args[0] != "readlink" {
		return nil, errors.New("unexpected command " + command)
	}
	target, ok := r.links[args[1]]
	if !ok {
		return &shared.Command{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, ExitStatus: 1}, nil
	}
	return &shared.Command{Stdout: bytes.NewBufferString(target + "\n"), Stderr: &bytes.Buffer{}}, nil
}

func TestCatFsReadlink(t *testing.T) {
	// Measured: `readlink /proc/1/ns/mnt` over ssh on a Debian 13 host,
	// 2026-12-16.
	r := &readlinkRunner{links: map[string]string{
		"/proc/1/ns/mnt": "mnt:[4026531832]",
		"./-dash":        "target",
	}}
	catfs := cat.New(r)
	var _ afero.LinkReader = catfs

	got, err := catfs.ReadlinkIfPossible("/proc/1/ns/mnt")
	require.NoError(t, err)
	assert.Equal(t, "mnt:[4026531832]", got)

	// Synthetic: a name starting with a dash is not read as an option, and
	// a path that is not a link is an error.
	got, err = catfs.ReadlinkIfPossible("-dash")
	require.NoError(t, err)
	assert.Equal(t, "target", got)
	_, err = catfs.ReadlinkIfPossible("/etc/host name; id")
	assert.ErrorIs(t, err, os.ErrInvalid)
	assert.Equal(t, `readlink '/etc/host name; id'`, r.commands[len(r.commands)-1])
}
