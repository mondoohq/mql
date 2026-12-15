// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package scp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"

	scp_client "github.com/hnakamur/go-scp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
)

// statRunner answers uname, and the stat command for each path in stats.
type statRunner struct {
	uname string
	stats map[string]string
}

func (r statRunner) RunCommand(command string) (*shared.Command, error) {
	out := ""
	if command == "uname -s" {
		out = r.uname + "\n"
	}
	for p, s := range r.stats {
		if strings.HasSuffix(command, " "+p) {
			out = s
		}
	}
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(out), Stderr: &bytes.Buffer{}}, nil
}

// Connection.FileInfo probes for an Lstat method and, when it finds one, uses it
// as the primary call with no fallback. An Lstat that always failed made every
// stat fail with "lstat not implemented" on any SSH target without an sftp
// subsystem (Oracle Solaris 11.4 ships sshd with no Subsystem line at all).
// Lstat has to answer for a plain file as Stat does, and for a dangling
// symlink, which Stat reports as missing.
func TestFsLstat(t *testing.T) {
	fs := Fs{commandRunner: statRunner{uname: "Linux", stats: map[string]string{
		// Measured: SLES 16.1 (EC2), 2026-12-05, stat script output.
		// The device field (2049) is synthetic: the capture predates %d.
		"/usr/lib/sysctl.d/50-default.conf": "0.2363.81a4.0.0.1796488080.1781086805.2049.system_u:object_r:lib_t:s0\n",
		"/usr/lib/sysctl.d/99-sysctl.conf":  "1.24.a1ff.0.0.1796488080.1787130163.2049.system_u:object_r:lib_t:s0\n",
	}}}

	fi, err := fs.Lstat("/usr/lib/sysctl.d/50-default.conf")
	require.NoError(t, err)
	assert.Equal(t, int64(2363), fi.Size())
	assert.True(t, fi.Mode().IsRegular())

	fi, err = fs.Lstat("/usr/lib/sysctl.d/99-sysctl.conf")
	require.NoError(t, err)
	assert.NotZero(t, fi.Mode()&os.ModeSymlink)

	_, err = fs.Stat("/usr/lib/sysctl.d/99-sysctl.conf")
	assert.True(t, errors.Is(err, os.ErrNotExist))
}

// fakeReceiver answers scp copies from content, or with the error in errs.
type fakeReceiver struct {
	content map[string]string
	errs    map[string]error
}

func (r fakeReceiver) Receive(path string, dest io.Writer) (*scp_client.FileInfo, error) {
	if err, ok := r.errs[path]; ok {
		return nil, err
	}
	c, ok := r.content[path]
	if !ok {
		return nil, errors.New("unexpected scp copy of " + path)
	}
	_, err := dest.Write([]byte(c))
	return nil, err
}

// scpError is how go-scp reports the error line the remote scp sent.
func scpError(remoteLine string) error {
	return fmt.Errorf("failed to read scp message header: %w", errors.New(remoteLine+"\n"))
}

// When the remote scp exits right after its error line, go-scp fails to
// acknowledge it and reports this instead of the remote's message.
var errScpRace = errors.New("failed to read scp message header: failed to write scp replyOK reply: EOF")

// solarisRunner answers the commands the stat, list and cat helpers run on
// Oracle Solaris 11.4 for the paths in stats, dirs and cats, and counts them.
type solarisRunner struct {
	stats map[string]string
	dirs  map[string]string
	cats  map[string]*shared.Command
	calls *int
}

func (r solarisRunner) RunCommand(command string) (*shared.Command, error) {
	*r.calls++
	res := &shared.Command{Command: command, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	switch {
	case command == "uname -s":
		res.Stdout = bytes.NewBufferString("SunOS\n")
		return res, nil
	case command == "command -v base64":
		res.Stdout = bytes.NewBufferString("/usr/bin/base64\n")
		return res, nil
	case strings.HasPrefix(command, "sh -c "):
		for p, out := range r.stats {
			if strings.HasSuffix(command, " "+p) {
				res.Stdout = bytes.NewBufferString(out)
				return res, nil
			}
		}
		res.ExitStatus = 1
		return res, nil
	case strings.HasPrefix(command, "ls -1A "):
		if out, ok := r.dirs[strings.TrimPrefix(command, "ls -1A ")]; ok {
			res.Stdout = bytes.NewBufferString(out)
			return res, nil
		}
	case strings.HasPrefix(command, "cat "):
		p := strings.TrimSuffix(strings.TrimPrefix(command, "cat "), " | base64")
		if c, ok := r.cats[p]; ok {
			return c, nil
		}
	}
	return nil, errors.New("unexpected command: " + command)
}

// Oracle Solaris 11.4 sshd has no sftp subsystem, so a non-root scan reads
// files with scp. scp copies regular files only, and its error line often
// loses the race against the remote exit. A directory must still list, a
// missing path must read as fs.ErrNotExist and a refused read as
// fs.ErrPermission, or callers take a refusal for an absent file.
func TestFsOpenAfterScpFailure(t *testing.T) {
	newFs := func(calls *int) Fs {
		runner := solarisRunner{
			// Measured: Oracle Solaris 11.4.86 (OCI), 2026-12-05, user opc,
			// output of the stat script, ls -1A and cat | base64.
			stats: map[string]string{
				"/etc/ssh/sshd_config.d":        "0.4.41ed.0.0.1796509446.1796509391.927713001474.?\n",
				"/var/spool/cron/crontabs/root": "0.263.8180.0.0.1796509443.1760647527.927713001475.?\n",
				// Synthetic: a 0644 file that scp failed on for a reason it did
				// not report; no target showed this.
				"/etc/motd": "0.6.81a4.0.0.1796509443.1760647527.927713001475.?\n",
			},
			dirs: map[string]string{
				"/etc/ssh/sshd_config.d": "10-scpfs.conf\nOldClientSupport.sample\n",
			},
			cats: map[string]*shared.Command{
				"/var/spool/cron/crontabs/root": {
					Stdout: &bytes.Buffer{},
					Stderr: bytes.NewBufferString("cat: cannot open /var/spool/cron/crontabs/root: Permission denied\n"),
				},
				"/etc/motd": {
					Stdout: bytes.NewBufferString("aGVsbG8K\n"),
					Stderr: &bytes.Buffer{},
				},
			},
			calls: calls,
		}
		return Fs{commandRunner: runner, catFs: cat.New(runner)}
	}

	t.Run("refused read, remote message", func(t *testing.T) {
		calls := 0
		s := newFs(&calls)
		// Measured: remote scp -f line on Oracle Solaris 11.4.86 and 11.4.81, user opc.
		s.scpClient = fakeReceiver{errs: map[string]error{
			"/var/spool/cron/crontabs/root": scpError("scp: /var/spool/cron/crontabs/root: Permission denied"),
		}}
		_, err := s.Open("/var/spool/cron/crontabs/root")
		assert.ErrorIs(t, err, fs.ErrPermission)
		assert.Equal(t, 0, calls, "the remote message alone answers")
	})

	t.Run("refused read, message lost", func(t *testing.T) {
		calls := 0
		s := newFs(&calls)
		s.scpClient = fakeReceiver{errs: map[string]error{"/var/spool/cron/crontabs/root": errScpRace}}
		_, err := s.Open("/var/spool/cron/crontabs/root")
		assert.ErrorIs(t, err, fs.ErrPermission)
	})

	t.Run("missing path, remote message", func(t *testing.T) {
		calls := 0
		s := newFs(&calls)
		// Measured: remote scp -f line on Oracle Solaris 11.4.86 and 11.4.81.
		s.scpClient = fakeReceiver{errs: map[string]error{
			"/etc/profile.d": scpError("scp: /etc/profile.d: No such file or directory"),
		}}
		_, err := s.Open("/etc/profile.d")
		assert.ErrorIs(t, err, fs.ErrNotExist)
		assert.Equal(t, 0, calls, "the remote message alone answers")
	})

	t.Run("missing path, message lost", func(t *testing.T) {
		calls := 0
		s := newFs(&calls)
		s.scpClient = fakeReceiver{errs: map[string]error{"/etc/profile.d": errScpRace}}
		_, err := s.Open("/etc/profile.d")
		assert.ErrorIs(t, err, fs.ErrNotExist)
	})

	for name, scpErr := range map[string]error{
		// Measured: remote scp -f line on Oracle Solaris 11.4.86 and 11.4.81.
		"directory, remote message": scpError("scp: /etc/ssh/sshd_config.d: not a regular file"),
		"directory, message lost":   errScpRace,
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			s := newFs(&calls)
			s.scpClient = fakeReceiver{errs: map[string]error{"/etc/ssh/sshd_config.d": scpErr}}
			f, err := s.Open("/etc/ssh/sshd_config.d")
			require.NoError(t, err)
			names, err := f.Readdirnames(-1)
			require.NoError(t, err)
			assert.Equal(t, []string{"10-scpfs.conf", "OldClientSupport.sample"}, names)
		})
	}

	t.Run("readable file scp failed on", func(t *testing.T) {
		calls := 0
		s := newFs(&calls)
		s.scpClient = fakeReceiver{errs: map[string]error{"/etc/motd": errScpRace}}
		f, err := s.Open("/etc/motd")
		require.NoError(t, err)
		data, err := io.ReadAll(f)
		require.NoError(t, err)
		assert.Equal(t, "hello\n", string(data))
		fi, err := f.Stat()
		require.NoError(t, err)
		assert.Equal(t, int64(6), fi.Size())
	})

	t.Run("scp copy", func(t *testing.T) {
		calls := 0
		s := newFs(&calls)
		s.scpClient = fakeReceiver{content: map[string]string{"/etc/motd": "hello\n"}}
		f, err := s.Open("/etc/motd")
		require.NoError(t, err)
		data, err := io.ReadAll(f)
		require.NoError(t, err)
		assert.Equal(t, "hello\n", string(data))
		assert.Equal(t, 0, calls)
	})
}
