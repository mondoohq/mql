// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package scp

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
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
