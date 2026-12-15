// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

func TestParseLoginPath(t *testing.T) {
	// Measured: Rocky Linux 9.9, `su -l root -c 'printenv PATH'` as root, 2026-12-15.
	assert.Equal(t, []string{"/root/.local/bin", "/root/bin", "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"},
		parseLoginPath("/root/.local/bin:/root/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\n"))

	// Synthetic: a dot file that prints a banner first; the PATH is the last line.
	assert.Equal(t, []string{"/usr/bin", "/bin"}, parseLoginPath("Welcome to host\n\n/usr/bin:/bin\n"))
	// Synthetic: empty entries from `::` and a trailing `:` are kept, the shell searches the current directory for them.
	assert.Equal(t, []string{"/usr/bin", "", "/bin", ""}, parseLoginPath("/usr/bin::/bin:\n"))
	assert.Equal(t, []string{".", "/usr/bin"}, parseLoginPath(".:/usr/bin\r\n"))
	assert.Equal(t, []string{}, parseLoginPath(""))
}

func TestUserLoginPath(t *testing.T) {
	rocky := &inventory.Asset{
		Platform: &inventory.Platform{Name: "rocky", Version: "9.9", Family: []string{"redhat", "linux", "unix"}},
	}
	newUser := func(t *testing.T, name string, uid int64, shell string, cmd *mock.Command) *mqlUser {
		commands := map[string]*mock.Command{}
		if cmd != nil {
			commands[loginPathCmd(name)] = cmd
		}
		conn, err := mock.New(0, rocky, mock.WithData(&mock.TomlData{Commands: commands}))
		require.NoError(t, err)
		rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
		res, err := CreateResource(rt, "user", map[string]*llx.RawData{
			"name":    llx.StringData(name),
			"uid":     llx.IntData(uid),
			"gid":     llx.IntData(0),
			"sid":     llx.StringData(""),
			"home":    llx.StringData("/root"),
			"shell":   llx.StringData(shell),
			"enabled": llx.BoolTrue,
		})
		require.NoError(t, err)
		return res.(*mqlUser)
	}

	// Measured: Rocky Linux 9.9 as root.
	u := newUser(t, "root", 0, "/bin/bash", &mock.Command{Stdout: "/root/.local/bin:/root/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\n"})
	path := u.GetLoginPath()
	require.NoError(t, path.Error)
	assert.Equal(t, []any{"/root/.local/bin", "/root/bin", "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"}, path.Data)

	// Measured: Rocky Linux 9.9 as a user without sudo: su asks for a password and fails.
	u = newUser(t, "root", 0, "/bin/bash", &mock.Command{Stderr: "Password: su: Authentication failure\n", ExitStatus: 1})
	path = u.GetLoginPath()
	require.Error(t, path.Error)
	assert.True(t, errors.Is(path.Error, llx.ErrForbidden))

	// A uid 0 account without a login shell has no login PATH, and su is not
	// run: the mock has no command, so running one would fail.
	u = newUser(t, "operator0", 0, "/sbin/nologin", nil)
	path = u.GetLoginPath()
	require.NoError(t, path.Error)
	assert.True(t, path.IsNull())

	// Another user's login shell is never started, since it would run that
	// user's dot files as root: null without a command.
	u = newUser(t, "rocky", 1000, "/bin/bash", nil)
	path = u.GetLoginPath()
	require.NoError(t, path.Error)
	assert.True(t, path.IsNull())

	// Measured: Rocky Linux 9.9, PATH unset by the login shell: printenv exits 1 without output.
	u = newUser(t, "root", 0, "/bin/bash", &mock.Command{ExitStatus: 1})
	path = u.GetLoginPath()
	require.NoError(t, path.Error)
	assert.Empty(t, path.Data)
	assert.False(t, path.IsNull())
}

func TestLoginPathCmd(t *testing.T) {
	cmd := loginPathCmd("root")
	assert.Contains(t, cmd, `$T $S su -l root -c 'printenv PATH' </dev/null`)
	assert.Contains(t, cmd, `S=setsid`)
	assert.Contains(t, cmd, `T="timeout 30"`)
	// Synthetic: a name with shell metacharacters stays one quoted word.
	assert.Contains(t, loginPathCmd("a;b"), `su -l 'a;b' -c`)
}
