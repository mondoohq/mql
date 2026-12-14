// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/frr"
	"go.mondoo.com/mql/utils/syncx"
)

// frrMockConn adds a filesystem to mockConn so path discovery can be tested.
type frrMockConn struct {
	*mockConn
	fs afero.Fs
}

func (m *frrMockConn) FileSystem() afero.Fs { return m.fs }

func frrConnWithFiles(t *testing.T, paths ...string) *frrMockConn {
	t.Helper()
	fs := afero.NewMemMapFs()
	for _, p := range paths {
		require.NoError(t, afero.WriteFile(fs, p, []byte("hostname test\n"), 0o644))
	}
	return &frrMockConn{mockConn: connWithPlatform("ubuntu"), fs: fs}
}

// TestFrrConfPath_NativeAndContainerLayouts covers both execution shapes.
// FRR runs either on the host or inside a Host Based Networking container,
// and the same resource has to find the config in both cases.
func TestFrrConfPath_NativeAndContainerLayouts(t *testing.T) {
	tests := []struct {
		name    string
		present []string
		want    string
	}{
		{
			name:    "native host install",
			present: []string{"/etc/frr/frr.conf"},
			want:    "/etc/frr/frr.conf",
		},
		{
			name:    "scan inside the HBN container",
			present: []string{"/etc/frr/frr.conf", "/etc/frr/daemons"},
			want:    "/etc/frr/frr.conf",
		},
		{
			name:    "HBN container root seen from the host",
			present: []string{"/var/lib/hbn/etc/frr/frr.conf"},
			want:    "/var/lib/hbn/etc/frr/frr.conf",
		},
		{
			name:    "config rendered by the CRA agent",
			present: []string{"/etc/cra/frr.conf"},
			want:    "/etc/cra/frr.conf",
		},
		{
			name:    "source build under /usr/local",
			present: []string{"/usr/local/etc/frr/frr.conf"},
			want:    "/usr/local/etc/frr/frr.conf",
		},
		{
			name:    "native path wins over the container path",
			present: []string{"/etc/frr/frr.conf", "/var/lib/hbn/etc/frr/frr.conf"},
			want:    "/etc/frr/frr.conf",
		},
		{
			name:    "no config present falls back to the default path",
			present: nil,
			want:    "/etc/frr/frr.conf",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn := frrConnWithFiles(t, tc.present...)
			got := firstExistingPath(conn, frrConfPaths, defaultFrrConf)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestFrrVtyshConfPath(t *testing.T) {
	conn := frrConnWithFiles(t, "/var/lib/hbn/etc/frr/vtysh.conf")
	assert.Equal(t, "/var/lib/hbn/etc/frr/vtysh.conf",
		firstExistingPath(conn, frrVtyshConfPaths, defaultFrrVtyshConf))

	empty := frrConnWithFiles(t)
	assert.Equal(t, "/etc/frr/vtysh.conf",
		firstExistingPath(empty, frrVtyshConfPaths, defaultFrrVtyshConf))
}

func TestFrrVersionRegex(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "vtysh banner",
			in:   "FRRouting 8.5.4 (worker-01).\nCopyright 1996-2005 Kunihiro Ishiguro, et al.\n",
			want: "8.5.4",
		},
		{
			name: "package suffix is kept",
			in:   "FRRouting 10.3.1_git (leaf1).",
			want: "10.3.1_git",
		},
		{
			name: "unrelated output",
			in:   "command not found",
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := reFrrVersion.FindStringSubmatch(tc.in)
			if tc.want == "" {
				assert.Nil(t, m)
				return
			}
			require.Len(t, m, 2)
			assert.Equal(t, tc.want, m[1])
		})
	}
}

func TestFrrInterfacesDistinctAcrossVRFs(t *testing.T) {
	cfg, err := frr.Parse("frr.conf", strings.NewReader("interface eth0 vrf RED\n description red\nexit\ninterface eth0 vrf BLUE\n description blue\nexit\n"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	config := &mqlFrrConfig{MqlRuntime: runtime, __id: "frr.conf"}
	config.cfg = cfg
	interfaces, err := config.interfaces(nil)
	require.NoError(t, err)
	require.Len(t, interfaces, 2)
	red := interfaces[0].(*mqlFrrConfigInterface)
	blue := interfaces[1].(*mqlFrrConfigInterface)
	assert.NotEqual(t, red.MqlID(), blue.MqlID())
	assert.Equal(t, "RED", red.GetVrf().Data)
	assert.Equal(t, "BLUE", blue.GetVrf().Data)
	assert.Equal(t, "red", red.GetDescription().Data)
	assert.Equal(t, "blue", blue.GetDescription().Data)
}

// frrVersionConn runs commands like frrCmdConn and reads files from fs.
type frrVersionConn struct {
	*frrCmdConn
	fs afero.Fs
}

func (m *frrVersionConn) FileSystem() afero.Fs { return m.fs }

func TestFrrVersion(t *testing.T) {
	showVersion := vtyshCommand("show version")
	version := func(t *testing.T, conn *frrVersionConn) (string, error, bool) {
		t.Helper()
		res, err := NewResource(frrCmdRuntime(conn), "frr", map[string]*llx.RawData{})
		require.NoError(t, err)
		f := res.(*mqlFrr)
		v, err := f.version()
		return v, err, f.Version.State&plugin.StateIsNull != 0
	}
	withConfig := func(cfg string) afero.Fs {
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, "/etc/frr/frr.conf", []byte(cfg), 0o640))
		return mem
	}

	// Measured: openSUSE Leap 15.6, FRR 8.5.6, as root, 2026-12-04.
	t.Run("vtysh reports the version", func(t *testing.T) {
		conn := &frrVersionConn{frrCmdConn: newFrrCmdConn(), fs: afero.NewMemMapFs()}
		conn.out[showVersion] = "FRRouting 8.5.6 (53317f902491) on Linux(7.0.14-linuxkit).\nCopyright 1996-2005 Kunihiro Ishiguro, et al.\n"
		v, err, _ := version(t, conn)
		require.NoError(t, err)
		assert.Equal(t, "8.5.6", v)
	})

	t.Run("refused vtysh falls back to a readable config", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		conn := &frrVersionConn{frrCmdConn: newFrrCmdConn(), fs: withConfig("frr version 8.5.6\nhostname r1\n")}
		conn.stderr[showVersion] = frrPAMRefusalStderr
		v, err, _ := version(t, conn)
		require.NoError(t, err)
		assert.Equal(t, "8.5.6", v)
	})

	t.Run("refused vtysh and config are forbidden", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		conn := &frrVersionConn{frrCmdConn: newFrrCmdConn(), fs: deniedFs{Fs: withConfig("frr version 8.5.6\n"), denied: "/etc/frr/frr.conf"}}
		conn.stderr[showVersion] = frrPAMRefusalStderr
		_, err, _ := version(t, conn)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
		assert.Contains(t, err.Error(), "vtysh_pam")
		assert.Contains(t, err.Error(), "frr.conf")
	})

	t.Run("no daemons and a refused config are forbidden", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		conn := &frrVersionConn{frrCmdConn: newFrrCmdConn(), fs: deniedFs{Fs: withConfig("frr version 8.5.6\n"), denied: "/etc/frr/frr.conf"}}
		conn.stderr[showVersion] = frrNoDaemonsStderr
		conn.status[showVersion] = 1
		_, err, _ := version(t, conn)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("refusals stay null without structured errors", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		conn := &frrVersionConn{frrCmdConn: newFrrCmdConn(), fs: deniedFs{Fs: withConfig("frr version 8.5.6\n"), denied: "/etc/frr/frr.conf"}}
		conn.stderr[showVersion] = frrPAMRefusalStderr
		_, err, null := version(t, conn)
		require.NoError(t, err)
		assert.True(t, null)
	})

	// Synthetic: a host without FRR; no target showed this.
	t.Run("no vtysh and no config is null", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		conn := &frrVersionConn{frrCmdConn: newFrrCmdConn(), fs: afero.NewMemMapFs()}
		conn.fail[showVersion] = true
		_, err, null := version(t, conn)
		require.NoError(t, err)
		assert.True(t, null)
	})
}
