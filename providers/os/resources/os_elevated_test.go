// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"go.mondoo.com/mql/utils/syncx"
)

func TestParseUnixElevated(t *testing.T) {
	// Measured: macOS 27.2.1, `id -u` as a regular user, 2026-12-10.
	got, err := parseUnixElevated("501\n")
	require.NoError(t, err)
	assert.False(t, got)

	// Measured: Solaris 11.4.86, OCI, 2026-12-10. /usr/bin/id -u as opc and
	// under sudo, both exit 0.
	got, err = parseUnixElevated("1000\n")
	require.NoError(t, err)
	assert.False(t, got)

	got, err = parseUnixElevated("0\n")
	require.NoError(t, err)
	assert.True(t, got)

	// Synthetic: malformed answers; no target showed this.
	for _, out := range []string{"", "\n", "root\n", "-1\n", "0 0\n", "uid=0(root) gid=0(root)\n", "id: illegal option -- u\n"} {
		_, err := parseUnixElevated(out)
		require.Error(t, err, "%q", out)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err), "%q", out)
	}
}

func TestParseWindowsElevated(t *testing.T) {
	// Synthetic: the two values [bool] formats to in PowerShell, with the
	// CRLF PowerShell writes; no Windows target was measured for this change.
	got, err := parseWindowsElevated("True\r\n")
	require.NoError(t, err)
	assert.True(t, got)

	got, err = parseWindowsElevated("False\r\n")
	require.NoError(t, err)
	assert.False(t, got)

	// Synthetic: malformed answers; no target showed this.
	for _, out := range []string{"", "true", "1", "True\r\nFalse\r\n"} {
		_, err := parseWindowsElevated(out)
		require.Error(t, err, "%q", out)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err), "%q", out)
	}
}

var (
	elevatedMacos   = &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}}
	elevatedSolaris = &inventory.Platform{Name: "solaris", Family: []string{"unix", "os"}}
	elevatedWindows = &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}}
)

func elevatedFor(t *testing.T, pf *inventory.Platform, commands map[string]*mock.Command, runsCommands bool) *plugin.TValue[bool] {
	t.Helper()
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(&mock.TomlData{Commands: commands}))
	require.NoError(t, err)
	var c shared.Connection = conn
	if !runsCommands {
		c = &noCommandConnection{conn}
	}
	rt := &plugin.Runtime{Connection: c, Resources: &syncx.Map[plugin.Resource]{}}
	res, err := CreateResource(rt, "os.base", nil)
	require.NoError(t, err)
	return res.(*mqlOsBase).GetElevated()
}

func TestOsBaseElevated(t *testing.T) {
	winCmd := powershell.Encode(elevatedWindowsScript)

	tests := []struct {
		name     string
		pf       *inventory.Platform
		commands map[string]*mock.Command
		want     bool
	}{
		// Synthetic: per-platform command choice; no target showed this.
		{"macos user", elevatedMacos, map[string]*mock.Command{"id -u": {Stdout: "501\n"}}, false},
		{"macos root", elevatedMacos, map[string]*mock.Command{"id -u": {Stdout: "0\n"}}, true},
		// Measured: Solaris 11.4.86, OCI, 2026-12-10. `id -u` as opc, then
		// under sudo; the live scan returned false, then true with --sudo.
		{"solaris user", elevatedSolaris, map[string]*mock.Command{"id -u": {Stdout: "1000\n"}}, false},
		{"solaris sudo", elevatedSolaris, map[string]*mock.Command{"id -u": {Stdout: "0\n"}}, true},
		// Synthetic: per-platform command choice; no target showed this.
		// a Windows asset must not read the Unix answer
		{"windows admin", elevatedWindows, map[string]*mock.Command{winCmd: {Stdout: "True\r\n"}, "id -u": {Stdout: "501\n"}}, true},
		{"windows filtered", elevatedWindows, map[string]*mock.Command{winCmd: {Stdout: "False\r\n"}, "id -u": {Stdout: "0\n"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := elevatedFor(t, tt.pf, tt.commands, true)
			require.NoError(t, got.Error)
			assert.Equal(t, tt.want, got.Data)
		})
	}

	t.Run("no command execution is null", func(t *testing.T) {
		got := elevatedFor(t, elevatedMacos, map[string]*mock.Command{"id -u": {Stdout: "0\n"}}, false)
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
		assert.True(t, got.IsSet())
	})

	t.Run("failed command is an error", func(t *testing.T) {
		got := elevatedFor(t, elevatedSolaris, map[string]*mock.Command{"id -u": {Stderr: "id: not found\n", ExitStatus: 127}}, true)
		require.Error(t, got.Error)
		assert.Contains(t, got.Error.Error(), "id: not found")
	})

	t.Run("unknown platform family is not applicable", func(t *testing.T) {
		got := elevatedFor(t, &inventory.Platform{Name: "unknown"}, nil, true)
		require.Error(t, got.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(got.Error))
	})
}
