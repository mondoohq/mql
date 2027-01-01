// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package local

import (
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"golang.org/x/text/encoding/unicode"
)

func runStderr(t *testing.T, command string) string {
	t.Helper()
	res, err := NewConnection(0, nil, &inventory.Asset{}).RunCommand(command)
	require.NoError(t, err)
	b, err := io.ReadAll(res.Stderr)
	require.NoError(t, err)
	return string(b)
}

// Stderr that is not PowerShell CLIXML reaches callers byte for byte.
func TestRunCommandStderrUnchanged(t *testing.T) {
	assert.Equal(t, "plain error\n  \n", runStderr(t, `printf 'plain error\n  \n' >&2; exit 2`))
}

// CLIXML on stderr is decoded by the transport, so every caller of
// RunCommand sees the error text. The fixture was captured over WinRM from
// powershell.exe on Windows Server 2022.
func TestRunCommandStderrCLIXMLDecoded(t *testing.T) {
	fixture := filepath.Join("..", "..", "resources", "powershell", "testdata", "clixml", "ws2022-get-item.txt")
	_, err := os.Stat(fixture)
	require.NoError(t, err)
	got := runStderr(t, "cat '"+fixture+"' >&2; exit 1")
	assert.True(t, strings.HasPrefix(got, "Get-Item : Cannot find path 'C:\\nope' because it does not exist.\r\n"), got)
	assert.NotContains(t, got, "CLIXML")
}

// Synthetic: a Windows host's OEM code page (932 on a Japanese one) would
// garble every non-ASCII character, so PowerShell invocations run with their
// output switched to UTF-8.
func TestUnnestPowershellWritesUTF8(t *testing.T) {
	windowsShell := []string{"powershell", "-c"}

	argv, ok := unnestPowershell(windowsShell, powershell.Wrap("Get-LocalUser | ConvertTo-Json"))
	require.True(t, ok)
	assert.Equal(t, []string{"powershell", "-c", "[Console]::OutputEncoding = [Text.Encoding]::UTF8; Get-LocalUser | ConvertTo-Json"}, argv)

	argv, ok = unnestPowershell(windowsShell, powershell.Encode("Get-LocalUser"))
	require.True(t, ok)
	require.Len(t, argv, 4)
	raw, err := base64.StdEncoding.DecodeString(argv[3])
	require.NoError(t, err)
	script, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder().Bytes(raw)
	require.NoError(t, err)
	assert.Equal(t, "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue';Get-LocalUser", string(script))

	// a staged script runs as it is; the file starts with the statement
	_, ok = unnestPowershell(windowsShell, powershell.StagedCommand(`C:\Windows\Temp\users-0123456789ab.ps1`))
	assert.False(t, ok)

	// the unix shell never unnests
	_, ok = unnestPowershell([]string{"sh", "-c"}, powershell.Encode("Get-LocalUser"))
	assert.False(t, ok)
}

// Measured: the keys go-plugin set on the os provider process, as os.env
// reported them on macOS 27 (mql 14.17.0) and Windows Server 2025 (mql local
// scan, 2026-12-05). The certificate value is synthetic.
func TestCommandEnvDropsPluginHandshake(t *testing.T) {
	got := commandEnv([]string{
		"PATH=/usr/bin:/bin",
		"BASIC_PLUGIN=cookie",
		"PLUGIN_MIN_PORT=10000",
		"PLUGIN_MAX_PORT=25000",
		"PLUGIN_PROTOCOL_VERSIONS=1",
		"PLUGIN_CLIENT_CERT=-----BEGIN CERTIFICATE-----\nnot-a-cert\n-----END CERTIFICATE-----",
		"PLUGIN_MULTIPLEX_GRPC=true",
		"PLUGIN_UNIX_SOCKET_DIR=/tmp/x",
		"PLUGIN_UNIX_SOCKET_GROUP=staff",
		"HOME=/home/user",
		// Synthetic: a user variable that only shares the prefix stays.
		"PLUGIN_PATH=/opt/plugins",
		"EMPTY=",
	})
	assert.Equal(t, []string{"PATH=/usr/bin:/bin", "HOME=/home/user", "PLUGIN_PATH=/opt/plugins", "EMPTY="}, got)
}

// Synthetic: providers were started with another TMPDIR for their sockets.
func TestCommandEnvRestoresTempDir(t *testing.T) {
	got := commandEnv([]string{"TMPDIR=/dev/shm", plugin.OriginalTempDirEnv + "=" + plugin.EncodeOriginalTempDir("", false), "HOME=/h"})
	assert.Equal(t, []string{"HOME=/h"}, got)
}

// Commands run on the local connection don't inherit the handshake variables
// of the provider process, so `env` (and os.env) doesn't list them.
func TestRunCommandOmitsPluginHandshakeEnv(t *testing.T) {
	t.Setenv("PLUGIN_CLIENT_CERT", "synthetic")
	t.Setenv("BASIC_PLUGIN", "synthetic")
	t.Setenv("MQL_TEST_KEEP", "kept")
	res, err := NewConnection(0, nil, &inventory.Asset{}).RunCommand("env")
	require.NoError(t, err)
	b, err := io.ReadAll(res.Stdout)
	require.NoError(t, err)
	// Compare keys only, so a failure doesn't print the test environment.
	got := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			got[k] = v
		}
	}
	assert.Equal(t, "kept", got["MQL_TEST_KEEP"])
	_, ok := got["PLUGIN_CLIENT_CERT"]
	assert.False(t, ok, "PLUGIN_CLIENT_CERT reached the command")
	_, ok = got["BASIC_PLUGIN"]
	assert.False(t, ok, "BASIC_PLUGIN reached the command")
}
