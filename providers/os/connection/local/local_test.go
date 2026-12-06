// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package local

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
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
// output written as UTF-8, through streams that leave the console code page
// (and with it the language of localized text) alone.
func TestUnnestPowershellWritesUTF8(t *testing.T) {
	windowsShell := []string{"powershell", "-c"}

	argv, ok := unnestPowershell(windowsShell, powershell.Wrap("Get-LocalUser | ConvertTo-Json"))
	require.True(t, ok)
	assert.Equal(t, []string{"powershell", "-c", powershell.UTF8Stream + "Get-LocalUser | ConvertTo-Json"}, argv)
	assert.NotContains(t, argv[2], "OutputEncoding")

	argv, ok = unnestPowershell(windowsShell, powershell.Encode("Get-LocalUser"))
	require.True(t, ok)
	require.Len(t, argv, 4)
	raw, err := base64.StdEncoding.DecodeString(argv[3])
	require.NoError(t, err)
	script, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder().Bytes(raw)
	require.NoError(t, err)
	assert.Equal(t, powershell.UTF8Stream+"$ProgressPreference='SilentlyContinue';Get-LocalUser", string(script))

	// Synthetic: a script too long for UTF8Stream still writes UTF-8 through
	// the shorter UTF8Output rather than not at all.
	long := strings.Repeat("a", 2900)
	argv, ok = unnestPowershell(windowsShell, powershell.Encode(long))
	require.True(t, ok)
	raw, err = base64.StdEncoding.DecodeString(argv[3])
	require.NoError(t, err)
	script, err = unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder().Bytes(raw)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(script), powershell.UTF8Output), "long script starts with UTF8Output")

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

// Measured: Windows Server 2025 26100 ja-JP (OEMCP 932), 2026-12-06:
// `Get-Item C:\nope-山田ソ表` run with powershell.UTF8Stream in a console of
// its own. PowerShell writes the CLIXML error record in code page 932, not
// UTF-8; read as code page 850 (the CLIXML decoder's guess) パス turns into
// "âpâX".
func TestDecodeLegacyStderr(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "resources", "powershell", "testdata", "clixml", "ws2025-ja-get-item-oem932.txt"))
	require.NoError(t, err)
	require.False(t, utf8.Valid(raw), "the capture must hold OEM bytes")

	cmd := &shared.Command{Stderr: bytes.NewBuffer(raw)}
	decodeLegacyStderr(cmd, 932)
	powershell.DecodeStderr(cmd)
	got, err := io.ReadAll(cmd.Stderr)
	require.NoError(t, err)
	assert.Contains(t, string(got), "Get-Item : パス 'C:\\nope-山田ソ表' が存在しないため検出できません。\r\n")

	// Synthetic: no code page (outside Windows) leaves stderr alone.
	cmd = &shared.Command{Stderr: bytes.NewBuffer(raw)}
	decodeLegacyStderr(cmd, 0)
	got, err = io.ReadAll(cmd.Stderr)
	require.NoError(t, err)
	assert.Equal(t, raw, got)

	// Synthetic: UTF-8 stderr is kept as it is.
	cmd = &shared.Command{Stderr: bytes.NewBufferString("Accès refusé")}
	decodeLegacyStderr(cmd, 850)
	got, err = io.ReadAll(cmd.Stderr)
	require.NoError(t, err)
	assert.Equal(t, "Accès refusé", string(got))
}
