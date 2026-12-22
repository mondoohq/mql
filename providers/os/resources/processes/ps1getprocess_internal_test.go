// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package processes

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

func TestProcessName(t *testing.T) {
	assert.Equal(t, "cmd", WindowsProcessName(`C:\Windows\System32\cmd.exe`))
	assert.Equal(t, "MsMpEng", WindowsProcessName(`C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.EXE`))
	assert.Equal(t, "Registry", WindowsProcessName("Registry"))
	assert.Equal(t, "tool.com", WindowsProcessName(`C:\bin\tool.com`))
}

func TestParseWindowsProcessByID(t *testing.T) {
	p, err := parseWindowsProcessByID(strings.NewReader(""), 42)
	require.NoError(t, err)
	assert.Nil(t, p, "no output means the pid does not exist")

	p, err = parseWindowsProcessByID(strings.NewReader(`{"Name":"cmd","Id":42,"Path":"C:\\Windows\\System32\\cmd.exe"}`), 42)
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.Equal(t, int64(42), p.Pid)
	assert.Equal(t, "cmd", p.Executable)
	assert.Equal(t, `C:\Windows\System32\cmd.exe`, p.Command)

	p, err = parseWindowsProcessByID(strings.NewReader(`{"Name":"cmd","Id":7}`), 42)
	require.NoError(t, err)
	assert.Nil(t, p, "another pid is not this process")
}

// Exists and Process answer over PowerShell (the path of every remote scan,
// and of local scans without MONDOO_WINDOWS_NATIVE).
func TestWindowsProcessManagerByID(t *testing.T) {
	cmd := func(pid int64) string { return powershell.Encode(fmt.Sprintf(ps1GetProcessByID, pid)) }
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{Commands: map[string]*mock.Command{
		cmd(4): {Stdout: `{"Name":"System","Id":4,"Path":null}`},
		// Measured: Windows 10 Pro 22H2, 2026-12-05. Get-Process -Id for a
		// pid that does not exist prints nothing and exits 1.
		cmd(99): {ExitStatus: 1},
		// Synthetic: a failure that is not a missing pid stays an error.
		cmd(7): {ExitStatus: 1, Stderr: "Get-Process : Access is denied"},
	}}))
	require.NoError(t, err)
	wpm := &WindowsProcessManager{conn: conn}

	exists, err := wpm.Exists(4)
	require.NoError(t, err)
	assert.True(t, exists)

	p, err := wpm.Process(4)
	require.NoError(t, err)
	assert.Equal(t, "System", p.Executable)
	assert.Equal(t, "", p.Command, "a null Path is an empty command")

	exists, err = wpm.Exists(99)
	require.NoError(t, err)
	assert.False(t, exists)

	_, err = wpm.Process(99)
	assert.ErrorContains(t, err, "process 99 does not exist")

	_, err = wpm.Exists(7)
	assert.ErrorContains(t, err, "Access is denied")
}
