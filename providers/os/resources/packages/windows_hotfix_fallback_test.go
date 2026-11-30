// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

// fallbackTestConnection answers Get-HotFix with an error (or output) and the
// SID-free fallback query with its own error (or output), and counts both.
type fallbackTestConnection struct {
	*injectionTestConnection

	getHotFixErr    error
	fallbackStdout  string
	fallbackErr     error
	mu2             sync.Mutex
	fallbackCmdRuns int
}

func (c *fallbackTestConnection) RunCommand(command string) (*shared.Command, error) {
	switch command {
	case powershell.Wrap(WINDOWS_QUERY_HOTFIXES):
		if c.getHotFixErr != nil {
			c.mu2.Lock()
			c.calls++
			c.mu2.Unlock()
			return nil, c.getHotFixErr
		}
	case powershell.Wrap(windowsQueryHotfixesNoSID):
		c.mu2.Lock()
		c.fallbackCmdRuns++
		c.mu2.Unlock()
		if c.fallbackErr != nil {
			return nil, c.fallbackErr
		}
		return &shared.Command{
			Command: command,
			Stdout:  bytes.NewBufferString(c.fallbackStdout),
			Stderr:  bytes.NewBufferString(""),
		}, nil
	}
	return c.injectionTestConnection.RunCommand(command)
}

// The fallback script emits the same shape as Get-HotFix (InstalledOn goes
// through the same ScriptProperty); only InstalledBy is the raw SID.
const fallbackTestHotfixJSON = `[{"Status":"Installed","Description":"Update","HotFixId":"KB5034441","Caption":"http://support.microsoft.com/?kbid=5034441","InstalledOn":{"value":"/Date(1705334400000)/","DateTime":"Wednesday, January 17, 2024 12:00:00 AM"},"InstalledBy":"S-1-5-18"}]`

func newFallbackConn(id uint32) *fallbackTestConnection {
	return &fallbackTestConnection{injectionTestConnection: newInjectionTestConnection(id, injectionTestHotfixJSON)}
}

func hotfixPkg(pkgs []Package, name string) *Package {
	for i := range pkgs {
		if pkgs[i].Format == "windows/hotfix" && pkgs[i].Name == name {
			return &pkgs[i]
		}
	}
	return nil
}

func TestWinPkgManagerList_GetHotfixSucceedsNoFallback(t *testing.T) {
	conn := newFallbackConn(10)
	conn.fallbackStdout = fallbackTestHotfixJSON
	mgr := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	pkgs, err := mgr.List()
	require.NoError(t, err)
	assert.NotNil(t, hotfixPkg(pkgs, "KB5034441"))
	assert.Equal(t, 0, conn.fallbackCmdRuns, "fallback must not run when Get-HotFix succeeds")
}

func TestWinPkgManagerList_GetHotfixTimeoutUsesFallback(t *testing.T) {
	conn := newFallbackConn(11)
	conn.getHotFixErr = context.DeadlineExceeded
	conn.fallbackStdout = fallbackTestHotfixJSON
	mgr := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	pkgs, err := mgr.List()
	require.NoError(t, err)
	p := hotfixPkg(pkgs, "KB5034441")
	require.NotNil(t, p)
	assert.Equal(t, 1, conn.fallbackCmdRuns)

	// the fallback entry yields the same Package as the equivalent Get-HotFix entry
	viaGetHotFix, err := ParseWindowsHotfixes(bytes.NewBufferString(injectionTestHotfixJSON))
	require.NoError(t, err)
	want := HotFixesToPackages(viaGetHotFix)[0]
	assert.Equal(t, want.Name, p.Name)
	assert.Equal(t, want.Description, p.Description)
	assert.True(t, want.InstallDate.Equal(p.InstallDate), "install date must match Get-HotFix's: %v vs %v", want.InstallDate, p.InstallDate)
	assert.False(t, p.InstallDate.IsZero())
}

func TestWinPkgManagerList_GetHotfixAndFallbackFailIsError(t *testing.T) {
	conn := newFallbackConn(12)
	conn.getHotFixErr = context.DeadlineExceeded
	conn.fallbackErr = context.DeadlineExceeded
	mgr := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	_, err := mgr.List()
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Contains(t, err.Error(), "could not fetch hotfixes")
	assert.Equal(t, 1, conn.fallbackCmdRuns)
}
