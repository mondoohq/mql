// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// appxStubConnection answers every RunCommand with a fixed result.
type appxStubConnection struct {
	shared.Connection
	cmd *shared.Command
	err error
}

func (c *appxStubConnection) RunCommand(command string) (*shared.Command, error) {
	return c.cmd, c.err
}

func appxCommand(stdout, stderr string, exit int) *shared.Command {
	return &shared.Command{
		Stdout:     bytes.NewBufferString(stdout),
		Stderr:     bytes.NewBufferString(stderr),
		ExitStatus: exit,
	}
}

const appxValidJSON = `[{"Name":"Microsoft.Windows.Cortana","PackageFullName":"Microsoft.Windows.Cortana_1.11.5.17763_neutral_neutral_cw5n1h2txyewy","Architecture":11,"Version":"1.11.5.17763","Publisher":"CN=Microsoft Windows","InstallLocation":"C:\\Windows\\SystemApps\\Cortana"}]`

func TestGetPwshAppxPackages_RunCommandErrorIsWrapped(t *testing.T) {
	cause := errors.New("ssh session closed")
	w := &WinPkgManager{conn: &appxStubConnection{err: cause}, platform: injectionTestPlatform()}

	_, err := w.getPwshAppxPackages()
	require.Error(t, err)
	assert.ErrorIs(t, err, cause)
	assert.Contains(t, err.Error(), "ssh session closed")
}

func TestGetPwshAppxPackages_FailureNamesExitStatusAndStderr(t *testing.T) {
	stderr := "Get-AppxPackage : Access is denied.\r\nAt line:1 char:1"
	conn := &appxStubConnection{cmd: appxCommand("Get-AppxPackage failed", stderr, 1)}
	w := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	_, err := w.getPwshAppxPackages()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exit status 1")
	assert.Contains(t, err.Error(), "Get-AppxPackage : Access is denied. At line:1 char:1")
	assert.NotContains(t, err.Error(), "\n")
}

func TestGetPwshAppxPackages_StderrIsBounded(t *testing.T) {
	conn := &appxStubConnection{cmd: appxCommand("not json", strings.Repeat("x", 5000), 1)}
	w := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	_, err := w.getPwshAppxPackages()
	require.Error(t, err)
	assert.Less(t, len(err.Error()), 1024)
}

func TestGetPwshAppxPackages_NonZeroExitWithValidJSONSucceeds(t *testing.T) {
	conn := &appxStubConnection{cmd: appxCommand(appxValidJSON, "some warning", 1)}
	w := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	pkgs, err := w.getPwshAppxPackages()
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	assert.Equal(t, "Microsoft.Windows.Cortana", pkgs[0].Name)
}

func TestGetPwshAppxPackages_EmptyOutputStillSucceeds(t *testing.T) {
	// unchanged behavior: no output parses as an empty list
	conn := &appxStubConnection{cmd: appxCommand("", "", 0)}
	w := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	pkgs, err := w.getPwshAppxPackages()
	require.NoError(t, err)
	assert.Empty(t, pkgs)
}
