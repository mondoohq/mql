// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

const lssrcHeader = "Subsystem         Group            PID          Status\n"

func newAixInetd(t *testing.T, commands map[string]*mock.Command) *mqlInetd {
	t.Helper()
	rt := newAixRuntime(t, aixPlatform, nil, commands)
	r, err := CreateResource(rt, "inetd", map[string]*llx.RawData{})
	require.NoError(t, err)
	return r.(*mqlInetd)
}

func TestInetdAixActive(t *testing.T) {
	// Synthetic: lssrc output in the documented layout; no AIX host was reachable.
	long, err := os.ReadFile("aix/testdata/lssrc_ls_inetd_synthetic.txt")
	require.NoError(t, err)
	i := newAixInetd(t, map[string]*mock.Command{
		"lssrc -s inetd":  {Stdout: lssrcHeader + " inetd            tcpip            3539156      active\n"},
		"lssrc -ls inetd": {Stdout: string(long)},
	})

	running := i.GetRunning()
	require.NoError(t, running.Error)
	assert.True(t, running.Data)

	services := i.GetServices()
	require.NoError(t, services.Error)
	require.Len(t, services.Data, 7)
	// the two internal time services stay two entries
	t2 := services.Data[3].(*mqlInetdService)
	assert.Equal(t, "time", t2.Name.Data)
	assert.Equal(t, "internal", t2.Command.Data)
	telnet := services.Data[5].(*mqlInetdService)
	assert.Equal(t, "telnet", telnet.Name.Data)
	assert.Equal(t, "/usr/sbin/telnetd", telnet.Command.Data)
	assert.Equal(t, "telnetd -a", telnet.Arguments.Data)
	assert.True(t, telnet.Active.Data)
	assert.False(t, services.Data[6].(*mqlInetdService).Active.Data)
}

func TestInetdAixInoperative(t *testing.T) {
	// Synthetic: an inoperative inetd refuses the long status, so it must not be asked.
	i := newAixInetd(t, map[string]*mock.Command{
		"lssrc -s inetd":  {Stdout: lssrcHeader + " inetd            tcpip                         inoperative\n"},
		"lssrc -ls inetd": {ExitStatus: 1, Stderr: "0513-036 The request could not be passed to the inetd subsystem.\n"},
	})
	running := i.GetRunning()
	require.NoError(t, running.Error)
	assert.False(t, running.Data)
	services := i.GetServices()
	require.NoError(t, services.Error)
	assert.Empty(t, services.Data)
}

func TestInetdAixNotDefined(t *testing.T) {
	// Synthetic: inetd removed from the SRC object database.
	i := newAixInetd(t, map[string]*mock.Command{
		"lssrc -s inetd": {ExitStatus: 1, Stderr: "0513-085 The inetd Subsystem is not on file.\n"},
	})
	running := i.GetRunning()
	require.NoError(t, running.Error)
	assert.False(t, running.Data)

	// Synthetic: any other lssrc failure is an error, not "not running".
	i = newAixInetd(t, map[string]*mock.Command{
		"lssrc -s inetd": {ExitStatus: 1, Stderr: "0513-001 The System Resource Controller daemon is not active.\n"},
	})
	assert.Error(t, i.GetRunning().Error)
}

func TestIsZombieState(t *testing.T) {
	// Measured: a killed, unreaped inetd in a Debian 13.8 container, 2026-12-15.
	assert.True(t, isZombieState("Z (zombie)"))
	// Measured: the running inetd in the same container.
	assert.False(t, isZombieState("S (sleeping)"))
	// Synthetic: ps-style single letters.
	assert.True(t, isZombieState("Z"))
	assert.False(t, isZombieState("R"))
}
