// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package aix

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: lssrc_ls_inetd_synthetic.txt follows the layout of
// `lssrc -ls inetd` on AIX (SRC header, signal table, then the Service
// table); no AIX host was reachable to capture it. It includes a command
// that overflows its column, duplicate internal services, and an inactive
// subserver.
func readLssrcFixture(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/lssrc_ls_inetd_synthetic.txt")
	require.NoError(t, err)
	return string(data)
}

func TestSrcSubsystemStatus(t *testing.T) {
	status, ok := SrcSubsystemStatus(readLssrcFixture(t), "inetd")
	assert.True(t, ok)
	assert.Equal(t, "active", status)

	// Synthetic: an inoperative subsystem has no PID.
	status, ok = SrcSubsystemStatus("Subsystem         Group            PID          Status\n inetd            tcpip                         inoperative\n", "inetd")
	assert.True(t, ok)
	assert.Equal(t, "inoperative", status)

	// Synthetic: another subsystem only.
	_, ok = SrcSubsystemStatus("Subsystem         Group            PID          Status\n sshd             ssh              123          active\n", "inetd")
	assert.False(t, ok)
}

func TestParseInetdSubservers(t *testing.T) {
	got := ParseInetdSubservers(readLssrcFixture(t))
	require.Len(t, got, 7)
	assert.Equal(t, InetdSubserver{Name: "cmsd", Command: "/usr/dt/bin/rpc.cmsd", Description: "cmsd 100068 2-5", Status: "active"}, got[0])
	// the command overflows into the Description column
	assert.Equal(t, InetdSubserver{Name: "ttdbserver", Command: "/usr/dt/bin/rpc.ttdbserver", Description: "rpc.ttdbserver 100083 1", Status: "active"}, got[1])
	// a built-in service has no description
	assert.Equal(t, InetdSubserver{Name: "time", Command: "internal", Description: "", Status: "active"}, got[2])
	assert.Equal(t, InetdSubserver{Name: "telnet", Command: "/usr/sbin/telnetd", Description: "telnetd -a", Status: "active"}, got[5])
	assert.Equal(t, InetdSubserver{Name: "ftp", Command: "/usr/sbin/ftpd", Description: "ftpd", Status: "inactive"}, got[6])

	// Synthetic: the short form has no Service table.
	assert.Empty(t, ParseInetdSubservers("Subsystem         Group            PID          Status\n inetd            tcpip            3539156      active\n"))
}
