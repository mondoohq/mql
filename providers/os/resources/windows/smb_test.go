// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/wmiquery"
)

func TestParseWindowsSmbShares(t *testing.T) {
	// Array result.
	shares, err := ParseWindowsSmbShares(strings.NewReader(`[
		{"Name":"C$","Path":"C:\\","Description":"Default share","ScopeName":"*","ShareType":"FileSystemDirectory"},
		{"Name":"SAP_Export","Path":"D:\\exports\\sap","Description":"","ScopeName":"*","ShareType":"FileSystemDirectory"}
	]`))
	require.NoError(t, err)
	require.Len(t, shares, 2)
	require.Equal(t, WindowsSmbShare{Name: "C$", Path: "C:\\", Description: "Default share", ScopeName: "*", ShareType: "FileSystemDirectory"}, shares[0])
	require.Equal(t, "SAP_Export", shares[1].Name)

	// PowerShell emits a bare object for a single result.
	single, err := ParseWindowsSmbShares(strings.NewReader(`{"Name":"C$","Path":"C:\\","Description":"d","ScopeName":"*","ShareType":"FileSystemDirectory"}`))
	require.NoError(t, err)
	require.Len(t, single, 1)
	require.Equal(t, "C$", single[0].Name)

	// Empty output.
	empty, err := ParseWindowsSmbShares(strings.NewReader(""))
	require.NoError(t, err)
	require.Empty(t, empty)
}

func TestParseWindowsSmbSessions(t *testing.T) {
	// Two concurrent sessions from the same client+user — distinguished only
	// by SessionId, which the resource uses to key them apart.
	sessions, err := ParseWindowsSmbSessions(strings.NewReader(`[
		{"SessionId":4123456789012345,"ClientComputerName":"192.168.1.50","ClientUserName":"CORP\\alice","Dialect":"3.1.1","NumOpens":3},
		{"SessionId":4123456789012346,"ClientComputerName":"192.168.1.50","ClientUserName":"CORP\\alice","Dialect":"3.1.1","NumOpens":1}
	]`))
	require.NoError(t, err)
	require.Len(t, sessions, 2)
	require.Equal(t, WindowsSmbSession{SessionId: 4123456789012345, ClientComputerName: "192.168.1.50", ClientUserName: "CORP\\alice", Dialect: "3.1.1", NumOpens: 3}, sessions[0])
	require.NotEqual(t, sessions[0].SessionId, sessions[1].SessionId)
}

func TestParseWindowsSmbConnections(t *testing.T) {
	connections, err := ParseWindowsSmbConnections(strings.NewReader(`[
		{"ServerName":"fs01","ShareName":"SAP_Export","UserName":"CORP\\bob","Dialect":"3.1.1"}
	]`))
	require.NoError(t, err)
	require.Len(t, connections, 1)
	require.Equal(t, WindowsSmbConnection{ServerName: "fs01", ShareName: "SAP_Export", UserName: "CORP\\bob", Dialect: "3.1.1"}, connections[0])
}

// The SMB cmdlets report a failure as a non-terminating error: stderr gets the
// message, stdout gets nothing, and the exit status stays 0. The provider only
// treats a non-zero exit as a failure, so without this guard a cmdlet that read
// nothing is indistinguishable from a host that genuinely has no shares, and
// the resource reports an empty list either way. An empty list satisfies every
// assertion made about a collection, so the wrong answer passes silently.
func TestSmbCommandsFailLoudly(t *testing.T) {
	for name, cmd := range map[string]string{
		"shares":      SMB_SHARES,
		"sessions":    SMB_SESSIONS,
		"connections": SMB_CONNECTIONS,
	} {
		require.True(t, strings.HasPrefix(cmd, "$ErrorActionPreference='Stop'\n"),
			"%s must turn a cmdlet failure into a non-zero exit, or it degrades to an empty list", name)
		require.LessOrEqual(t, len(cmd), PSMaxScriptLength, "%s", name)
	}
}

// WMI sends ShareType as an int32 and the 64-bit SessionId and NumOpens as
// strings. A property the reader may not see is NULL.
func TestSmbSharesFromRows(t *testing.T) {
	// Measured: Get-SmbShare as administrator, Windows Server 2022 (20348.6019)
	// and 2025 (26100.34034), 2026-12-17.
	shares, err := smbSharesFromRows([]wmiquery.Row{
		{"Name": "ADMIN$", "Path": `C:\Windows`, "Description": "Remote Admin", "ScopeName": "*", "ShareType": int32(0)},
		{"Name": "IPC$", "Path": "", "Description": "Remote IPC", "ScopeName": "*", "ShareType": int32(3)},
	})
	require.NoError(t, err)
	require.Equal(t, []WindowsSmbShare{
		{Name: "ADMIN$", Path: `C:\Windows`, Description: "Remote Admin", ScopeName: "*", ShareType: "FileSystemDirectory"},
		{Name: "IPC$", Description: "Remote IPC", ScopeName: "*", ShareType: "InterprocessCommunication"},
	}, shares)

	// Measured: the names [Enum]::GetValues lists for the module's ShareType
	// enum on the same two hosts.
	for value, name := range []string{
		"FileSystemDirectory", "PrintQueue", "CommunicationDevice",
		"InterprocessCommunication", "Unknown", "SimpleReferral",
	} {
		shares, err := smbSharesFromRows([]wmiquery.Row{{"Name": "s", "ShareType": int32(value)}})
		require.NoError(t, err)
		require.Equal(t, name, shares[0].ShareType)
	}

	// Synthetic: reads that must fail, so that the caller uses PowerShell; no
	// target showed these.
	for name, rows := range map[string][]wmiquery.Row{
		"no shares":          {},
		"no share type":      {{"Name": "s", "ShareType": nil}},
		"unknown share type": {{"Name": "s", "ShareType": int32(6)}},
	} {
		_, err := smbSharesFromRows(rows)
		require.Error(t, err, name)
	}
}

func TestSmbSessionsFromRows(t *testing.T) {
	// Measured: Get-SmbSession, Windows Server 2022 (20348.6019), 2026-12-17,
	// with a loopback session holding a file open. The host name is replaced.
	sessions, err := smbSessionsFromRows([]wmiquery.Row{{
		"SessionId": "2937757630465", "ClientComputerName": "127.0.0.1",
		"ClientUserName": `HOST\smbclient`, "Dialect": "3.1.1", "NumOpens": "1",
	}})
	require.NoError(t, err)
	require.Equal(t, []WindowsSmbSession{{
		SessionId: 2937757630465, ClientComputerName: "127.0.0.1",
		ClientUserName: `HOST\smbclient`, Dialect: "3.1.1", NumOpens: 1,
	}}, sessions)

	// Synthetic: a SessionId above math.MaxInt64; no target showed this.
	sessions, err = smbSessionsFromRows([]wmiquery.Row{{"SessionId": "18446744073709551615", "NumOpens": "0"}})
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), sessions[0].SessionId)

	// A host without sessions is a valid answer.
	sessions, err = smbSessionsFromRows([]wmiquery.Row{})
	require.NoError(t, err)
	require.Empty(t, sessions)

	// Synthetic: numbers that cannot be read; no target showed these.
	for name, row := range map[string]wmiquery.Row{
		"no session id":       {"SessionId": nil, "NumOpens": "1"},
		"negative session id": {"SessionId": "-1", "NumOpens": "1"},
		"no open count":       {"SessionId": "1", "NumOpens": nil},
	} {
		_, err := smbSessionsFromRows([]wmiquery.Row{row})
		require.Error(t, err, name)
	}
}

func TestSmbConnectionsFromRows(t *testing.T) {
	// Measured: Get-SmbConnection, Windows Server 2022 (20348.6019),
	// 2026-12-17. The host name is replaced.
	require.Equal(t, []WindowsSmbConnection{{
		ServerName: "127.0.0.1", ShareName: "mqltest", UserName: `HOST\Administrator`, Dialect: "3.1.1",
	}}, smbConnectionsFromRows([]wmiquery.Row{{
		"ServerName": "127.0.0.1", "ShareName": "mqltest", "UserName": `HOST\Administrator`, "Dialect": "3.1.1",
	}}))

	require.Empty(t, smbConnectionsFromRows([]wmiquery.Row{}))
}
