// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package windows

import "go.mondoo.com/mql/providers/os/resources/wmiquery"

// smbNamespace holds the classes the SmbShare cmdlets wrap. Querying them in
// this process returns what the cmdlets return.
const smbNamespace = `root\Microsoft\Windows\SMB`

// NativeSmbShares reads the class behind Get-SmbShare.
func NativeSmbShares() ([]WindowsSmbShare, error) {
	rows, err := wmiquery.QueryNamespace(smbNamespace,
		"SELECT Name, Path, Description, ScopeName, ShareType FROM MSFT_SmbShare",
		"Name", "Path", "Description", "ScopeName", "ShareType")
	if err != nil {
		return nil, err
	}
	return smbSharesFromRows(rows)
}

// NativeSmbSessions reads the class behind Get-SmbSession.
func NativeSmbSessions() ([]WindowsSmbSession, error) {
	rows, err := wmiquery.QueryNamespace(smbNamespace,
		"SELECT SessionId, ClientComputerName, ClientUserName, Dialect, NumOpens FROM MSFT_SmbSession",
		"SessionId", "ClientComputerName", "ClientUserName", "Dialect", "NumOpens")
	if err != nil {
		return nil, err
	}
	return smbSessionsFromRows(rows)
}

// NativeSmbConnections reads the class behind Get-SmbConnection.
func NativeSmbConnections() ([]WindowsSmbConnection, error) {
	rows, err := wmiquery.QueryNamespace(smbNamespace,
		"SELECT ServerName, ShareName, UserName, Dialect FROM MSFT_SmbConnection",
		"ServerName", "ShareName", "UserName", "Dialect")
	if err != nil {
		return nil, err
	}
	return smbConnectionsFromRows(rows), nil
}
