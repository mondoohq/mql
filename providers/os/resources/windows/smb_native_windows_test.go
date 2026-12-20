// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package windows

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireSmbMatch compares a native read with the cmdlet. Where the cmdlet is
// refused, as Get-SmbSession is for a standard user, the native read must fail
// too: an empty list would claim that there is nothing.
func requireSmbMatch[T any](t *testing.T, command string, parse func(io.Reader) ([]T, error), native func() ([]T, error)) []T {
	t.Helper()
	got, nativeErr := native()

	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command).Output()
	if err != nil {
		t.Logf("PowerShell failed: %v; native: %v", err, nativeErr)
		require.Error(t, nativeErr)
		return nil
	}
	want, err := parse(bytes.NewReader(out))
	require.NoError(t, err)
	require.NoError(t, nativeErr)
	assert.ElementsMatch(t, want, got)
	t.Logf("%d entries: %+v", len(got), got)
	return got
}

func TestNativeSmbMatchesPowerShell(t *testing.T) {
	// A file open over loopback gives this host both a session and a
	// connection. Without access to the administrative share, the test compares
	// what the host already has.
	if f, err := os.Open(`\\127.0.0.1\ADMIN$\win.ini`); err == nil {
		defer f.Close()
	} else {
		t.Logf("no loopback session: %v", err)
	}

	shares := requireSmbMatch(t, SMB_SHARES, ParseWindowsSmbShares, NativeSmbShares)
	require.NotEmpty(t, shares)
	requireSmbMatch(t, SMB_SESSIONS, ParseWindowsSmbSessions, NativeSmbSessions)
	requireSmbMatch(t, SMB_CONNECTIONS, ParseWindowsSmbConnections, NativeSmbConnections)
}
