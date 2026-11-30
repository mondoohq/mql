// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package windows

import (
	"bytes"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// NativeWUAResults must report what WINDOWS_QUERY_WUA_RESULTS reports on the
// same host. Windows Update can finish a scan between the two reads and move
// LastScanSuccess, so the native result is read before and after PowerShell,
// and PowerShell must match one of the two.
func TestNativeWUAResultsMatchesPowerShell(t *testing.T) {
	before, err := NativeWUAResults()
	require.NoError(t, err)

	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", WINDOWS_QUERY_WUA_RESULTS)
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("PowerShell path unavailable: %v", err)
	}
	ps, err := ParseWUAResults(bytes.NewReader(out))
	require.NoError(t, err)

	after, err := NativeWUAResults()
	require.NoError(t, err)

	if assert.ObjectsAreEqual(ps, before) {
		return
	}
	assert.Equal(t, ps, after, "PowerShell matches neither the native read before it (%+v) nor the one after it", before)
}
