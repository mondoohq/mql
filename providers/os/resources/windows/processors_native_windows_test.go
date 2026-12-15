// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package windows

import (
	"encoding/json"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNativeProcessorsMatchPowerShell(t *testing.T) {
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", `
$cpu = @(Get-CimInstance -ClassName Win32_Processor)
@{ Name = $cpu[0].Name; Manufacturer = $cpu[0].Manufacturer; MaxClockSpeed = $cpu[0].MaxClockSpeed
   Cores = ($cpu | Measure-Object -Property NumberOfCores -Sum).Sum; Count = $cpu.Count } | ConvertTo-Json`).Output()
	require.NoError(t, err)
	var want Processors
	require.NoError(t, json.Unmarshal(out, &want))

	got, err := NativeProcessors()
	require.NoError(t, err)
	assert.Equal(t, &want, got)
}
