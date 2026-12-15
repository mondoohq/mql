// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package windows

import (
	"encoding/json"
	"os/exec"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPerformanceInformationLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("the asserted layout is the 64-bit one")
	}
	assert.Equal(t, uintptr(104), unsafe.Sizeof(performanceInformation{}))
	assert.Equal(t, uintptr(80), unsafe.Offsetof(performanceInformation{}.PageSize))
}

// NativeMemory must report what the WMI classes of the PowerShell path report
// on the same host. Total and commit limit are exact; available and committed
// move between the two reads, so they only have to be close.
func TestNativeMemoryMatchesPowerShell(t *testing.T) {
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", `
$os = Get-CimInstance Win32_OperatingSystem
$pm = Get-CimInstance Win32_PerfRawData_PerfOS_Memory
@{ Total = $os.TotalVisibleMemorySize * 1024; Available = $pm.AvailableBytes; Committed = $pm.CommittedBytes; CommitLimit = $pm.CommitLimit } | ConvertTo-Json`).Output()
	require.NoError(t, err)
	var want MemoryCounters
	require.NoError(t, json.Unmarshal(out, &want))
	if want.CommitLimit == 0 {
		t.Skip("this account may not read the performance counters")
	}

	got, err := NativeMemory()
	require.NoError(t, err)
	assert.Equal(t, want.Total, got.Total)
	assert.InEpsilon(t, want.CommitLimit, got.CommitLimit, 0.05, "the page file can grow between the two reads")
	assert.InEpsilon(t, want.Available, got.Available, 0.25)
	assert.InEpsilon(t, want.Committed, got.Committed, 0.25)
}
