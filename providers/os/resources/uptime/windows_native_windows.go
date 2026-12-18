// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package uptime

import (
	"time"

	"go.mondoo.com/mql/providers/os/resources/wmiquery"
)

// nativeWindowsUptime reads the boot time from the WMI property the PowerShell
// path reads, in this process.
func nativeWindowsUptime() (time.Duration, error) {
	rows, err := wmiquery.Query("SELECT LastBootUpTime FROM Win32_OperatingSystem", "LastBootUpTime")
	if err != nil {
		return 0, err
	}
	return uptimeFromRows(rows, time.Now())
}
