// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package windows

import "go.mondoo.com/mql/providers/os/resources/wmiquery"

// NativeProcessors reads Win32_Processor in this process. Only the needed
// properties are selected: LoadPercentage, which a query for the whole
// instance includes, is sampled.
func NativeProcessors() (*Processors, error) {
	rows, err := wmiquery.Query("SELECT Name, Manufacturer, MaxClockSpeed, NumberOfCores FROM Win32_Processor",
		"Name", "Manufacturer", "MaxClockSpeed", "NumberOfCores")
	if err != nil {
		return nil, err
	}
	return processorsFromRows(rows)
}
