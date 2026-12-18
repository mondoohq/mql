// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"errors"

	"go.mondoo.com/mql/providers/os/resources/wmiquery"
)

// Processors sums up the Win32_Processor instances of a host: one per socket.
type Processors struct {
	// Name, Manufacturer and MaxClockSpeed (MHz) are those of the first socket.
	Name          string
	Manufacturer  string
	MaxClockSpeed int64
	// Cores is the number of cores of all sockets.
	Cores int64
	// Count is the number of sockets.
	Count int64
}

var errNoProcessors = errors.New("Win32_Processor returned no instance")

// processorsFromRows aggregates Win32_Processor rows. A property WMI reports
// as NULL stays empty or 0. No instance at all is an error, never a host with
// zero processors.
func processorsFromRows(rows []wmiquery.Row) (*Processors, error) {
	if len(rows) == 0 {
		return nil, errNoProcessors
	}
	res := &Processors{
		Name:         rows[0].String("Name"),
		Manufacturer: rows[0].String("Manufacturer"),
		Count:        int64(len(rows)),
	}
	res.MaxClockSpeed, _ = rows[0].Int64("MaxClockSpeed")
	for _, row := range rows {
		cores, _ := row.Int64("NumberOfCores")
		res.Cores += cores
	}
	return res, nil
}
