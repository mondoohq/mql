// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package uptime

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/wmiquery"
)

func TestWindowsUptime(t *testing.T) {
	// uptime
	data := `
	{
		"Ticks":  2258270365,
		"Days":  0,
		"Hours":  0,
		"Milliseconds":  827,
		"Minutes":  3,
		"Seconds":  45,
		"TotalDays":  0.0026137388483796296,
		"TotalHours":  0.06272973236111111,
		"TotalMilliseconds":  225827.03650000002,
		"TotalMinutes":  3.763783941666667,
		"TotalSeconds":  225.8270365
	}
	`
	duration, err := ParseWindowsUptime(data)
	assert.Nil(t, err)
	assert.Equal(t, time.Duration(225827036500), duration)
	assert.Equal(t, "3m45.8270365s", duration.String())
}

func TestUptimeFromRows(t *testing.T) {
	// Synthetic: a boot time in CIM_DATETIME form, one hour east of UTC; the
	// shape is WMI's, no target showed this value.
	rows := []wmiquery.Row{{"LastBootUpTime": "20261210080000.500000+060"}}
	d, err := uptimeFromRows(rows, time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	assert.Equal(t, 2*time.Hour-500*time.Millisecond, d)

	// Synthetic: no instance, and a NULL boot time; no target showed this.
	// Neither may read as an uptime of zero.
	_, err = uptimeFromRows(nil, time.Now())
	assert.Error(t, err)
	_, err = uptimeFromRows([]wmiquery.Row{{"LastBootUpTime": nil}}, time.Now())
	assert.Error(t, err)
}
