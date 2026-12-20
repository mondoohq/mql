// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/wmiquery"
)

func TestProcessorsFromRows(t *testing.T) {
	t.Run("sums the cores of all sockets", func(t *testing.T) {
		// Synthetic: a two-socket host; no target showed this.
		res, err := processorsFromRows([]wmiquery.Row{
			{"Name": "Intel(R) Xeon(R) Gold 6130", "Manufacturer": "GenuineIntel", "MaxClockSpeed": int32(2095), "NumberOfCores": int32(16)},
			{"Name": "second", "Manufacturer": "second", "MaxClockSpeed": int32(1), "NumberOfCores": int32(8)},
		})
		require.NoError(t, err)
		assert.Equal(t, &Processors{
			Name: "Intel(R) Xeon(R) Gold 6130", Manufacturer: "GenuineIntel", MaxClockSpeed: 2095, Cores: 24, Count: 2,
		}, res)
	})
	t.Run("a NULL clock speed stays unknown", func(t *testing.T) {
		// Synthetic: NULL properties; no target showed this.
		res, err := processorsFromRows([]wmiquery.Row{{"Name": "cpu", "Manufacturer": nil, "MaxClockSpeed": nil, "NumberOfCores": int32(4)}})
		require.NoError(t, err)
		assert.Equal(t, &Processors{Name: "cpu", Cores: 4, Count: 1}, res)
	})
	t.Run("no instance is an error", func(t *testing.T) {
		// Synthetic: an empty WMI answer; no target showed this.
		_, err := processorsFromRows(nil)
		assert.ErrorIs(t, err, errNoProcessors)
	})
}
