// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: CloudEOS 4.34.2F reports `"vrfs": ["default"]` from `show
// management api http-commands`; the device's own list is returned without
// reading the running-config, which needs no runtime here.
func TestEapiVrfs_PrefersDeviceReportedList(t *testing.T) {
	e := &mqlAristaEosEapi{mqlAristaEosEapiInternal: mqlAristaEosEapiInternal{cacheVrfs: []string{"default"}}}
	got, err := e.vrfs()
	require.NoError(t, err)
	assert.Equal(t, []any{"default"}, got)
}
