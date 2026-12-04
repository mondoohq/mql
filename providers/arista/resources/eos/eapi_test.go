// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package eos

import (
	"testing"

	"github.com/go-viper/mapstructure/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: CloudEOS 4.34.2F, `show management api http-commands` with eAPI
// enabled in the default instance only (testdata/live). Issue #12618 shows the
// same answer on cEOS 4.33.8M as "VRFs: default".
func TestEapiStatus_DecodesVrfs(t *testing.T) {
	var got showManagementApiHttpCommands
	require.NoError(t, decodeLikeEapi(t, "management-api-http-commands.json", &got))
	assert.True(t, got.Enabled)
	assert.Equal(t, []string{"default"}, got.Vrfs)
}

// Synthetic: a response without a `vrfs` key leaves the list nil, which is
// what tells the resource to fall back to the running-config; no target
// showed this.
func TestEapiStatus_AbsentVrfsIsNil(t *testing.T) {
	var got showManagementApiHttpCommands
	dec, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{TagName: "json", Result: &got})
	require.NoError(t, err)
	require.NoError(t, dec.Decode(map[string]any{"enabled": true}))
	assert.Nil(t, got.Vrfs)
}
