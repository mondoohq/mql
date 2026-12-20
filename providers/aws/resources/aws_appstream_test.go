// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	appstreamtypes "github.com/aws/aws-sdk-go-v2/service/appstream/types"
	"github.com/stretchr/testify/assert"
)

// Synthetic: image builder agent access settings; no target showed this.
func TestAppstreamAgentActions(t *testing.T) {
	got := appstreamAgentActions([]appstreamtypes.AgentAccessSetting{
		{AgentAction: appstreamtypes.AgentActionComputerVision, Permission: appstreamtypes.PermissionEnabled},
		{AgentAction: appstreamtypes.AgentActionComputerInput, Permission: appstreamtypes.PermissionDisabled},
		{AgentAction: "", Permission: appstreamtypes.PermissionEnabled},
	})
	assert.Equal(t, map[string]any{
		"COMPUTER_VISION": "ENABLED",
		"COMPUTER_INPUT":  "DISABLED",
	}, got)
	assert.Empty(t, appstreamAgentActions(nil))
}

// Synthetic: stack and image settings as DescribeStacks and DescribeImages document them.
func TestAppstreamNetworkOptimizerEnabled(t *testing.T) {
	assert.Nil(t, appstreamNetworkOptimizerEnabled(nil))
	assert.Nil(t, appstreamNetworkOptimizerEnabled(&appstreamtypes.NetworkOptimizerConfiguration{}))
	on := appstreamNetworkOptimizerEnabled(&appstreamtypes.NetworkOptimizerConfiguration{Status: appstreamtypes.NetworkOptimizerStatusEnabled})
	if assert.NotNil(t, on) {
		assert.True(t, *on)
	}
	off := appstreamNetworkOptimizerEnabled(&appstreamtypes.NetworkOptimizerConfiguration{Status: appstreamtypes.NetworkOptimizerStatusDisabled})
	if assert.NotNil(t, off) {
		assert.False(t, *off)
	}
}

func TestAppstreamRootVolumeSizeInGb(t *testing.T) {
	assert.Nil(t, appstreamRootVolumeSizeInGb(nil))
	assert.Nil(t, appstreamRootVolumeSizeInGb(&appstreamtypes.VolumeConfig{}))
	size := int32(200)
	got := appstreamRootVolumeSizeInGb(&appstreamtypes.VolumeConfig{VolumeSizeInGb: &size})
	if assert.NotNil(t, got) {
		assert.Equal(t, int32(200), *got)
	}
}
