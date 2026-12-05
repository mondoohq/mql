// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	ecsclient "github.com/alibabacloud-go/ecs-20140526/v7/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEcsMetadataEndpointEnabled(t *testing.T) {
	strPtr := func(s string) *string { return &s }

	t.Run("enabled maps to true", func(t *testing.T) {
		got := ecsMetadataEndpointEnabled(strPtr("enabled"))
		require.NotNil(t, got)
		assert.True(t, *got)
	})

	t.Run("disabled maps to false", func(t *testing.T) {
		got := ecsMetadataEndpointEnabled(strPtr("disabled"))
		require.NotNil(t, got)
		assert.False(t, *got)
	})

	// A nil or unrecognized value must stay null. Collapsing it to false would
	// report the metadata endpoint as switched off on every instance whose
	// MetadataOptions the API omitted, which reads as hardened when it is not.
	t.Run("nil stays null", func(t *testing.T) {
		assert.Nil(t, ecsMetadataEndpointEnabled(nil))
	})

	t.Run("unrecognized value stays null", func(t *testing.T) {
		assert.Nil(t, ecsMetadataEndpointEnabled(strPtr("")))
		assert.Nil(t, ecsMetadataEndpointEnabled(strPtr("Enabled")))
		assert.Nil(t, ecsMetadataEndpointEnabled(strPtr("optional")))
	})
}

// TestEcsSecureBootEnabled decodes the SecurityOptions block of a
// DescribeInstances record through the SDK's JSON tags. An instance without
// the block must read null, not false.
func TestEcsSecureBootEnabled(t *testing.T) {
	decode := func(t *testing.T, raw string) *ecsclient.DescribeInstancesResponseBodyInstancesInstance {
		var inst ecsclient.DescribeInstancesResponseBodyInstancesInstance
		require.NoError(t, json.Unmarshal([]byte(raw), &inst))
		return &inst
	}
	// Synthetic: shape from the DescribeInstances API reference; no live
	// instance was available.
	on := decode(t, `{"InstanceId":"i-bp1x","SecurityOptions":{"EnableSecureBoot":true}}`)
	assert.Equal(t, new(true), ecsSecureBootEnabled(on.SecurityOptions))
	off := decode(t, `{"InstanceId":"i-bp1y","SecurityOptions":{"EnableSecureBoot":false}}`)
	assert.Equal(t, new(false), ecsSecureBootEnabled(off.SecurityOptions))
	// Synthetic: instance types without Secure Boot support omit the block.
	absent := decode(t, `{"InstanceId":"i-bp1z"}`)
	assert.Nil(t, ecsSecureBootEnabled(absent.SecurityOptions))
	empty := decode(t, `{"InstanceId":"i-bp1w","SecurityOptions":{}}`)
	assert.Nil(t, ecsSecureBootEnabled(empty.SecurityOptions))
}
