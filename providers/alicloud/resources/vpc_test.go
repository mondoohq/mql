// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	vpcclient "github.com/alibabacloud-go/vpc-20160428/v7/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestNatIpv6Enabled(t *testing.T) {
	// Synthetic: Ipv6Config absent, present but empty, and set both ways.
	assert.Nil(t, natIpv6Enabled(nil))
	assert.Nil(t, natIpv6Enabled(&vpcclient.DescribeNatGatewaysResponseBodyNatGatewaysNatGateway{}))
	assert.Nil(t, natIpv6Enabled(&vpcclient.DescribeNatGatewaysResponseBodyNatGatewaysNatGateway{
		Ipv6Config: &vpcclient.DescribeNatGatewaysResponseBodyNatGatewaysNatGatewayIpv6Config{},
	}))
	on := natIpv6Enabled(&vpcclient.DescribeNatGatewaysResponseBodyNatGatewaysNatGateway{
		Ipv6Config: &vpcclient.DescribeNatGatewaysResponseBodyNatGatewaysNatGatewayIpv6Config{Ipv6Enabled: new(true)},
	})
	require.NotNil(t, on)
	assert.True(t, *on)
	off := natIpv6Enabled(&vpcclient.DescribeNatGatewaysResponseBodyNatGatewaysNatGateway{
		Ipv6Config: &vpcclient.DescribeNatGatewaysResponseBodyNatGatewaysNatGatewayIpv6Config{Ipv6Enabled: new(false)},
	})
	require.NotNil(t, off)
	assert.False(t, *off)
}

func TestSeedVswitchIpv6Only(t *testing.T) {
	// Synthetic: no target showed this.
	t.Run("listing reports true", func(t *testing.T) {
		args := map[string]*llx.RawData{}
		seedVswitchIpv6Only(args, new(true))
		require.Contains(t, args, "ipv6Only")
		assert.Equal(t, true, args["ipv6Only"].Value)
	})
	t.Run("listing reports false", func(t *testing.T) {
		// false is an answer and must be seeded, or every IPv4 vSwitch would
		// still cost a DescribeVSwitchAttributes call
		args := map[string]*llx.RawData{}
		seedVswitchIpv6Only(args, new(false))
		require.Contains(t, args, "ipv6Only")
		assert.Equal(t, false, args["ipv6Only"].Value)
	})
	t.Run("listing leaves it out", func(t *testing.T) {
		// left unset so the field falls back to DescribeVSwitchAttributes
		args := map[string]*llx.RawData{}
		seedVswitchIpv6Only(args, nil)
		assert.NotContains(t, args, "ipv6Only")
	})
}

func TestDescribeVSwitchesIpv6OnlyDecode(t *testing.T) {
	// Synthetic: field name from the DescribeVSwitches reference; no target
	// showed this.
	var resp vpcclient.DescribeVSwitchesResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{"VSwitches":{"VSwitch":[{"VSwitchId":"vsw-1","Ipv6Only":true},{"VSwitchId":"vsw-2"}]}}`), &resp))
	require.Len(t, resp.VSwitches.VSwitch, 2)
	assert.Equal(t, new(true), resp.VSwitches.VSwitch[0].Ipv6Only)
	assert.Nil(t, resp.VSwitches.VSwitch[1].Ipv6Only)
}
