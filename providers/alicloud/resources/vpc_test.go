// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	vpcclient "github.com/alibabacloud-go/vpc-20160428/v7/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
