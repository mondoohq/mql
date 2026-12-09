// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	netconfig "github.com/nutanix/ntnx-api-golang-clients/networking-go-client/v4/models/networking/v4/config"
)

// Synthetic: the v4 API marks the subnet flags optional; no target showed a
// subnet without them. An absent flag reads as null, not false.
func TestNewMqlSubnetAbsentFlagsAreNull(t *testing.T) {
	subnet, err := newMqlSubnet(newTestRuntime(), &netconfig.Subnet{ExtId: new("subnet-flags-absent")})
	if err != nil {
		t.Fatalf("newMqlSubnet returned error: %v", err)
	}
	assertNullState(t, "network.subnet.isExternal", subnet.IsExternal.State)
	assertNullState(t, "network.subnet.isNatEnabled", subnet.IsNatEnabled.State)
	assertNullState(t, "network.subnet.isAdvancedNetworking", subnet.IsAdvancedNetworking.State)
}

// Synthetic: reported flags pass through, including an explicit false.
func TestNewMqlSubnetFlagValues(t *testing.T) {
	subnet, err := newMqlSubnet(newTestRuntime(), &netconfig.Subnet{
		ExtId:                new("subnet-flags-set"),
		IsExternal:           new(true),
		IsNatEnabled:         new(false),
		IsAdvancedNetworking: new(true),
	})
	if err != nil {
		t.Fatalf("newMqlSubnet returned error: %v", err)
	}
	assertBoolValue(t, "network.subnet.isExternal", subnet.IsExternal, true)
	assertBoolValue(t, "network.subnet.isNatEnabled", subnet.IsNatEnabled, false)
	assertBoolValue(t, "network.subnet.isAdvancedNetworking", subnet.IsAdvancedNetworking, true)
}
