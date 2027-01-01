// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/gophercloud/gophercloud/v2/openstack/baremetal/v1/nodes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDriverInfoKeys(t *testing.T) {
	// Synthetic: a node record in the shape of Ironic's GET /v1/nodes/detail,
	// with invented driver settings; no target showed this.
	var n nodes.Node
	require.NoError(t, json.Unmarshal([]byte(`{
		"uuid": "1be26c0b-03f2-4d2e-ae87-c02d7f33c123",
		"management_interface": "redfish",
		"power_interface": "ipmitool",
		"driver_info": {
			"redfish_system_id": "dropped-value-1",
			"redfish_address": "dropped-value-2",
			"ipmi_port": "dropped-value-3",
			"deploy_kernel": "dropped-value-4"
		}
	}`), &n))

	// The SDK fields the node resource reads decode from these JSON names.
	assert.Equal(t, "redfish", n.ManagementInterface)
	assert.Equal(t, "ipmitool", n.PowerInterface)

	// Names only, sorted, and no value of any setting.
	assert.Equal(t,
		[]string{"deploy_kernel", "ipmi_port", "redfish_address", "redfish_system_id"},
		driverInfoKeys(n.DriverInfo))

	// Synthetic: a node without driver settings has no names, not a nil list.
	assert.Equal(t, []string{}, driverInfoKeys(nil))
}
