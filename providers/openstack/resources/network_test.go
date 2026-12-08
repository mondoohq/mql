// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
	"github.com/gophercloud/gophercloud/v2/pagination"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPortExtDecodesPortSecurity(t *testing.T) {
	// Synthetic: a port list as Neutron returns it, with the port-security
	// extension reporting the setting on two ports and omitting it on the
	// third, as a cloud without the extension does.
	raw := `{"ports": [
		{"id": "p-on", "port_security_enabled": true},
		{"id": "p-off", "port_security_enabled": false},
		{"id": "p-unreported"}
	]}`
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	page := ports.PortPage{LinkedPageBase: pagination.LinkedPageBase{
		PageResult: pagination.PageResult{Result: gophercloud.Result{Body: body}},
	}}

	var items []portExt
	require.NoError(t, ports.ExtractPortsInto(page, &items))
	require.Len(t, items, 3)

	assert.Equal(t, "p-on", items[0].ID, "the base port still decodes")
	require.NotNil(t, items[0].PortSecurityEnabled)
	assert.True(t, *items[0].PortSecurityEnabled)
	require.NotNil(t, items[1].PortSecurityEnabled)
	assert.False(t, *items[1].PortSecurityEnabled)
	assert.Nil(t, items[2].PortSecurityEnabled, "an omitted setting stays unset, not false")
}

func TestDeviceOwnerIsRouter(t *testing.T) {
	tests := []struct {
		name        string
		deviceOwner string
		want        bool
	}{
		{"empty", "", false},
		{"legacy router interface", "network:router_interface", true},
		{"distributed router interface", "network:router_interface_distributed", true},
		{"HA/DVR replicated interface", "network:ha_router_replicated_interface", true},
		{"external gateway", "network:router_gateway", true},
		{"HA keepalived interface", "network:router_ha_interface", true},
		{"centralized SNAT", "network:router_centralized_snat", true},
		{"DHCP agent port is not a router", "network:dhcp", false},
		{"floating IP port is not a router", "network:floatingip", false},
		{"floating IP agent gateway is not a router", "network:floatingip_agent_gateway", false},
		{"compute port is not a router", "compute:nova", false},
		{"load balancer port is not a router", "Octavia", false},
		{"unowned port", "network:", false},
		{"bare router word without namespace", "router_interface", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, deviceOwnerIsRouter(tt.deviceOwner))
		})
	}
}

func TestParseSegmentationID(t *testing.T) {
	t.Run("empty string returns 0", func(t *testing.T) {
		assert.Equal(t, int64(0), parseSegmentationID(""))
	})
	t.Run("decimal digits parse normally", func(t *testing.T) {
		assert.Equal(t, int64(0), parseSegmentationID("0"))
		assert.Equal(t, int64(1), parseSegmentationID("1"))
		assert.Equal(t, int64(100), parseSegmentationID("100"))
		assert.Equal(t, int64(4094), parseSegmentationID("4094"))
		assert.Equal(t, int64(16777215), parseSegmentationID("16777215"))
	})
	t.Run("non-digit characters return 0", func(t *testing.T) {
		assert.Equal(t, int64(0), parseSegmentationID("vlan-100"))
		assert.Equal(t, int64(0), parseSegmentationID("100x"))
		assert.Equal(t, int64(0), parseSegmentationID("+100"))
		assert.Equal(t, int64(0), parseSegmentationID("-100"))
		assert.Equal(t, int64(0), parseSegmentationID(" 100"))
	})
}
